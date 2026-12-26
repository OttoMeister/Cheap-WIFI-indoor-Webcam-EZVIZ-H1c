/*
 * config-ezviz-cshic -- provision an EZVIZ CS-H1c into a 2.4 GHz camera VLAN
 *
 * This tool speaks to the camera through the local Hikvision/EZVIZ HCNetSDK
 * (port 8000 in AP mode, or port 8443 with TLS if the camera is already in
 * another network).  It reads the camera's WiFi configuration, verifies the
 * current SSID, patches the SSID/PSK/static IPv4 settings, writes the config
 * back, and optionally reboots the camera.
 *
 * No EZVIZ account, cloud service, or phone app is used.
 *
 * The WiFi configuration is a 296-byte opaque HCNetSDK structure.  Offsets
 * below come from the working CS-H1c configuration and the original Java
 * probe that was used to bring this camera into the 192.168.10.0/24 network.
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

/* ------------------------------------------------------------------------- */
/* Minimal HCNetSDK ABI declarations (no SDK headers are required to build)  */
/* ------------------------------------------------------------------------- */

typedef int BOOL;
typedef uint32_t DWORD;
typedef int32_t LONG;
typedef uint16_t WORD;
typedef uint8_t BYTE;
typedef void *LPVOID;
typedef DWORD *LPDWORD;

#define TRUE 1
#define FALSE 0

#define NET_DVR_DEV_ADDRESS_MAX_LEN 129
#define NET_DVR_LOGIN_USERNAME_MAX_LEN 64
#define NET_DVR_LOGIN_PASSWD_MAX_LEN 64

typedef struct {
    char sDeviceAddress[NET_DVR_DEV_ADDRESS_MAX_LEN];
    BYTE byUseTransport;
    WORD wPort;
    char sUserName[NET_DVR_LOGIN_USERNAME_MAX_LEN];
    char sPassword[NET_DVR_LOGIN_PASSWD_MAX_LEN];
    void *cbLoginResult;
    void *pUser;
    BOOL bUseAsynLogin;
    BYTE byProxyType;
    BYTE byUseUTCTime;
    BYTE byLoginMode;
    BYTE byHttps;
    LONG iProxyID;
    LONG byVerifyMode;
    BYTE byRes3[119];
} NET_DVR_USER_LOGIN_INFO;

/* The SDK only writes this structure; a generous opaque buffer is enough. */
typedef struct {
    BYTE opaque[4096];
} NET_DVR_DEVICEINFO_V40;

typedef struct {
    DWORD dwSize;
    void *lpRequestUrl;
    DWORD dwRequestUrlLen;
    void *lpInBuffer;
    DWORD dwInBufferSize;
    DWORD dwRecvTimeOut;
    BYTE byForceEncrpt;
    BYTE byNumOfMultiPart;
    BYTE byMIMEType;
    BYTE byRes1;
    DWORD dwSendTimeOut;
    BYTE byRes[24];
} NET_DVR_XML_CONFIG_INPUT;

typedef struct {
    DWORD dwSize;
    void *lpOutBuffer;
    DWORD dwOutBufferSize;
    DWORD dwReturnedXMLSize;
    void *lpStatusBuffer;
    DWORD dwStatusSize;
    void *lpDataBuffer;
    BYTE byNumOfMultiPart;
    BYTE byRes[23];
} NET_DVR_XML_CONFIG_OUTPUT;

/* Commands used on the HCNetSDK command port. */
#define CMD_GET_WIFI_CFG 307
#define CMD_SET_WIFI_CFG 306

/* 296-byte WiFi configuration structure observed on the CS-H1c. */
#define WIFI_CFG_SIZE 296

#define WIFI_OFF_IP 4
#define WIFI_OFF_MASK 20
#define WIFI_OFF_DNS1 52
#define WIFI_OFF_DNS2 68
#define WIFI_OFF_GATEWAY 84
#define WIFI_OFF_SSID 108
#define WIFI_OFF_DHCP 140
#define WIFI_OFF_AUTODNS 144
#define WIFI_OFF_KEYLEN 148
#define WIFI_OFF_PSK 152

#define WIFI_LEN_IP 16
#define WIFI_LEN_MASK 16
#define WIFI_LEN_GATEWAY 16
#define WIFI_LEN_DNS 16
#define WIFI_LEN_SSID 32
#define WIFI_LEN_PSK 63

/* Values written by the original working probe. */
#define WIFI_STATIC_MODE_VALUE 0
#define WIFI_DHCP_DISABLED_VALUE 0
#define WIFI_AUTODNS_VALUE 4

/* HCNetSDK network configuration (NET_DVR_NETCFG_V30).  The CS-H1c returns
 * 1956 bytes.  The WiFi structure and this structure both carry IPv4 fields;
 * the actual DHCP switch is byUseDhcp here. */
#define CMD_GET_NETCFG_V30 1000
#define CMD_SET_NETCFG_V30 1001
#define NETCFG_V30_MIN_SIZE 1956

#define NETCFG_OFF_IP 4
#define NETCFG_OFF_MASK 148
#define NETCFG_OFF_DHCP 1050
#define NETCFG_OFF_DNS1 1052
#define NETCFG_OFF_DNS2 1196
#define NETCFG_OFF_GATEWAY 1552
#define NETCFG_OFF_ENABLE_DNS 1894

#define NETCFG_LEN_IP 16
#define NETCFG_LEN_MASK 16
#define NETCFG_LEN_DNS 16
#define NETCFG_LEN_GATEWAY 16

/* HCNetSDK NTP configuration (NET_DVR_NTPPARA), 80 bytes. */
#define CMD_GET_NTPCFG 224
#define CMD_SET_NTPCFG 225
#define NTP_CFG_SIZE 80

#define NTP_OFF_SERVER 0
#define NTP_OFF_INTERVAL 64
#define NTP_OFF_ENABLE 66
#define NTP_OFF_TZ_HOURS 67
#define NTP_OFF_TZ_MINUTES 68
#define NTP_OFF_PORT 70

#define NTP_LEN_SERVER 64
#define NTP_LEN_SERVER_TEXT 63

/* Audio input parameters (NET_DVR_AUDIO_INPUT_PARAM), 8 bytes:
 * type 0, volume 1, noise-filter 2.  Command IDs from HCNetSDK.h. */
#define CMD_GET_AUDIO_INPUT 3201
#define CMD_SET_AUDIO_INPUT 3202
#define AUDIO_INPUT_CFG_SIZE 8
#define CMD_GET_AUDIOOUT_VOLUME 3237
#define CMD_SET_AUDIOOUT_VOLUME 3238
#define AUDIOOUT_VOLUME_SIZE 68
#define AUDIOOUT_OFF_VOLUME 4

/* Logo overlay (NET_DVR_LOGO_OVERLAYCFG), 36 bytes; enable at byte 4. */
#define CMD_GET_LOGO_OVERLAYCFG 3234
#define CMD_SET_LOGO_OVERLAYCFG 3235
#define LOGO_OVERLAY_CFG_SIZE 36
#define LOGO_OFF_ENABLE 4

/* OSD picture config (NET_DVR_PICCFG_V30), 7752 bytes. */
#define CMD_GET_PICCFG_V30 1002
#define CMD_SET_PICCFG_V30 1003
#define PICCFG_V30_SIZE 7752
#define PIC_OFF_SHOW_OSD 7676
#define PIC_OFF_OSD_X 7680
#define PIC_OFF_OSD_Y 7682
#define PIC_OFF_FONT_SIZE 7688
#define PIC_OFF_ALIGNMENT 7690
#define PIC_OFF_OSD_MILLISECOND 7691
#define PIC_OFF_OSD_TYPE 7684
#define PIC_OFF_HOUR_TYPE 7687
#define PIC_OFF_DISP_WEEK 7685
#define CMD_GET_ZONEANDDST 128
#define CMD_SET_ZONEANDDST 129
#define ZONEANDDST_SIZE 68
#define ZONEANDDST_OFF_ENABLE 20
#define PIC_OFF_CHANNEL_NAME 4
#define PIC_OFF_SHOW_CHANNEL_NAME 104
#define PIC_OFF_CHAN_X 108
#define PIC_OFF_CHAN_Y 110
#define CHANNEL_NAME_LEN 32
#define PIC_OFF_OSD_COLOR 7689
#define PIC_OFF_OSD_RED 7692
#define PIC_OFF_OSD_GREEN 7693
#define PIC_OFF_OSD_BLUE 7694

/* HCNetSDK video encoding configuration (NET_DVR_COMPRESSIONCFG_V30), 116 bytes.
 * The CS-H1c returns two useful 28-byte blocks: normal record (main stream) at
 * offset 4 and network (sub stream) at offset 88. */
#define CMD_GET_COMPRESSCFG_V30 1040
#define CMD_SET_COMPRESSCFG_V30 1041
#define COMPRESSION_CFG_SIZE 116
#define COMP_OFF_MAIN 4
#define COMP_OFF_SUB 88
#define COMP_INFO_SIZE 28

#define COMP_OFF_STREAM_TYPE 0
#define COMP_OFF_RESOLUTION 1
#define COMP_OFF_BITRATE_TYPE 2
#define COMP_OFF_QUALITY 3
#define COMP_OFF_BITRATE 4
#define COMP_OFF_FRAMERATE 8
#define COMP_OFF_IFRAME 12
#define COMP_OFF_VIDEO_ENC 16
#define COMP_OFF_AUDIO_ENC 17
#define COMP_OFF_COMPLEXITY 18
#define COMP_OFF_AUDIO_BITRATE 21
#define COMP_OFF_SMART_CODEC 24

/* Model limits from the camera's own AudioVideoCompressInfo ability.  The
 * CS-H1c offers H.264 only (no H.265), 1080p maximum on the main stream and
 * 1024 kbps maximum on the main / 768 kbps on the sub stream. */
#define STREAM_CODEC_H264 1
#define STREAM_CODEC_H265 10
#define STREAM_MAIN_MAX_BITRATE 1024
#define STREAM_SUB_MAX_BITRATE 768

/* ------------------------------------------------------------------------- */
/* Dynamically loaded SDK                                                    */
/* ------------------------------------------------------------------------- */

typedef void (*VOICE_DATA_CALLBACK)(LONG lVoiceComHandle, char *pRecvDataBuffer,
                                     DWORD dwBufSize, BYTE byAudioFlag,
                                     void *pUser);

typedef struct {
    void *handle;
    BOOL (*Init)(void);
    BOOL (*Cleanup)(void);
    BOOL (*SetConnectTime)(DWORD wait_time, DWORD try_times);
    BOOL (*SetReconnect)(DWORD interval, BOOL enable);
    LONG (*Login_V40)(NET_DVR_USER_LOGIN_INFO *login, NET_DVR_DEVICEINFO_V40 *device);
    BOOL (*Logout)(LONG user_id);
    BOOL (*GetDVRConfig)(LONG user_id, DWORD command, LONG channel,
                         LPVOID out_buf, DWORD out_buf_size, LPDWORD bytes_returned);
    BOOL (*SetDVRConfig)(LONG user_id, DWORD command, LONG channel,
                         LPVOID in_buf, DWORD in_buf_size);
    BOOL (*RebootDVR)(LONG user_id);
    DWORD (*GetLastError)(void);
    char *(*GetErrorMsg)(LONG *error_no);
    BOOL (*SetLogPrint)(BOOL log_print);
    BOOL (*STDXMLConfig)(LONG user_id, NET_DVR_XML_CONFIG_INPUT *input,
                         NET_DVR_XML_CONFIG_OUTPUT *output);
    LONG (*StartVoiceCom_V30)(LONG user_id, DWORD voice_chan, BOOL need_raw,
                              VOICE_DATA_CALLBACK cb, void *user);
    BOOL (*VoiceComSendData)(LONG handle, char *data, DWORD len);
    BOOL (*StopVoiceCom)(LONG handle);
    BOOL (*SetVoiceComClientVolume)(LONG handle, WORD volume);
} sdk_api_t;

static sdk_api_t g_sdk;

static void sdk_unload(void) {
    if (g_sdk.handle != NULL) {
        dlclose(g_sdk.handle);
        memset(&g_sdk, 0, sizeof(g_sdk));
    }
}

static void *sdk_sym(void *handle, const char *name, bool required) {
    dlerror();
    void *sym = dlsym(handle, name);
    const char *err = dlerror();
    if (err != NULL) {
        if (required) {
            fprintf(stderr, "[config-ezviz-cshic] missing SDK symbol %s: %s\n", name, err);
        }
        return NULL;
    }
    return sym;
}

static int sdk_load(const char *sdk_dir, bool verbose) {
    char path[PATH_MAX];
    bool found = false;

    if (sdk_dir != NULL && sdk_dir[0] != '\0') {
        snprintf(path, sizeof(path), "%s/libhcnetsdk.so", sdk_dir);
        if (access(path, R_OK) != 0) {
            fprintf(stderr, "[config-ezviz-cshic] cannot read %s: %s\n", path, strerror(errno));
            return -1;
        }
        found = true;
    } else {
        const char *env_dir = getenv("EZVIZ_SDK_DIR");
        char exe_path[PATH_MAX];
        char exe_dir[PATH_MAX];
        const char *dirs[8];
        size_t n = 0;

        if (env_dir != NULL && env_dir[0] != '\0') {
            dirs[n++] = env_dir;
        }

        if (readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1) > 0) {
            exe_path[sizeof(exe_path) - 1] = '\0';
            char *slash = strrchr(exe_path, '/');
            if (slash != NULL) {
                *slash = '\0';
                snprintf(exe_dir, sizeof(exe_dir), "%s", exe_path);
            } else {
                snprintf(exe_dir, sizeof(exe_dir), ".");
            }
            dirs[n++] = exe_dir;
        }

        /* Candidate directories.  The second one covers the workspace layout. */
        char cand[8][1024];
        size_t c = 0;

        if (n > 0) {
            snprintf(cand[c++], sizeof(cand[0]), "%s", dirs[0]);
            snprintf(cand[c++], sizeof(cand[0]), "%s/ezviz_sdk/lib", dirs[0]);
            snprintf(cand[c++], sizeof(cand[0]), "%s/../ezviz_sdk/lib", dirs[0]);
        }
        if (n > 1) {
            snprintf(cand[c++], sizeof(cand[0]), "%s", dirs[1]);
            snprintf(cand[c++], sizeof(cand[0]), "%s/../ezviz_sdk/lib", dirs[1]);
        }
        snprintf(cand[c++], sizeof(cand[0]), "./ezviz_sdk/lib");
        snprintf(cand[c++], sizeof(cand[0]), "/app/lib");
        snprintf(cand[c++], sizeof(cand[0]), "/usr/local/lib/ezviz");

        for (size_t i = 0; i < c; i++) {
            snprintf(path, sizeof(path), "%.*s/libhcnetsdk.so", (int)(sizeof(cand[0]) - 1), cand[i]);
            if (access(path, R_OK) == 0) {
                found = true;
                break;
            }
        }
    }

    if (!found) {
        fprintf(stderr,
                "[config-ezviz-cshic] libhcnetsdk.so not found. Use --sdk-dir <dir> "
                "or set EZVIZ_SDK_DIR.\n");
        return -1;
    }

    if (verbose) {
        fprintf(stderr, "[config-ezviz-cshic] loading %s\n", path);
    }

    g_sdk.handle = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (g_sdk.handle == NULL) {
        fprintf(stderr, "[config-ezviz-cshic] dlopen(%s) failed: %s\n", path, dlerror());
        return -1;
    }

#define LOAD_REQUIRED(field, symbol)                                             \
    do {                                                                         \
        g_sdk.field = (__typeof__(g_sdk.field))sdk_sym(g_sdk.handle, symbol, true);  \
        if (g_sdk.field == NULL) {                                               \
            sdk_unload();                                                        \
            return -1;                                                           \
        }                                                                        \
    } while (0)

    LOAD_REQUIRED(Init, "NET_DVR_Init");
    LOAD_REQUIRED(Cleanup, "NET_DVR_Cleanup");
    LOAD_REQUIRED(SetConnectTime, "NET_DVR_SetConnectTime");
    LOAD_REQUIRED(SetReconnect, "NET_DVR_SetReconnect");
    LOAD_REQUIRED(Login_V40, "NET_DVR_Login_V40");
    LOAD_REQUIRED(Logout, "NET_DVR_Logout");
    LOAD_REQUIRED(GetDVRConfig, "NET_DVR_GetDVRConfig");
    LOAD_REQUIRED(SetDVRConfig, "NET_DVR_SetDVRConfig");
    LOAD_REQUIRED(RebootDVR, "NET_DVR_RebootDVR");
    LOAD_REQUIRED(GetLastError, "NET_DVR_GetLastError");

    /* Optional helpers. */
    g_sdk.GetErrorMsg = (__typeof__(g_sdk.GetErrorMsg))sdk_sym(g_sdk.handle, "NET_DVR_GetErrorMsg", false);
    g_sdk.SetLogPrint = (__typeof__(g_sdk.SetLogPrint))sdk_sym(g_sdk.handle, "NET_DVR_SetLogPrint", false);
    g_sdk.STDXMLConfig = (__typeof__(g_sdk.STDXMLConfig))sdk_sym(g_sdk.handle, "NET_DVR_STDXMLConfig", false);
    g_sdk.StartVoiceCom_V30 = (__typeof__(g_sdk.StartVoiceCom_V30))sdk_sym(g_sdk.handle, "NET_DVR_StartVoiceCom_V30", false);
    g_sdk.VoiceComSendData = (__typeof__(g_sdk.VoiceComSendData))sdk_sym(g_sdk.handle, "NET_DVR_VoiceComSendData", false);
    g_sdk.StopVoiceCom = (__typeof__(g_sdk.StopVoiceCom))sdk_sym(g_sdk.handle, "NET_DVR_StopVoiceCom", false);
    g_sdk.SetVoiceComClientVolume = (__typeof__(g_sdk.SetVoiceComClientVolume))sdk_sym(g_sdk.handle, "NET_DVR_SetVoiceComClientVolume", false);

#undef LOAD_REQUIRED
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static void sdk_error(const char *where) {
    DWORD code = g_sdk.GetLastError ? g_sdk.GetLastError() : 0;
    char *message = NULL;
    LONG err = (LONG)code;

    if (g_sdk.GetErrorMsg != NULL) {
        message = g_sdk.GetErrorMsg(&err);
    }

    if (message != NULL && message[0] != '\0') {
        fprintf(stderr, "[config-ezviz-cshic] %s failed: SDK error %lu (%s)\n",
                where, (unsigned long)code, message);
    } else {
        fprintf(stderr, "[config-ezviz-cshic] %s failed: SDK error %lu\n",
                where, (unsigned long)code);
    }
}

static void get_fixed_string(const BYTE *buf, size_t off, size_t len,
                             char *out, size_t out_size) {
    size_t n = 0;
    while (n < len && buf[off + n] != 0 && n + 1 < out_size) {
        out[n] = (char)buf[off + n];
        n++;
    }
    out[n] = '\0';
}

static void put_fixed_string(BYTE *buf, size_t off, size_t len, const char *value) {
    memset(buf + off, 0, len);
    size_t n = strlen(value);
    if (n >= len) {
        n = len - 1;
    }
    memcpy(buf + off, value, n);
}

static void put_le32(BYTE *buf, size_t off, uint32_t value) {
    buf[off + 0] = (BYTE)(value & 0xffu);
    buf[off + 1] = (BYTE)((value >> 8) & 0xffu);
    buf[off + 2] = (BYTE)((value >> 16) & 0xffu);
    buf[off + 3] = (BYTE)((value >> 24) & 0xffu);
}

static uint32_t get_le32(const BYTE *buf, size_t off) {
    return (uint32_t)buf[off + 0] |
           ((uint32_t)buf[off + 1] << 8) |
           ((uint32_t)buf[off + 2] << 16) |
           ((uint32_t)buf[off + 3] << 24);
}

static void put_le16(BYTE *buf, size_t off, uint16_t value) {
    buf[off + 0] = (BYTE)(value & 0xffu);
    buf[off + 1] = (BYTE)((value >> 8) & 0xffu);
}

static uint16_t get_le16(const BYTE *buf, size_t off) {
    return (uint16_t)buf[off + 0] | (uint16_t)((uint16_t)buf[off + 1] << 8);
}

static bool valid_ipv4(const char *text) {
    struct in_addr addr;
    return text != NULL && inet_pton(AF_INET, text, &addr) == 1;
}

/* Accept UTC-05:00, UTC-5, -05:00, -5, +05:30, etc.  The NTP structure stores
 * signed hour and minute offsets separately. */
static bool parse_timezone(const char *text, int *hours, int *minutes) {
    if (text == NULL) {
        return false;
    }
    const char *p = text;
    int sign = 1;
    if (strncmp(p, "UTC", 3) == 0) {
        p += 3;
    } else if (strncmp(p, "GMT", 3) == 0) {
        p += 3;
    }
    if (*p == '+') {
        sign = 1;
        p++;
    } else if (*p == '-') {
        sign = -1;
        p++;
    }
    if (*p < '0' || *p > '9') {
        return false;
    }
    char *end = NULL;
    long h = strtol(p, &end, 10);
    if (end == p || h < 0 || h > 14) {
        return false;
    }
    int m = 0;
    if (*end == ':') {
        const char *mp = end + 1;
        if (mp[0] < '0' || mp[0] > '9' || mp[1] < '0' || mp[1] > '9') {
            return false;
        }
        m = (mp[0] - '0') * 10 + (mp[1] - '0');
        if (mp[2] != '\0') {
            return false;
        }
        if (!(m == 0 || m == 30 || m == 45)) {
            return false;
        }
    } else if (*end != '\0') {
        return false;
    }
    *hours = sign * (int)h;
    *minutes = sign * m;
    return true;
}

/* ------------------------------------------------------------------------- */
/* Stream option mappings (CS-H1c AudioVideoCompressInfo ability)             */
/* ------------------------------------------------------------------------- */

typedef struct {
    const char *text;
    int code;
} res_entry_t;

typedef struct {
    int fps;
    int code;
} fps_entry_t;

typedef struct {
    int kbps;
    int code;
} bitrate_entry_t;

static const res_entry_t g_main_resolutions[] = {
    {"1920x1080", 27},
    {"1280x720", 19},
    {"704x480", 3},
};
static const res_entry_t g_sub_resolutions[] = {
    {"704x480", 3},
    {"352x240", 1},
};

/* HCNetSDK frame-rate indices.  The ability list contains indices, not fps. */
static const fps_entry_t g_frame_rates[] = {
    {1, 5}, {2, 6}, {4, 7}, {6, 8}, {8, 9}, {10, 10}, {12, 11},
    {16, 12}, {20, 13}, {15, 14}, {18, 15}, {22, 16}, {25, 17},
    {30, 18}, {35, 19}, {40, 20}, {45, 21}, {50, 22}, {55, 23},
    {60, 24}, {3, 25}, {5, 26}, {7, 27}, {9, 28}, {100, 29},
    {120, 30}, {24, 31}, {48, 32},
};

/* HCNetSDK video-bitrate indices. */
static const bitrate_entry_t g_bitrates[] = {
    {16, 1}, {32, 2}, {48, 3}, {64, 4}, {80, 5}, {96, 6},
    {128, 7}, {160, 8}, {192, 9}, {224, 10}, {256, 11}, {320, 12},
    {384, 13}, {448, 14}, {512, 15}, {640, 16}, {768, 17}, {896, 18},
    {1024, 19}, {1280, 20}, {1536, 21}, {1792, 22}, {2048, 23},
    {2560, 24}, {3072, 25}, {4096, 26}, {5120, 27}, {6144, 28},
    {7168, 29}, {8192, 30}, {12288, 31},
};

static bool parse_stream_encoding(const char *text, int *code) {
    if (strcasecmp(text, "h264") == 0 || strcasecmp(text, "h.264") == 0 ||
        strcasecmp(text, "avc") == 0) {
        *code = STREAM_CODEC_H264;
        return true;
    }
    if (strcasecmp(text, "h265") == 0 || strcasecmp(text, "h.265") == 0 ||
        strcasecmp(text, "hevc") == 0) {
        *code = STREAM_CODEC_H265;
        return true;
    }
    return false;
}

static bool parse_bitrate_control(const char *text, int *value) {
    if (strcasecmp(text, "cbr") == 0 || strcasecmp(text, "constant") == 0 ||
        strcasecmp(text, "fixed") == 0) {
        *value = 0;
        return true;
    }
    if (strcasecmp(text, "vbr") == 0 || strcasecmp(text, "variable") == 0) {
        *value = 1;
        return true;
    }
    return false;
}

static bool parse_quality(const char *text, int *value) {
    char *end = NULL;
    long n = strtol(text, &end, 10);
    if (end != text && *end == '\0' && n >= 0 && n <= 5) {
        *value = (int)n;
        return true;
    }
    static const struct {
        const char *name;
        int value;
    } names[] = {
        {"best", 0}, {"better", 1}, {"good", 2}, {"general", 3},
        {"normal", 3}, {"low", 4}, {"poor", 4}, {"bad", 5},
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strcasecmp(text, names[i].name) == 0) {
            *value = names[i].value;
            return true;
        }
    }
    return false;
}

static bool find_resolution(const char *text, const res_entry_t *entries,
                            size_t count, int *code) {
    for (size_t i = 0; i < count; i++) {
        if (strcasecmp(text, entries[i].text) == 0) {
            *code = entries[i].code;
            return true;
        }
    }
    return false;
}

static bool find_frame_rate(int fps, int *code) {
    for (size_t i = 0; i < sizeof(g_frame_rates) / sizeof(g_frame_rates[0]); i++) {
        if (g_frame_rates[i].fps == fps) {
            *code = g_frame_rates[i].code;
            return true;
        }
    }
    return false;
}

static bool find_bitrate(int kbps, int *code) {
    for (size_t i = 0; i < sizeof(g_bitrates) / sizeof(g_bitrates[0]); i++) {
        if (g_bitrates[i].kbps == kbps) {
            *code = g_bitrates[i].code;
            return true;
        }
    }
    return false;
}

static bool channel_allows_fps(int channel, int code) {
    static const int main_fps[] = {5, 6, 7, 8, 9, 10, 11, 14};
    static const int sub_fps[] = {5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const int *list = channel == 0 ? main_fps : sub_fps;
    size_t n = channel == 0 ? sizeof(main_fps) / sizeof(main_fps[0])
                            : sizeof(sub_fps) / sizeof(sub_fps[0]);
    for (size_t i = 0; i < n; i++) {
        if (list[i] == code) {
            return true;
        }
    }
    return false;
}

static int channel_max_bitrate(int channel) {
    return channel == 0 ? STREAM_MAIN_MAX_BITRATE : STREAM_SUB_MAX_BITRATE;
}

static const char *encoding_name(int code) {
    switch (code) {
        case STREAM_CODEC_H264: return "H.264";
        case STREAM_CODEC_H265: return "H.265";
        default: return "unknown";
    }
}

static const char *quality_name(int value) {
    switch (value) {
        case 0: return "best";
        case 1: return "better";
        case 2: return "good";
        case 3: return "general";
        case 4: return "low";
        case 5: return "bad";
        default: return "unknown";
    }
}

static const char *osd_date_name(int code) {
    switch (code) {
        case 0: return "YYYY-MM-DD";
        case 1: return "MM-DD-YYYY";
        case 2: return "DD-MM-YYYY";
        case 6: return "MM/DD/YYYY";
        case 7: return "YYYY/MM/DD";
        case 8: return "DD/MM/YYYY";
        default: return "other";
    }
}

static const char *osd_color_name(int value) {
    switch (value) {
        case 0: return "auto";
        case 1: return "white";
        case 2: return "black";
        default: return "unknown";
    }
}

static const char *bitrate_control_name(int value) {
    switch (value) {
        case 0: return "CBR";
        case 1: return "VBR";
        default: return "other";
    }
}

static const char *resolution_name(int channel, int code) {
    const res_entry_t *entries = channel == 0 ? g_main_resolutions
                                              : g_sub_resolutions;
    size_t n = channel == 0 ? sizeof(g_main_resolutions) / sizeof(g_main_resolutions[0])
                            : sizeof(g_sub_resolutions) / sizeof(g_sub_resolutions[0]);
    for (size_t i = 0; i < n; i++) {
        if (entries[i].code == code) {
            return entries[i].text;
        }
    }
    return "unknown";
}

static int fps_from_code(int code) {
    for (size_t i = 0; i < sizeof(g_frame_rates) / sizeof(g_frame_rates[0]); i++) {
        if (g_frame_rates[i].code == code) {
            return g_frame_rates[i].fps;
        }
    }
    return 0;
}

static int bitrate_from_code(int code) {
    for (size_t i = 0; i < sizeof(g_bitrates) / sizeof(g_bitrates[0]); i++) {
        if (g_bitrates[i].code == code) {
            return g_bitrates[i].kbps;
        }
    }
    return 0;
}

static void print_current_stream(const BYTE *buf) {
    static const int offsets[] = {COMP_OFF_MAIN, COMP_OFF_SUB};
    static const char *labels[] = {"main", "sub"};
    printf("[config-ezviz-cshic] current stream configuration:\n");
    for (int channel = 0; channel < 2; channel++) {
        int off = offsets[channel];
        const BYTE *b = buf + off;
        int enc = b[COMP_OFF_VIDEO_ENC];
        int res = b[COMP_OFF_RESOLUTION];
        int fps_code = (int)get_le32(buf, (size_t)off + COMP_OFF_FRAMERATE);
        int bitrate_code = (int)get_le32(buf, (size_t)off + COMP_OFF_BITRATE);
        int bitrate_type = b[COMP_OFF_BITRATE_TYPE];
        int quality = b[COMP_OFF_QUALITY];
        int iframe = (int)get_le16(buf, (size_t)off + COMP_OFF_IFRAME);
        int audio = b[COMP_OFF_AUDIO_ENC];
        printf("  %s: %s %s (resolution index %d) %d fps (index %d) "
               "%s max %d kbps (index %d) I-frame %d quality %s (%d) audio %d\n",
               labels[channel], encoding_name(enc),
               resolution_name(channel, res), res,
               fps_from_code(fps_code), fps_code,
               bitrate_control_name(bitrate_type),
               bitrate_from_code(bitrate_code), bitrate_code,
               iframe, quality_name(quality), quality, audio);
    }
}

static void print_current_wifi(const BYTE *buf) {
    char ssid[WIFI_LEN_SSID + 1];
    char ip[WIFI_LEN_IP + 1];
    char mask[WIFI_LEN_MASK + 1];
    char gateway[WIFI_LEN_GATEWAY + 1];
    char dns1[WIFI_LEN_DNS + 1];
    char dns2[WIFI_LEN_DNS + 1];
    uint32_t key_len = get_le32(buf, WIFI_OFF_KEYLEN);

    get_fixed_string(buf, WIFI_OFF_SSID, WIFI_LEN_SSID, ssid, sizeof(ssid));
    get_fixed_string(buf, WIFI_OFF_IP, WIFI_LEN_IP, ip, sizeof(ip));
    get_fixed_string(buf, WIFI_OFF_MASK, WIFI_LEN_MASK, mask, sizeof(mask));
    get_fixed_string(buf, WIFI_OFF_GATEWAY, WIFI_LEN_GATEWAY, gateway, sizeof(gateway));
    get_fixed_string(buf, WIFI_OFF_DNS1, WIFI_LEN_DNS, dns1, sizeof(dns1));
    get_fixed_string(buf, WIFI_OFF_DNS2, WIFI_LEN_DNS, dns2, sizeof(dns2));

    printf("[config-ezviz-cshic] current WiFi configuration:\n");
    printf("  SSID:    %s\n", ssid);
    printf("  IP:      %s\n", ip);
    printf("  netmask: %s\n", mask);
    printf("  gateway: %s\n", gateway);
    printf("  dns1:    %s\n", dns1);
    printf("  dns2:    %s\n", dns2);
    printf("  dhcp:    %u\n", get_le32(buf, WIFI_OFF_DHCP));
    printf("  autoDns: %u\n", get_le32(buf, WIFI_OFF_AUTODNS));
    printf("  PSK:     %s (%u bytes)", key_len > 0 ? "present" : "absent", key_len);
    if (key_len > WIFI_LEN_PSK) {
        printf(" [invalid length]");
    }
    printf("\n");
}

static void print_current_netcfg(const BYTE *buf) {
    char ip[NETCFG_LEN_IP + 1];
    char mask[NETCFG_LEN_MASK + 1];
    char gateway[NETCFG_LEN_GATEWAY + 1];
    char dns1[NETCFG_LEN_DNS + 1];
    char dns2[NETCFG_LEN_DNS + 1];

    get_fixed_string(buf, NETCFG_OFF_IP, NETCFG_LEN_IP, ip, sizeof(ip));
    get_fixed_string(buf, NETCFG_OFF_MASK, NETCFG_LEN_MASK, mask, sizeof(mask));
    get_fixed_string(buf, NETCFG_OFF_GATEWAY, NETCFG_LEN_GATEWAY, gateway, sizeof(gateway));
    get_fixed_string(buf, NETCFG_OFF_DNS1, NETCFG_LEN_DNS, dns1, sizeof(dns1));
    get_fixed_string(buf, NETCFG_OFF_DNS2, NETCFG_LEN_DNS, dns2, sizeof(dns2));

    printf("[config-ezviz-cshic] current NETCFG_V30:\n");
    printf("  IP:      %s\n", ip);
    printf("  netmask: %s\n", mask);
    printf("  gateway: %s\n", gateway);
    printf("  dns1:    %s\n", dns1);
    printf("  dns2:    %s\n", dns2);
    printf("  DHCP:    %u\n", buf[NETCFG_OFF_DHCP]);
    printf("  autoDNS: %u\n", buf[NETCFG_OFF_ENABLE_DNS]);
}

static void print_current_ntp(const BYTE *buf) {
    char server[NTP_LEN_SERVER + 1];
    int tz_h = (int)(int8_t)buf[NTP_OFF_TZ_HOURS];
    int tz_m = (int)(int8_t)buf[NTP_OFF_TZ_MINUTES];

    get_fixed_string(buf, NTP_OFF_SERVER, NTP_LEN_SERVER, server, sizeof(server));
    printf("[config-ezviz-cshic] current NTP:\n");
    printf("  server:   %s\n", server);
    printf("  enabled:  %u\n", buf[NTP_OFF_ENABLE]);
    printf("  interval: %u\n", get_le16(buf, NTP_OFF_INTERVAL));
    printf("  timezone: UTC%+03d:%02d\n", tz_h, tz_m < 0 ? -tz_m : tz_m);
    printf("  port:     %u\n", get_le16(buf, NTP_OFF_PORT));
}

/* ------------------------------------------------------------------------- */
/* CLI                                                                       */
/* ------------------------------------------------------------------------- */

typedef struct {
    const char *host;
    int port;
    bool port_set;
    bool https;
    bool https_set;
    const char *user;
    const char *vericode;
    const char *oldssid;
    const char *newssid;
    const char *newwpapsk;
    const char *fixip;
    const char *netmask;
    const char *gateway;
    const char *dns1;
    const char *dns2;
    const char *ntpserver;
    const char *timezone;
    int tz_hours;
    int tz_minutes;
    bool timezone_set;
    bool ntp_enable_set;
    int ntp_enable;
    bool ntp_interval_set;
    int ntp_interval;
    bool ntp_port_set;
    int ntp_port;
    bool preserve_psk;
    bool reboot;
    bool reboot_set;
    bool stream_mode;
    bool wifi_only;
    bool wifi_dhcp;
    bool rtsp_set;
    int rtsp_enable;
    const char *isapi_path;
    bool isapi_get;
    bool mic_volume_set;
    int mic_volume;
    bool speaker_volume_set;
    int speaker_volume;
    bool audio_alarm_get;
    bool audio_alarm_id_set;
    int audio_alarm_id;
    bool audio_alarm_volume_set;
    int audio_alarm_volume;
    bool audio_alarm_times_set;
    int audio_alarm_times;
    bool audio_alarm_test_set;
    int audio_alarm_test_id;
    bool voice_probe;
    bool voice_volume_set;
    int voice_volume;
    bool logo_set;
    int logo_enable;
    bool osd_time_set;
    int osd_time;
    bool osd_x_set;
    int osd_x;
    bool osd_y_set;
    int osd_y;
    bool osd_font_set;
    int osd_font;
    bool osd_align_set;
    int osd_align;
    bool osd_date_set;
    int osd_date;
    bool osd_weekday_set;
    int osd_weekday;
    bool osd_color_set;
    int osd_color;
    bool dst_set;
    int dst_enable;
    const char *osd_text;
    bool osd_text_set;
    bool main_encoding_set;
    int main_encoding;
    bool main_resolution_set;
    int main_resolution;
    bool main_fps_set;
    int main_fps;
    int main_fps_code;
    bool main_bitrate_control_set;
    int main_bitrate_control;
    bool main_max_bitrate_set;
    int main_max_bitrate;
    int main_bitrate_code;
    bool main_iframe_set;
    int main_iframe;
    bool main_quality_set;
    int main_quality;
    bool sub_encoding_set;
    int sub_encoding;
    bool sub_resolution_set;
    int sub_resolution;
    bool sub_fps_set;
    int sub_fps;
    int sub_fps_code;
    bool sub_bitrate_control_set;
    int sub_bitrate_control;
    bool sub_max_bitrate_set;
    int sub_max_bitrate;
    int sub_bitrate_code;
    bool sub_iframe_set;
    int sub_iframe;
    bool sub_quality_set;
    int sub_quality;
    bool dry_run;
    bool force;
    bool verbose;
    const char *sdk_dir;
} options_t;

static int apply_dst(LONG user_id, const options_t *opt, bool dry_run) {
    BYTE buf[128];
    memset(buf, 0, sizeof(buf));
    put_le32(buf, 0, ZONEANDDST_SIZE);
    DWORD returned = 0;
    if (!g_sdk.GetDVRConfig(user_id, CMD_GET_ZONEANDDST, -1,
                            buf, (DWORD)sizeof(buf), &returned)) {
        sdk_error("NET_DVR_GetDVRConfig(GET_ZONEANDDST)");
        return 1;
    }
    if (returned < ZONEANDDST_SIZE) {
        fprintf(stderr,
                "[config-ezviz-cshic] GET_ZONEANDDST returned an unexpected "
                "size (%lu)\n", (unsigned long)returned);
        return 1;
    }
    printf("[config-ezviz-cshic] current DST configuration:\n");
    printf("  enableDST=%u\n",
           get_le32(buf, ZONEANDDST_OFF_ENABLE));
    printf("[config-ezviz-cshic] planned DST configuration:\n");
    printf("  enableDST=%d\n", opt->dst_enable);
    if (dry_run) {
        printf("[config-ezviz-cshic] dry run; no DST write.\n");
        return 0;
    }
    put_le32(buf, ZONEANDDST_OFF_ENABLE, (uint32_t)opt->dst_enable);
    if (!g_sdk.SetDVRConfig(user_id, CMD_SET_ZONEANDDST, -1,
                            buf, ZONEANDDST_SIZE)) {
        sdk_error("NET_DVR_SetDVRConfig(SET_ZONEANDDST)");
        return 1;
    }
    printf("[config-ezviz-cshic] DST write accepted.\n");
    sleep(1);
    memset(buf, 0, sizeof(buf));
    put_le32(buf, 0, ZONEANDDST_SIZE);
    returned = 0;
    if (g_sdk.GetDVRConfig(user_id, CMD_GET_ZONEANDDST, -1,
                           buf, (DWORD)sizeof(buf), &returned) &&
        returned >= ZONEANDDST_SIZE) {
        printf("[config-ezviz-cshic] current DST after write:\n");
        printf("  enableDST=%u\n", get_le32(buf, ZONEANDDST_OFF_ENABLE));
    } else {
        printf("[config-ezviz-cshic] DST read-back failed.\n");
    }
    return 0;
}

static bool stdxml_request(LONG user_id, const char *request, char *out,
                           size_t out_size) {
    char status[65536];
    NET_DVR_XML_CONFIG_INPUT in;
    NET_DVR_XML_CONFIG_OUTPUT res;
    memset(&in, 0, sizeof(in));
    memset(&res, 0, sizeof(res));
    memset(status, 0, sizeof(status));
    memset(out, 0, out_size);
    in.dwSize = sizeof(in);
    in.lpRequestUrl = (void *)request;
    in.dwRequestUrlLen = (DWORD)strlen(request);
    in.dwInBufferSize = 0;
    in.dwRecvTimeOut = 5000;
    in.dwSendTimeOut = 5000;
    res.dwSize = sizeof(res);
    res.lpOutBuffer = out;
    res.dwOutBufferSize = (DWORD)out_size;
    res.lpStatusBuffer = status;
    res.dwStatusSize = sizeof(status);
    BOOL ok = g_sdk.STDXMLConfig(user_id, &in, &res);
    if (!ok) {
        sdk_error("NET_DVR_STDXMLConfig");
        return false;
    }
    if (res.dwReturnedXMLSize < out_size) {
        out[res.dwReturnedXMLSize] = '\0';
    } else {
        out[out_size - 1] = '\0';
    }
    return true;
}

static bool stdxml_request_body(LONG user_id, const char *url,
                               const char *body, char *out, size_t out_size) {
    char status[65536];
    NET_DVR_XML_CONFIG_INPUT in;
    NET_DVR_XML_CONFIG_OUTPUT res;
    memset(&in, 0, sizeof(in));
    memset(&res, 0, sizeof(res));
    memset(status, 0, sizeof(status));
    memset(out, 0, out_size);
    in.dwSize = sizeof(in);
    in.lpRequestUrl = (void *)url;
    in.dwRequestUrlLen = (DWORD)strlen(url);
    in.lpInBuffer = (void *)body;
    in.dwInBufferSize = body ? (DWORD)strlen(body) : 0;
    in.dwRecvTimeOut = 5000;
    in.dwSendTimeOut = 5000;
    res.dwSize = sizeof(res);
    res.lpOutBuffer = out;
    res.dwOutBufferSize = (DWORD)out_size;
    res.lpStatusBuffer = status;
    res.dwStatusSize = sizeof(status);
    BOOL ok = g_sdk.STDXMLConfig(user_id, &in, &res);
    if (!ok) {
        sdk_error("NET_DVR_STDXMLConfig");
        return false;
    }
    if (res.dwReturnedXMLSize < out_size) {
        out[res.dwReturnedXMLSize] = '\0';
    } else {
        out[out_size - 1] = '\0';
    }
    return true;
}

static FILE *g_voice_file = NULL;
static unsigned long g_voice_packets = 0;
static unsigned long g_voice_device_packets = 0;

static void voice_callback(LONG handle, char *buf, DWORD size, BYTE flag,
                           void *user) {
    (void)handle;
    (void)user;
    g_voice_packets++;
    if (flag == 1) {
        g_voice_device_packets++;
    }
    if (g_voice_file != NULL && flag == 1) {
        fwrite(buf, 1, size, g_voice_file);
    }
    if (g_voice_packets == 1 || (g_voice_packets % 100) == 0) {
        printf("[config-ezviz-cshic] voice packet %lu: size=%lu flag=%u\n",
               g_voice_packets, (unsigned long)size, flag);
    }
}

static int set_rtsp_service(LONG user_id, int enable, bool dry_run) {
    if (g_sdk.STDXMLConfig == NULL) {
        fprintf(stderr,
                "[config-ezviz-cshic] SDK has no NET_DVR_STDXMLConfig; cannot "
                "change the RTSP service\n");
        return 1;
    }
    char current[65536];
    if (!stdxml_request(user_id,
                        "GET /ISAPI/EZVIZ/IPC/System/servicesSwitch?format=json\r\n",
                        current, sizeof(current))) {
        return 1;
    }
    printf("[config-ezviz-cshic] current servicesSwitch:\n%s\n", current);
    char *p = strstr(current, "\"rtsp\"");
    if (p == NULL) {
        fprintf(stderr,
                "[config-ezviz-cshic] servicesSwitch JSON has no \"rtsp\" field\n");
        return 1;
    }
    char *colon = strchr(p, ':');
    if (colon == NULL) {
        fprintf(stderr,
                "[config-ezviz-cshic] malformed servicesSwitch JSON\n");
        return 1;
    }
    char *v = colon + 1;
    while (*v != '\0' && isspace((unsigned char)*v)) {
        v++;
    }
    if (*v != '0' && *v != '1') {
        fprintf(stderr,
                "[config-ezviz-cshic] unexpected rtsp value in servicesSwitch\n");
        return 1;
    }
    printf("[config-ezviz-cshic] current rtsp=%c; planned rtsp=%d\n", *v,
           enable ? 1 : 0);
    if (dry_run) {
        printf("[config-ezviz-cshic] dry run; no servicesSwitch write.\n");
        return 0;
    }
    if ((*v == '1') == (enable != 0)) {
        printf("[config-ezviz-cshic] RTSP already in the requested state.\n");
        return 0;
    }
    *v = enable ? '1' : '0';
    char *request = malloc(strlen(current) + 128);
    if (request == NULL) {
        fprintf(stderr, "[config-ezviz-cshic] out of memory\n");
        return 1;
    }
    snprintf(request, strlen(current) + 128,
             "PUT /ISAPI/EZVIZ/IPC/System/servicesSwitch?format=json\r\n%s\r\n",
             current);
    char response[65536];
    if (!stdxml_request(user_id, request, response, sizeof(response))) {
        free(request);
        return 1;
    }
    free(request);
    printf("[config-ezviz-cshic] servicesSwitch write accepted.\n");
    sleep(2);
    if (stdxml_request(user_id,
                       "GET /ISAPI/EZVIZ/IPC/System/servicesSwitch?format=json\r\n",
                       response, sizeof(response))) {
        printf("[config-ezviz-cshic] current servicesSwitch after write:\n%s\n",
               response);
    } else {
        printf("[config-ezviz-cshic] servicesSwitch read-back failed.\n");
    }
    return 0;
}

static void print_planned_stream(const BYTE *current, const options_t *opt) {
    static const int offsets[] = {COMP_OFF_MAIN, COMP_OFF_SUB};
    static const char *labels[] = {"main", "sub"};
    printf("[config-ezviz-cshic] planned stream configuration:\n");
    for (int channel = 0; channel < 2; channel++) {
        int off = offsets[channel];
        const BYTE *b = current + off;
        int enc = channel == 0 && opt->main_encoding_set ? opt->main_encoding
                  : channel == 1 && opt->sub_encoding_set ? opt->sub_encoding
                  : b[COMP_OFF_VIDEO_ENC];
        int res = channel == 0 && opt->main_resolution_set ? opt->main_resolution
                  : channel == 1 && opt->sub_resolution_set ? opt->sub_resolution
                  : b[COMP_OFF_RESOLUTION];
        int fps_code = channel == 0 && opt->main_fps_set ? opt->main_fps_code
                       : channel == 1 && opt->sub_fps_set ? opt->sub_fps_code
                       : (int)get_le32(current, (size_t)off + COMP_OFF_FRAMERATE);
        int bitrate_type = channel == 0 && opt->main_bitrate_control_set
                               ? opt->main_bitrate_control
                           : channel == 1 && opt->sub_bitrate_control_set
                               ? opt->sub_bitrate_control
                               : b[COMP_OFF_BITRATE_TYPE];
        int bitrate_code = channel == 0 && opt->main_max_bitrate_set
                               ? opt->main_bitrate_code
                           : channel == 1 && opt->sub_max_bitrate_set
                               ? opt->sub_bitrate_code
                               : (int)get_le32(current, (size_t)off + COMP_OFF_BITRATE);
        int iframe = channel == 0 && opt->main_iframe_set ? opt->main_iframe
                     : channel == 1 && opt->sub_iframe_set ? opt->sub_iframe
                     : (int)get_le16(current, (size_t)off + COMP_OFF_IFRAME);
        int quality = channel == 0 && opt->main_quality_set ? opt->main_quality
                      : channel == 1 && opt->sub_quality_set ? opt->sub_quality
                      : b[COMP_OFF_QUALITY];
        printf("  %s: %s %s %d fps %s %d kbps I-frame %d quality %s (%d)\n",
               labels[channel], encoding_name(enc),
               resolution_name(channel, res), fps_from_code(fps_code),
               bitrate_control_name(bitrate_type),
               bitrate_from_code(bitrate_code), iframe,
               quality_name(quality), quality);
    }
}

static void usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage:\n"
        "  %s [OPTIONS]\n"
        "\n"
        "Modes:\n"
        "  (no --stream, no --mic-volume, no --logo, no --osd-*)\n"
        "                         Network provisioning; requires the network settings below\n"
        "  --stream               Configure video encoding only; no network/NTP writes\n"
        "  --mic-volume N         Set microphone input volume (0..100) and exit; no\n"
        "                         network/NTP/stream writes\n"
        "  --speaker-volume N     Set speaker output volume (0..100) and exit\n"
        "  --logo 0|1             Enable/disable the top-left logo overlay and exit;\n"
        "                         no network/NTP/stream writes\n"
        "  --osd-*                Move/resize the date/time OSD and exit; no\n"
        "                         network/NTP/stream writes\n"
        "\n"
        "Audio input (standalone, with --mic-volume N):\n"
        "  --mic-volume N         Microphone input volume, 0..100 (aliases:\n"
        "                         --audio-volume, --audio-input-volume)\n"
        "\n"
        "Speaker output (standalone, with --speaker-volume N):\n"
        "  --speaker-volume N     Speaker output volume, 0..100 (aliases:\n"
        "                         --audioout-volume)\n"
        "\n"
        "Audio alarm profile (standalone, optional):\n"
        "  --audio-alarm-get      Read the AudioAlarm profile and capabilities\n"
        "  --audio-alarm-id N     Set audioID (test values 0,1,2,3)\n"
        "  --audio-alarm-volume N Set audioVolume (1..100)\n"
        "  --audio-alarm-times N  Set alarmTimes (1..50)\n"
        "  --audio-alarm-test-id N  Trigger /AudioAlarm/<N>/test (PUT)\n"
        "\n"
        "Voice talk (standalone diagnostic):\n"
        "  --voice-probe          Open the Hikvision voice channel, write received\n"
        "                         audio to /tmp/ezviz-voice.raw, then close it\n"
        "  --voice-volume N       Host playback volume for the voice channel\n"
        "                         (0..65535; default 0 = muted)\n"
        "\n"
        "ISAPI GET (standalone diagnostic):\n"
        "  --isapi-get PATH       GET an ISAPI path (e.g. /ISAPI/System/Network/interfaces/1)\n"
        "\n"
        "RTSP service (standalone, with --rtsp 0|1):\n"
        "  --rtsp 0|1             Enable or disable the camera's RTSP service\n"
        "                         (servicesSwitch; not the stream codec)\n"
        "\n"
        "Logo overlay (standalone, with --logo 0|1):\n"
        "  --logo 0|1             Enable (1) or disable (0) the logo overlay\n"
        "                         (alias: --logo-overlay); it is not the OSD channel\n"
        "                         name and applies to both streams\n"
        "\n"
        "OSD timestamp (standalone, with --osd-*):\n"
        "  --osd-time 0|1         Show/hide the date/time overlay\n"
        "  --osd-x N              Timestamp X position in pixels (0..65535)\n"
        "  --osd-y N              Timestamp Y position in pixels (0..65535)\n"
        "  --osd-font-size N      Font size 0..8, or 255 for adaptive\n"
        "                         (0=16px, 4=24px, 3=48px; 255=adaptive;\n"
        "                         CS-H1c ignores values other than 255)\n"
        "  --osd-align N          0=auto, 1=right, 2=center, 3=boundary,\n"
        "                         4=all right, 5=all left\n"
        "  --osd-date-format FMT  YYYY-MM-DD, MM-DD-YYYY, DD-MM-YYYY,\n"
        "                         MM/DD/YYYY, YYYY/MM/DD or DD/MM/YYYY\n"
        "                         (OSD time is set to 24h; no milliseconds)\n"
        "  --osd-weekday 0|1     Show/hide the weekday in parentheses\n"
        "  --osd-color white|black|auto\n"
        "                         Force OSD text color (default: auto)\n"
        "  --dst 0|1             Enable/disable daylight saving; affects the\n"
        "                         (W)/(S) winter/summer indicator\n"
        "  --osd-label TEXT      Show TEXT as the channel name at the top-right\n"
        "                         (aliases: --osd-text, --test; max 31 characters)\n"
        "\n"
        "Network provisioning (without --stream):\n"
        "  --wifi-only            AP setup mode: write only WiFi_CFG; skip the\n"
        "                         NETCFG/NTP reads and writes (camera in setup AP)\n"
        "  --wifi-dhcp            With --wifi-only: use DHCP for the initial join\n"
        "                         instead of the static WiFi fields (alias: --dhcp);\n"
        "                         --fixip/--netmask/--gateway/--dns* are optional\n"
        "  --oldssid SSID         Current SSID reported by the camera (safety check)\n"
        "  --newssid SSID         Target 2.4 GHz SSID\n"
        "  --newwpapsk PSK        Target WPA/WPA2 passphrase (8..63 characters)\n"
        "  --preserve-psk         Keep the camera's existing WiFi PSK instead of --newwpapsk\n"
        "  --vericode CODE        Camera device verification code (local admin password)\n"
        "  --fixip IPv4           New static IPv4 address\n"
        "  --netmask IPv4         New subnet mask\n"
        "  --gateway IPv4         New gateway\n"
        "  --dns1 IPv4            Primary DNS\n"
        "  --dns2 IPv4            Secondary DNS\n"
        "\n"
        "Time/NTP (network mode, optional):\n"
        "  --ntpserver HOST       NTP server, IPv4 or hostname (alias: --timeserver)\n"
        "  --timezone UTC-05:00   UTC offset, e.g. UTC-05:00, UTC+05:30, -5\n"
        "  --ntp-enable 0|1       Enable NTP (default: 1 when an NTP option is used)\n"
        "  --ntp-interval MIN     NTP poll interval (default: keep current)\n"
        "  --ntp-port PORT        NTP server port (default: keep current)\n"
        "\n"
        "Stream settings (with --stream; at least one required):\n"
        "  --main-encoding h264|h265     Main stream codec (CS-H1c: h264 only)\n"
        "  --main-resolution WxH         Main resolution (1920x1080, 1280x720, 704x480)\n"
        "  --main-fps FPS                Main frame rate (1,2,4,6,8,10,12,15)\n"
        "  --main-bitrate-control cbr|vbr\n"
        "  --main-max-bitrate KBPS       Main max bitrate (max 1024)\n"
        "  --main-iframe N               Main I-frame interval (frames)\n"
        "  --main-quality best|better|good|general|low|bad (or 0..5)\n"
        "  --sub-encoding h264|h265      Sub stream codec (CS-H1c: h264 only)\n"
        "  --sub-resolution WxH          Sub resolution (704x480, 352x240)\n"
        "  --sub-fps FPS                 Sub frame rate (1,2,4,6,8,10,12,15,16,18,20,22)\n"
        "  --sub-bitrate-control cbr|vbr\n"
        "  --sub-max-bitrate KBPS        Sub max bitrate (max 768)\n"
        "  --sub-iframe N                Sub I-frame interval (frames)\n"
        "  --sub-quality best|better|good|general|low|bad (or 0..5)\n"
        "\n"
        "SDK connection:\n"
        "  --ip IPv4              Current camera address (alias: --host; default 192.168.8.1)\n"
        "  --port PORT            HCNetSDK command port (default: 8000; 8443 with --https 1)\n"
        "  --https 0|1            Use TLS on the SDK connection (default: 0, or 1 if port=8443)\n"
        "  --user USER            HCNetSDK login user (default: admin)\n"
        "  --sdk-dir DIR          Directory containing libhcnetsdk.so (auto-detected if omitted)\n"
        "\n"
        "Behaviour:\n"
        "  --with-reboot          Reboot after writing (default: off; the camera\n"
        "                         may reboot itself after a WiFi change)\n"
        "  --reboot               Alias for --with-reboot\n"
        "  --no-reboot            Explicitly do not reboot (default)\n"
        "  --dry-run              Read and validate only; do not write or reboot\n"
        "  --force                Skip the --oldssid safety check (network mode)\n"
        "  --verbose              Print extra diagnostics and SDK logging\n"
        "  -h, --help             Show this help\n"
        "  --version              Show version\n"
        "\n"
        "CS-H1c limits from the camera's AudioVideoCompressInfo ability:\n"
        "  H.264 only; main up to 1920x1080/15 fps/1024 kbps; sub up to 704x480/22 fps/768 kbps.\n"
        "  H.256 is not a codec. H.265, 2560x1440, main 20 fps and 2048 kbps are not\n"
        "  supported by this model. The tool rejects unsupported values before writing.\n"
        "\n"
        "The network mode writes WiFi, NET_DVR_NETCFG_V30 and optionally NTP.\n"
        "The --stream mode writes only NET_DVR_COMPRESSIONCFG_V30 (main/sub).\n"
        "The --mic-volume mode writes only NET_DVR_AUDIO_INPUT_PARAM.\n"
        "The --logo mode writes only NET_DVR_LOGO_OVERLAYCFG.\n"
        "The --osd-* mode writes only NET_DVR_PICCFG_V30.\n"
        "\n"
        "Example (AP mode, host already connected to the camera AP):\n"
        "  %s \\\n"
        "    --oldssid 'EZVIZ_BK1622803' \\\n"
        "    --newssid 'qwertzu_cam2.4' \\\n"
        "    --newwpapsk '<wpa-psk>' \\\n"
        "    --vericode '<device-code>' \\\n"
        "    --fixip 192.168.10.110 \\\n"
        "    --netmask 255.255.255.0 \\\n"
        "    --gateway 192.168.10.1 \\\n"
        "    --dns1 192.168.10.254 --dns2 192.168.10.254 \\\n"
        "    --ntpserver 192.168.10.1 --timezone 'UTC-05:00'\n"
        "\n"
        "Example (provisioned camera, TLS-only SDK access, keep existing PSK):\n"
        "  %s --ip 192.168.10.110 --port 8443 --https 1 \\\n"
        "    --oldssid 'qwertzu_cam2.4' --newssid 'qwertzu_cam2.4' \\\n"
        "    --preserve-psk --vericode '<device-code>' \\\n"
        "    --fixip 192.168.10.110 --netmask 255.255.255.0 \\\n"
        "    --gateway 192.168.10.1 \\\n"
        "    --dns1 192.168.10.254 --dns2 192.168.10.254 \\\n"
        "    --ntpserver 192.168.10.1 --timezone 'UTC-05:00'\n"
        "\n"
        "Example (stream mode, closest supported profile; add --dry-run to inspect):\n"
        "  %s --stream --ip 192.168.10.110 --port 8443 --https 1 \\\n"
        "    --vericode '<device-code>' \\\n"
        "    --main-encoding h264 --main-resolution 1920x1080 --main-fps 15 \\\n"
        "    --main-bitrate-control vbr --main-max-bitrate 1024 --main-iframe 5 \\\n"
        "    --main-quality general \\\n"
        "    --sub-encoding h264 --sub-resolution 704x480 --sub-fps 10 \\\n"
        "    --sub-bitrate-control vbr --sub-max-bitrate 512 --sub-iframe 4 \\\n"
        "    --sub-quality better\n"
        "\n"
        "Example (microphone input volume 100):\n"
        "  %s --mic-volume 100 --ip 192.168.10.110 --port 8443 --https 1 \\\n"
        "    --vericode '<device-code>'\n"
        "\n"
        "Example (logo overlay off):\n"
        "  %s --logo 0 --ip 192.168.10.110 --port 8443 --https 1 \\\n"
        "    --vericode '<device-code>'\n"
        "\n"
        "Example (date/time top-left, smaller):\n"
        "  %s --osd-time 1 --osd-date-format DD/MM/YYYY --osd-y 16 \\\n"
        "    --ip 192.168.10.110 --port 8443 --https 1 \\\n"
        "    --vericode '<device-code>'\n"
        "\n"
        "Example (top-right text 'cam 110'):\n"
        "  %s --osd-label \"cam 110\" --ip 192.168.10.110 --port 8443 --https 1 \\\n"
        "    --vericode '<device-code>'\n",
        prog, prog, prog, prog, prog, prog, prog, prog);
}

enum {
    OPT_STREAM = 900,
    OPT_WIFI_ONLY,
    OPT_WIFI_DHCP,
    OPT_RTSP,
    OPT_ISAPI_GET,
    OPT_MIC_VOLUME,
    OPT_SPEAKER_VOLUME,
    OPT_AUDIO_ALARM_GET,
    OPT_AUDIO_ALARM_ID,
    OPT_AUDIO_ALARM_VOLUME,
    OPT_AUDIO_ALARM_TIMES,
    OPT_AUDIO_ALARM_TEST,
    OPT_VOICE_PROBE,
    OPT_VOICE_VOLUME,
    OPT_LOGO,
    OPT_OSD_TIME,
    OPT_OSD_X,
    OPT_OSD_Y,
    OPT_OSD_FONT,
    OPT_OSD_ALIGN,
    OPT_OSD_DATE,
    OPT_OSD_WEEKDAY,
    OPT_OSD_COLOR,
    OPT_DST,
    OPT_OSD_TEXT,
    OPT_MAIN_ENCODING,
    OPT_MAIN_RESOLUTION,
    OPT_MAIN_FPS,
    OPT_MAIN_BITRATE_CONTROL,
    OPT_MAIN_MAX_BITRATE,
    OPT_MAIN_IFRAME,
    OPT_MAIN_QUALITY,
    OPT_SUB_ENCODING,
    OPT_SUB_RESOLUTION,
    OPT_SUB_FPS,
    OPT_SUB_BITRATE_CONTROL,
    OPT_SUB_MAX_BITRATE,
    OPT_SUB_IFRAME,
    OPT_SUB_QUALITY,
    OPT_NTPSERVER = 1000,
    OPT_TIMEZONE,
    OPT_NTP_ENABLE,
    OPT_NTP_INTERVAL,
    OPT_NTP_PORT,
};

static int parse_options(int argc, char **argv, options_t *opt) {
    static const struct option long_opts[] = {
        {"ip", required_argument, NULL, 'H'},
        {"host", required_argument, NULL, 'H'},
        {"stream", no_argument, NULL, OPT_STREAM},
        {"wifi-only", no_argument, NULL, OPT_WIFI_ONLY},
        {"ap-setup", no_argument, NULL, OPT_WIFI_ONLY},
        {"wifi-dhcp", no_argument, NULL, OPT_WIFI_DHCP},
        {"dhcp", no_argument, NULL, OPT_WIFI_DHCP},
        {"rtsp", required_argument, NULL, OPT_RTSP},
        {"isapi-get", required_argument, NULL, OPT_ISAPI_GET},
        {"mic-volume", required_argument, NULL, OPT_MIC_VOLUME},
        {"audio-volume", required_argument, NULL, OPT_MIC_VOLUME},
        {"audio-input-volume", required_argument, NULL, OPT_MIC_VOLUME},
        {"speaker-volume", required_argument, NULL, OPT_SPEAKER_VOLUME},
        {"audioout-volume", required_argument, NULL, OPT_SPEAKER_VOLUME},
        {"audio-alarm-get", no_argument, NULL, OPT_AUDIO_ALARM_GET},
        {"audio-alarm-id", required_argument, NULL, OPT_AUDIO_ALARM_ID},
        {"audio-alarm-volume", required_argument, NULL, OPT_AUDIO_ALARM_VOLUME},
        {"audio-alarm-times", required_argument, NULL, OPT_AUDIO_ALARM_TIMES},
        {"audio-alarm-test-id", required_argument, NULL, OPT_AUDIO_ALARM_TEST},
        {"voice-probe", no_argument, NULL, OPT_VOICE_PROBE},
        {"voice-volume", required_argument, NULL, OPT_VOICE_VOLUME},
        {"logo", required_argument, NULL, OPT_LOGO},
        {"logo-overlay", required_argument, NULL, OPT_LOGO},
        {"osd-time", required_argument, NULL, OPT_OSD_TIME},
        {"osd-x", required_argument, NULL, OPT_OSD_X},
        {"osd-y", required_argument, NULL, OPT_OSD_Y},
        {"osd-font-size", required_argument, NULL, OPT_OSD_FONT},
        {"osd-align", required_argument, NULL, OPT_OSD_ALIGN},
        {"osd-date-format", required_argument, NULL, OPT_OSD_DATE},
        {"osd-weekday", required_argument, NULL, OPT_OSD_WEEKDAY},
        {"osd-color", required_argument, NULL, OPT_OSD_COLOR},
        {"dst", required_argument, NULL, OPT_DST},
        {"osd-text", required_argument, NULL, OPT_OSD_TEXT},
        {"osd-label", required_argument, NULL, OPT_OSD_TEXT},
        {"test", required_argument, NULL, OPT_OSD_TEXT},
        {"main-encoding", required_argument, NULL, OPT_MAIN_ENCODING},
        {"main-resolution", required_argument, NULL, OPT_MAIN_RESOLUTION},
        {"main-fps", required_argument, NULL, OPT_MAIN_FPS},
        {"main-bitrate-control", required_argument, NULL, OPT_MAIN_BITRATE_CONTROL},
        {"main-max-bitrate", required_argument, NULL, OPT_MAIN_MAX_BITRATE},
        {"main-iframe", required_argument, NULL, OPT_MAIN_IFRAME},
        {"main-quality", required_argument, NULL, OPT_MAIN_QUALITY},
        {"sub-encoding", required_argument, NULL, OPT_SUB_ENCODING},
        {"sub-resolution", required_argument, NULL, OPT_SUB_RESOLUTION},
        {"sub-fps", required_argument, NULL, OPT_SUB_FPS},
        {"sub-bitrate-control", required_argument, NULL, OPT_SUB_BITRATE_CONTROL},
        {"sub-max-bitrate", required_argument, NULL, OPT_SUB_MAX_BITRATE},
        {"sub-iframe", required_argument, NULL, OPT_SUB_IFRAME},
        {"sub-quality", required_argument, NULL, OPT_SUB_QUALITY},
        {"port", required_argument, NULL, 'P'},
        {"https", required_argument, NULL, 'S'},
        {"user", required_argument, NULL, 'u'},
        {"vericode", required_argument, NULL, 'v'},
        {"oldssid", required_argument, NULL, 'o'},
        {"newssid", required_argument, NULL, 'n'},
        {"newwpapsk", required_argument, NULL, 'w'},
        {"preserve-psk", no_argument, NULL, 'K'},
        {"fixip", required_argument, NULL, 'f'},
        {"netmask", required_argument, NULL, 'm'},
        {"gateway", required_argument, NULL, 'g'},
        {"dns1", required_argument, NULL, '1'},
        {"dns2", required_argument, NULL, '2'},
        {"ntpserver", required_argument, NULL, OPT_NTPSERVER},
        {"timeserver", required_argument, NULL, OPT_NTPSERVER},
        {"timezone", required_argument, NULL, OPT_TIMEZONE},
        {"ntp-enable", required_argument, NULL, OPT_NTP_ENABLE},
        {"ntp-interval", required_argument, NULL, OPT_NTP_INTERVAL},
        {"ntp-port", required_argument, NULL, OPT_NTP_PORT},
        {"with-reboot", no_argument, NULL, 'r'},
        {"reboot", no_argument, NULL, 'r'},
        {"no-reboot", no_argument, NULL, 'R'},
        {"dry-run", no_argument, NULL, 'd'},
        {"force", no_argument, NULL, 'F'},
        {"sdk-dir", required_argument, NULL, 's'},
        {"verbose", no_argument, NULL, 'V'},
        {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, 'j'},
        {NULL, 0, NULL, 0}
    };

    memset(opt, 0, sizeof(*opt));
    opt->host = "192.168.8.1";
    opt->port = 0;
    opt->user = "admin";
    opt->reboot = false;

    int c;
    while ((c = getopt_long(argc, argv, "h", long_opts, NULL)) != -1) {
        switch (c) {
            case 'H': opt->host = optarg; break;
            case 'P':
                opt->port = atoi(optarg);
                opt->port_set = true;
                break;
            case 'S':
                if (strcmp(optarg, "0") == 0) {
                    opt->https = false;
                } else if (strcmp(optarg, "1") == 0) {
                    opt->https = true;
                } else {
                    fprintf(stderr, "[config-ezviz-cshic] --https expects 0 or 1\n");
                    return -1;
                }
                opt->https_set = true;
                break;
            case 'u': opt->user = optarg; break;
            case 'v': opt->vericode = optarg; break;
            case 'o': opt->oldssid = optarg; break;
            case 'n': opt->newssid = optarg; break;
            case 'w': opt->newwpapsk = optarg; break;
            case 'K': opt->preserve_psk = true; break;
            case 'f': opt->fixip = optarg; break;
            case 'm': opt->netmask = optarg; break;
            case 'g': opt->gateway = optarg; break;
            case '1': opt->dns1 = optarg; break;
            case '2': opt->dns2 = optarg; break;
            case OPT_STREAM: opt->stream_mode = true; break;
            case OPT_WIFI_ONLY: opt->wifi_only = true; break;
            case OPT_WIFI_DHCP: opt->wifi_dhcp = true; break;
            case OPT_RTSP: {
                if (strcmp(optarg, "0") != 0 && strcmp(optarg, "1") != 0) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --rtsp; use 0 or 1\n");
                    return -1;
                }
                opt->rtsp_enable = optarg[0] == '1' ? 1 : 0;
                opt->rtsp_set = true;
                break;
            }
            case OPT_ISAPI_GET: {
                opt->isapi_path = optarg;
                opt->isapi_get = true;
                break;
            }
            case OPT_MIC_VOLUME: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 0 || value > 100) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --mic-volume (0..100)\n");
                    return -1;
                }
                opt->mic_volume = (int)value;
                opt->mic_volume_set = true;
                break;
            }
            case OPT_SPEAKER_VOLUME: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 0 || value > 100) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --speaker-volume (0..100)\n");
                    return -1;
                }
                opt->speaker_volume = (int)value;
                opt->speaker_volume_set = true;
                break;
            }
            case OPT_AUDIO_ALARM_GET:
                opt->audio_alarm_get = true;
                break;
            case OPT_AUDIO_ALARM_ID: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 0 || value > 255) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --audio-alarm-id\n");
                    return -1;
                }
                opt->audio_alarm_id = (int)value;
                opt->audio_alarm_id_set = true;
                break;
            }
            case OPT_AUDIO_ALARM_VOLUME: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 1 || value > 100) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --audio-alarm-volume (1..100)\n");
                    return -1;
                }
                opt->audio_alarm_volume = (int)value;
                opt->audio_alarm_volume_set = true;
                break;
            }
            case OPT_AUDIO_ALARM_TIMES: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 1 || value > 50) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --audio-alarm-times (1..50)\n");
                    return -1;
                }
                opt->audio_alarm_times = (int)value;
                opt->audio_alarm_times_set = true;
                break;
            }
            case OPT_AUDIO_ALARM_TEST: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 0 || value > 255) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --audio-alarm-test-id\n");
                    return -1;
                }
                opt->audio_alarm_test_id = (int)value;
                opt->audio_alarm_test_set = true;
                break;
            }
            case OPT_VOICE_PROBE:
                opt->voice_probe = true;
                break;
            case OPT_VOICE_VOLUME: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 0 || value > 65535) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --voice-volume (0..65535)\n");
                    return -1;
                }
                opt->voice_volume = (int)value;
                opt->voice_volume_set = true;
                break;
            }
            case OPT_LOGO: {
                if (strcmp(optarg, "0") != 0 && strcmp(optarg, "1") != 0) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --logo; use 0 or 1\n");
                    return -1;
                }
                opt->logo_enable = optarg[0] == '1' ? 1 : 0;
                opt->logo_set = true;
                break;
            }
            case OPT_OSD_TIME: {
                if (strcmp(optarg, "0") != 0 && strcmp(optarg, "1") != 0) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --osd-time; use 0 or 1\n");
                    return -1;
                }
                opt->osd_time = optarg[0] == '1' ? 1 : 0;
                opt->osd_time_set = true;
                break;
            }
            case OPT_OSD_X:
            case OPT_OSD_Y: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 0 || value > 65535) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --osd-x/--osd-y (0..65535)\n");
                    return -1;
                }
                if (c == OPT_OSD_X) {
                    opt->osd_x = (int)value;
                    opt->osd_x_set = true;
                } else {
                    opt->osd_y = (int)value;
                    opt->osd_y_set = true;
                }
                break;
            }
            case OPT_OSD_FONT: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' ||
                    !((value >= 0 && value <= 8) || value == 255)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --osd-font-size; use 0..8 or 255\n");
                    return -1;
                }
                opt->osd_font = (int)value;
                opt->osd_font_set = true;
                break;
            }
            case OPT_OSD_ALIGN: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 0 || value > 5) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --osd-align (0..5)\n");
                    return -1;
                }
                opt->osd_align = (int)value;
                opt->osd_align_set = true;
                break;
            }
            case OPT_OSD_DATE: {
                int code;
                if (strcasecmp(optarg, "YYYY-MM-DD") == 0) code = 0;
                else if (strcasecmp(optarg, "MM-DD-YYYY") == 0) code = 1;
                else if (strcasecmp(optarg, "DD-MM-YYYY") == 0) code = 2;
                else if (strcasecmp(optarg, "MM/DD/YYYY") == 0) code = 6;
                else if (strcasecmp(optarg, "YYYY/MM/DD") == 0) code = 7;
                else if (strcasecmp(optarg, "DD/MM/YYYY") == 0) code = 8;
                else {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --osd-date-format; use "
                            "YYYY-MM-DD, MM-DD-YYYY, DD-MM-YYYY, MM/DD/YYYY, "
                            "YYYY/MM/DD or DD/MM/YYYY\n");
                    return -1;
                }
                opt->osd_date = code;
                opt->osd_date_set = true;
                break;
            }
            case OPT_OSD_WEEKDAY: {
                if (strcmp(optarg, "0") != 0 && strcmp(optarg, "1") != 0) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --osd-weekday; use 0 or 1\n");
                    return -1;
                }
                opt->osd_weekday = optarg[0] == '1' ? 1 : 0;
                opt->osd_weekday_set = true;
                break;
            }
            case OPT_OSD_COLOR: {
                if (strcasecmp(optarg, "white") == 0) opt->osd_color = 1;
                else if (strcasecmp(optarg, "black") == 0) opt->osd_color = 2;
                else if (strcasecmp(optarg, "auto") == 0) opt->osd_color = 0;
                else {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --osd-color; use white, black or auto\n");
                    return -1;
                }
                opt->osd_color_set = true;
                break;
            }
            case OPT_DST: {
                if (strcmp(optarg, "0") != 0 && strcmp(optarg, "1") != 0) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --dst; use 0 or 1\n");
                    return -1;
                }
                opt->dst_enable = optarg[0] == '1' ? 1 : 0;
                opt->dst_set = true;
                break;
            }
            case OPT_OSD_TEXT: {
                if (strlen(optarg) >= CHANNEL_NAME_LEN) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] --osd-text is too long (max %d chars)\n",
                            CHANNEL_NAME_LEN - 1);
                    return -1;
                }
                opt->osd_text = optarg;
                opt->osd_text_set = true;
                break;
            }
            case OPT_MAIN_ENCODING: {
                int code;
                if (!parse_stream_encoding(optarg, &code)) {
                    if (strcasecmp(optarg, "h256") == 0) {
                        fprintf(stderr,
                                "[config-ezviz-cshic] H.256 is not a codec; "
                                "CS-H1c supports only H.264 (h264)\n");
                    } else {
                        fprintf(stderr,
                                "[config-ezviz-cshic] invalid --main-encoding '%s'; "
                                "use h264 or h265 (CS-H1c supports only H.264)\n",
                                optarg);
                    }
                    return -1;
                }
                if (code != STREAM_CODEC_H264) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] --main-encoding h265 is not "
                            "supported by this CS-H1c; its encode ability lists "
                            "H.264 only\n");
                    return -1;
                }
                opt->main_encoding = code;
                opt->main_encoding_set = true;
                break;
            }
            case OPT_MAIN_RESOLUTION: {
                int code;
                if (!find_resolution(optarg, g_main_resolutions,
                                     sizeof(g_main_resolutions) / sizeof(g_main_resolutions[0]),
                                     &code)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] main resolution '%s' is not "
                            "supported; allowed: 1920x1080, 1280x720, 704x480\n",
                            optarg);
                    return -1;
                }
                opt->main_resolution = code;
                opt->main_resolution_set = true;
                break;
            }
            case OPT_MAIN_FPS: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                int code;
                if (end == optarg || *end != '\0' || value < 1 ||
                    !find_frame_rate((int)value, &code) ||
                    !channel_allows_fps(0, code)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] main fps %s is not supported; "
                            "allowed: 1,2,4,6,8,10,12,15\n", optarg);
                    return -1;
                }
                opt->main_fps = (int)value;
                opt->main_fps_code = code;
                opt->main_fps_set = true;
                break;
            }
            case OPT_MAIN_BITRATE_CONTROL: {
                int value;
                if (!parse_bitrate_control(optarg, &value)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --main-bitrate-control; "
                            "use cbr or vbr\n");
                    return -1;
                }
                opt->main_bitrate_control = value;
                opt->main_bitrate_control_set = true;
                break;
            }
            case OPT_MAIN_MAX_BITRATE: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                int code;
                if (end == optarg || *end != '\0' || value < 1 ||
                    !find_bitrate((int)value, &code)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] --main-max-bitrate %s is not a "
                            "supported discrete bitrate (examples: 512, 768, 1024)\n",
                            optarg);
                    return -1;
                }
                if (value > channel_max_bitrate(0)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] --main-max-bitrate %ld exceeds "
                            "the CS-H1c main-stream maximum of %d kbps\n",
                            value, channel_max_bitrate(0));
                    return -1;
                }
                opt->main_max_bitrate = (int)value;
                opt->main_bitrate_code = code;
                opt->main_max_bitrate_set = true;
                break;
            }
            case OPT_MAIN_IFRAME: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 1 || value > 65535) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --main-iframe (1..65535)\n");
                    return -1;
                }
                opt->main_iframe = (int)value;
                opt->main_iframe_set = true;
                break;
            }
            case OPT_MAIN_QUALITY: {
                int value;
                if (!parse_quality(optarg, &value)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --main-quality '%s'; "
                            "use best, better, good, general, low, bad or 0..5\n",
                            optarg);
                    return -1;
                }
                opt->main_quality = value;
                opt->main_quality_set = true;
                break;
            }
            case OPT_SUB_ENCODING: {
                int code;
                if (!parse_stream_encoding(optarg, &code)) {
                    if (strcasecmp(optarg, "h256") == 0) {
                        fprintf(stderr,
                                "[config-ezviz-cshic] H.256 is not a codec; "
                                "CS-H1c supports only H.264 (h264)\n");
                    } else {
                        fprintf(stderr,
                                "[config-ezviz-cshic] invalid --sub-encoding '%s'; "
                                "use h264 or h265 (CS-H1c supports only H.264)\n",
                                optarg);
                    }
                    return -1;
                }
                if (code != STREAM_CODEC_H264) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] --sub-encoding h265 is not "
                            "supported by this CS-H1c; its encode ability lists "
                            "H.264 only\n");
                    return -1;
                }
                opt->sub_encoding = code;
                opt->sub_encoding_set = true;
                break;
            }
            case OPT_SUB_RESOLUTION: {
                int code;
                if (!find_resolution(optarg, g_sub_resolutions,
                                     sizeof(g_sub_resolutions) / sizeof(g_sub_resolutions[0]),
                                     &code)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] sub resolution '%s' is not "
                            "supported; allowed: 704x480, 352x240\n", optarg);
                    return -1;
                }
                opt->sub_resolution = code;
                opt->sub_resolution_set = true;
                break;
            }
            case OPT_SUB_FPS: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                int code;
                if (end == optarg || *end != '\0' || value < 1 ||
                    !find_frame_rate((int)value, &code) ||
                    !channel_allows_fps(1, code)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] sub fps %s is not supported; "
                            "allowed: 1,2,4,6,8,10,12,15,16,18,20,22\n", optarg);
                    return -1;
                }
                opt->sub_fps = (int)value;
                opt->sub_fps_code = code;
                opt->sub_fps_set = true;
                break;
            }
            case OPT_SUB_BITRATE_CONTROL: {
                int value;
                if (!parse_bitrate_control(optarg, &value)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --sub-bitrate-control; "
                            "use cbr or vbr\n");
                    return -1;
                }
                opt->sub_bitrate_control = value;
                opt->sub_bitrate_control_set = true;
                break;
            }
            case OPT_SUB_MAX_BITRATE: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                int code;
                if (end == optarg || *end != '\0' || value < 1 ||
                    !find_bitrate((int)value, &code)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] --sub-max-bitrate %s is not a "
                            "supported discrete bitrate (examples: 256, 512, 768)\n",
                            optarg);
                    return -1;
                }
                if (value > channel_max_bitrate(1)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] --sub-max-bitrate %ld exceeds "
                            "the CS-H1c sub-stream maximum of %d kbps\n",
                            value, channel_max_bitrate(1));
                    return -1;
                }
                opt->sub_max_bitrate = (int)value;
                opt->sub_bitrate_code = code;
                opt->sub_max_bitrate_set = true;
                break;
            }
            case OPT_SUB_IFRAME: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 1 || value > 65535) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --sub-iframe (1..65535)\n");
                    return -1;
                }
                opt->sub_iframe = (int)value;
                opt->sub_iframe_set = true;
                break;
            }
            case OPT_SUB_QUALITY: {
                int value;
                if (!parse_quality(optarg, &value)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --sub-quality '%s'; "
                            "use best, better, good, general, low, bad or 0..5\n",
                            optarg);
                    return -1;
                }
                opt->sub_quality = value;
                opt->sub_quality_set = true;
                break;
            }
            case OPT_NTPSERVER: opt->ntpserver = optarg; break;
            case OPT_TIMEZONE:
                if (!parse_timezone(optarg, &opt->tz_hours, &opt->tz_minutes)) {
                    fprintf(stderr,
                            "[config-ezviz-cshic] invalid --timezone '%s'; "
                            "use e.g. UTC-05:00, UTC+05:30 or -5\n", optarg);
                    return -1;
                }
                opt->timezone = optarg;
                opt->timezone_set = true;
                break;
            case OPT_NTP_ENABLE:
                if (strcmp(optarg, "0") == 0) {
                    opt->ntp_enable = 0;
                } else if (strcmp(optarg, "1") == 0) {
                    opt->ntp_enable = 1;
                } else {
                    fprintf(stderr, "[config-ezviz-cshic] --ntp-enable expects 0 or 1\n");
                    return -1;
                }
                opt->ntp_enable_set = true;
                break;
            case OPT_NTP_INTERVAL: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 1 || value > 65535) {
                    fprintf(stderr, "[config-ezviz-cshic] invalid --ntp-interval\n");
                    return -1;
                }
                opt->ntp_interval = (int)value;
                opt->ntp_interval_set = true;
                break;
            }
            case OPT_NTP_PORT: {
                char *end = NULL;
                long value = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0' || value < 1 || value > 65535) {
                    fprintf(stderr, "[config-ezviz-cshic] invalid --ntp-port\n");
                    return -1;
                }
                opt->ntp_port = (int)value;
                opt->ntp_port_set = true;
                break;
            }
            case 'r': opt->reboot = true; opt->reboot_set = true; break;
            case 'R': opt->reboot = false; opt->reboot_set = true; break;
            case 'd': opt->dry_run = true; break;
            case 'F': opt->force = true; break;
            case 's': opt->sdk_dir = optarg; break;
            case 'V': opt->verbose = true; break;
            case 'h':
                usage(stdout, "config-ezviz-cshic");
                exit(0);
            case 'j':
                printf("config-ezviz-cshic 1.22\n");
                exit(0);
            default:
                usage(stderr, "config-ezviz-cshic");
                return -1;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "[config-ezviz-cshic] unexpected positional argument: %s\n", argv[optind]);
        usage(stderr, "config-ezviz-cshic");
        return -1;
    }

    if (!opt->port_set) {
        opt->port = opt->https_set ? (opt->https ? 8443 : 8000) : 8000;
    }
    if (!opt->https_set && opt->port == 8443) {
        opt->https = true;
    }

    bool network_any = opt->wifi_only || opt->wifi_dhcp ||
                       opt->oldssid != NULL || opt->newssid != NULL ||
                       opt->newwpapsk != NULL || opt->preserve_psk ||
                       opt->fixip != NULL || opt->netmask != NULL ||
                       opt->gateway != NULL || opt->dns1 != NULL ||
                       opt->dns2 != NULL || opt->ntpserver != NULL ||
                       opt->timezone_set || opt->ntp_enable_set ||
                       opt->ntp_interval_set || opt->ntp_port_set;
    bool stream_any = opt->main_encoding_set || opt->main_resolution_set ||
                      opt->main_fps_set || opt->main_bitrate_control_set ||
                      opt->main_max_bitrate_set || opt->main_iframe_set ||
                      opt->main_quality_set || opt->sub_encoding_set ||
                      opt->sub_resolution_set || opt->sub_fps_set ||
                      opt->sub_bitrate_control_set || opt->sub_max_bitrate_set ||
                      opt->sub_iframe_set || opt->sub_quality_set;
    bool audio_any = opt->mic_volume_set;
    bool speaker_any = opt->speaker_volume_set;
    bool audio_alarm_any = opt->audio_alarm_get || opt->audio_alarm_id_set ||
                           opt->audio_alarm_volume_set || opt->audio_alarm_times_set ||
                           opt->audio_alarm_test_set;
    bool voice_any = opt->voice_probe || opt->voice_volume_set;
    bool logo_any = opt->logo_set;
    bool osd_any = opt->osd_time_set || opt->osd_x_set || opt->osd_y_set ||
                   opt->osd_font_set || opt->osd_align_set || opt->osd_date_set ||
                   opt->osd_weekday_set || opt->osd_color_set || opt->dst_set ||
                   opt->osd_text_set;
    bool standalone_any = audio_any || speaker_any || audio_alarm_any || voice_any ||
                          logo_any || osd_any || opt->rtsp_set || opt->isapi_get;

    if (opt->vericode == NULL || opt->vericode[0] == '\0') {
        fprintf(stderr,
                "[config-ezviz-cshic] missing --vericode (local device "
                "verification code)\n");
        return -1;
    }
    if (opt->wifi_dhcp && !opt->wifi_only) {
        fprintf(stderr,
                "[config-ezviz-cshic] --wifi-dhcp is only valid with --wifi-only\n");
        return -1;
    }


    if (audio_any && (network_any || stream_any || opt->stream_mode ||
                      logo_any || osd_any)) {
        fprintf(stderr,
                "[config-ezviz-cshic] --mic-volume is a standalone audio mode; "
                "do not combine it with other modes\n");
        return -1;
    }
    if (speaker_any && (network_any || stream_any || opt->stream_mode ||
                        audio_any || logo_any || osd_any || opt->rtsp_set ||
                        opt->isapi_get)) {
        fprintf(stderr,
                "[config-ezviz-cshic] --speaker-volume is a standalone mode; "
                "do not combine it with other modes\n");
        return -1;
    }
    if (audio_alarm_any && (network_any || stream_any || opt->stream_mode ||
                            audio_any || speaker_any || logo_any || osd_any ||
                            opt->rtsp_set || opt->isapi_get)) {
        fprintf(stderr,
                "[config-ezviz-cshic] --audio-alarm-* is a standalone mode; "
                "do not combine it with other modes\n");
        return -1;
    }
    if (voice_any && (network_any || stream_any || opt->stream_mode ||
                      audio_any || speaker_any || audio_alarm_any || logo_any ||
                      osd_any || opt->rtsp_set || opt->isapi_get)) {
        fprintf(stderr,
                "[config-ezviz-cshic] --voice-probe is a standalone mode; "
                "do not combine it with other modes\n");
        return -1;
    }
    if (opt->voice_volume_set && !opt->voice_probe) {
        fprintf(stderr,
                "[config-ezviz-cshic] --voice-volume requires --voice-probe\n");
        return -1;
    }
    if ((opt->audio_alarm_volume_set || opt->audio_alarm_times_set) &&
        !opt->audio_alarm_id_set) {
        fprintf(stderr,
                "[config-ezviz-cshic] --audio-alarm-volume/times require "
                "--audio-alarm-id\n");
        return -1;
    }
    if (logo_any && (network_any || stream_any || opt->stream_mode ||
                     audio_any || osd_any)) {
        fprintf(stderr,
                "[config-ezviz-cshic] --logo is a standalone mode; "
                "do not combine it with other modes\n");
        return -1;
    }
    if (osd_any && (network_any || stream_any || opt->stream_mode ||
                    audio_any || logo_any)) {
        fprintf(stderr,
                "[config-ezviz-cshic] OSD options are a standalone mode; "
                "do not combine them with other modes\n");
        return -1;
    }

    if (opt->rtsp_set && (network_any || stream_any || opt->stream_mode ||
                          audio_any || logo_any || osd_any)) {
        fprintf(stderr,
                "[config-ezviz-cshic] --rtsp is a standalone mode; "
                "do not combine it with other modes\n");
        return -1;
    }

    if (opt->isapi_get && (network_any || stream_any || opt->stream_mode ||
                           audio_any || logo_any || osd_any || opt->rtsp_set)) {
        fprintf(stderr,
                "[config-ezviz-cshic] --isapi-get is a standalone diagnostic; "
                "do not combine it with other modes\n");
        return -1;
    }

    if (opt->stream_mode) {
        if (network_any) {
            fprintf(stderr,
                    "[config-ezviz-cshic] network/NTP options cannot be combined "
                    "with --stream; run a separate network-mode command\n");
            return -1;
        }
        if (!stream_any) {
            fprintf(stderr,
                    "[config-ezviz-cshic] --stream requires at least one "
                    "--main-* or --sub-* option\n");
            return -1;
        }
        if (!opt->reboot_set) {
            opt->reboot = false;
        }
    } else if (!standalone_any) {
        if (stream_any) {
            fprintf(stderr,
                    "[config-ezviz-cshic] stream options require --stream; "
                    "they cannot be combined with network provisioning\n");
            return -1;
        }
        if (opt->oldssid == NULL || opt->oldssid[0] == '\0' ||
            opt->newssid == NULL || opt->newssid[0] == '\0') {
            fprintf(stderr,
                    "[config-ezviz-cshic] missing --oldssid/--newssid. "
                    "Use --help for the full list.\n");
            return -1;
        }
        if (!(opt->wifi_only && opt->wifi_dhcp) &&
            (opt->fixip == NULL || opt->fixip[0] == '\0' ||
             opt->netmask == NULL || opt->netmask[0] == '\0' ||
             opt->gateway == NULL || opt->gateway[0] == '\0' ||
             opt->dns1 == NULL || opt->dns1[0] == '\0' ||
             opt->dns2 == NULL || opt->dns2[0] == '\0')) {
            fprintf(stderr,
                    "[config-ezviz-cshic] missing required network argument(s). "
                    "With --wifi-only --wifi-dhcp only --oldssid/--newssid/PSK "
                    "are required; use --help for the full list.\n");
            return -1;
        }
    }

    if (standalone_any && !opt->reboot_set) {
        opt->reboot = false;
    }

    if (!opt->stream_mode && !standalone_any) {
        if (opt->preserve_psk && opt->newwpapsk != NULL) {
            fprintf(stderr,
                    "[config-ezviz-cshic] use either --newwpapsk or --preserve-psk, "
                    "not both\n");
            return -1;
        }
        if (!opt->preserve_psk &&
            (opt->newwpapsk == NULL || opt->newwpapsk[0] == '\0')) {
            fprintf(stderr,
                    "[config-ezviz-cshic] missing --newwpapsk "
                    "(or use --preserve-psk)\n");
            return -1;
        }
    }

    if (opt->port <= 0 || opt->port > 65535) {
        fprintf(stderr, "[config-ezviz-cshic] invalid port: %d\n", opt->port);
        return -1;
    }
    if (!opt->stream_mode && !standalone_any) {
        if (strlen(opt->oldssid) > 32 || strlen(opt->newssid) > 31) {
            fprintf(stderr,
                    "[config-ezviz-cshic] SSID too long (max 31 characters, "
                    "or 32 for --oldssid)\n");
            return -1;
        }
        if (!opt->preserve_psk) {
            size_t psk_len = strlen(opt->newwpapsk);
            if (psk_len < 8 || psk_len > WIFI_LEN_PSK) {
                fprintf(stderr,
                        "[config-ezviz-cshic] --newwpapsk must be 8..63 characters "
                        "(got %zu)\n", psk_len);
                return -1;
            }
        }
    }
    if (opt->ntpserver != NULL && strlen(opt->ntpserver) > NTP_LEN_SERVER_TEXT) {
        fprintf(stderr, "[config-ezviz-cshic] --ntpserver is too long\n");
        return -1;
    }
    if ((opt->ntpserver != NULL || opt->timezone_set ||
         opt->ntp_enable_set || opt->ntp_interval_set || opt->ntp_port_set) &&
        !opt->ntp_enable_set) {
        opt->ntp_enable = 1;
    }
    if (strlen(opt->vericode) > NET_DVR_LOGIN_PASSWD_MAX_LEN - 1) {
        fprintf(stderr, "[config-ezviz-cshic] --vericode is too long\n");
        return -1;
    }
    if (strlen(opt->user) > NET_DVR_LOGIN_USERNAME_MAX_LEN - 1) {
        fprintf(stderr, "[config-ezviz-cshic] --user is too long\n");
        return -1;
    }
    if (strlen(opt->host) > NET_DVR_DEV_ADDRESS_MAX_LEN - 1) {
        fprintf(stderr, "[config-ezviz-cshic] --host is too long\n");
        return -1;
    }
    if (!opt->stream_mode && !standalone_any &&
        !(opt->wifi_only && opt->wifi_dhcp) &&
        (!valid_ipv4(opt->fixip) || !valid_ipv4(opt->netmask) ||
         !valid_ipv4(opt->gateway) || !valid_ipv4(opt->dns1) ||
         !valid_ipv4(opt->dns2))) {
        fprintf(stderr,
                "[config-ezviz-cshic] --fixip, --netmask, --gateway, "
                "--dns1 and --dns2 must be valid IPv4 addresses\n");
        return -1;
    }

    return 0;
}

/* ------------------------------------------------------------------------- */
/* Main                                                                      */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    options_t opt;
    if (parse_options(argc, argv, &opt) != 0) {
        return 1;
    }
    size_t psk_len = opt.newwpapsk != NULL ? strlen(opt.newwpapsk) : 0;
    bool ntp_any = opt.ntpserver != NULL || opt.timezone_set ||
                   opt.ntp_enable_set || opt.ntp_interval_set ||
                   opt.ntp_port_set;
    bool audio_alarm_any = opt.audio_alarm_get || opt.audio_alarm_id_set ||
                           opt.audio_alarm_volume_set ||
                           opt.audio_alarm_times_set ||
                           opt.audio_alarm_test_set;

    if (sdk_load(opt.sdk_dir, opt.verbose) != 0) {
        return 2;
    }

    if (!opt.verbose && g_sdk.SetLogPrint != NULL) {
        g_sdk.SetLogPrint(FALSE);
    }

    if (!g_sdk.Init()) {
        sdk_error("NET_DVR_Init");
        sdk_unload();
        return 2;
    }

    if (!opt.verbose && g_sdk.SetLogPrint != NULL) {
        g_sdk.SetLogPrint(FALSE);
    }

    g_sdk.SetConnectTime(5000, 4);
    g_sdk.SetReconnect(10000, TRUE);

    NET_DVR_USER_LOGIN_INFO login;
    NET_DVR_DEVICEINFO_V40 device;
    memset(&login, 0, sizeof(login));
    memset(&device, 0, sizeof(device));

    snprintf(login.sDeviceAddress, sizeof(login.sDeviceAddress), "%s", opt.host);
    snprintf(login.sUserName, sizeof(login.sUserName), "%s", opt.user);
    snprintf(login.sPassword, sizeof(login.sPassword), "%s", opt.vericode);
    login.wPort = (WORD)opt.port;
    login.byLoginMode = 0;
    login.byHttps = opt.https ? 1 : 0;
    login.byVerifyMode = 0; /* certificate verification disabled */

    printf("[config-ezviz-cshic] connecting to %s:%d (%s)...\n",
           opt.host, opt.port, opt.https ? "TLS" : "plain");
    LONG user_id = g_sdk.Login_V40(&login, &device);
    if (user_id < 0) {
        sdk_error("NET_DVR_Login_V40");
        g_sdk.Cleanup();
        sdk_unload();
        return 3;
    }
    printf("[config-ezviz-cshic] logged in (user id %ld)\n", (long)user_id);

    if (opt.isapi_get) {
        if (g_sdk.STDXMLConfig == NULL) {
            fprintf(stderr,
                    "[config-ezviz-cshic] SDK has no NET_DVR_STDXMLConfig\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 13;
        }
        char *request = malloc(strlen(opt.isapi_path) + 32);
        if (request == NULL) {
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 13;
        }
        snprintf(request, strlen(opt.isapi_path) + 32, "GET %s\r\n",
                 opt.isapi_path);
        char *response = malloc(1024 * 1024);
        if (response == NULL) {
            free(request);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 13;
        }
        if (stdxml_request(user_id, request, response, 1024 * 1024)) {
            printf("[config-ezviz-cshic] ISAPI GET %s:\n%s\n",
                   opt.isapi_path, response);
        }
        free(response);
        free(request);
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    if (opt.voice_probe) {
        if (g_sdk.StartVoiceCom_V30 == NULL || g_sdk.StopVoiceCom == NULL) {
            fprintf(stderr,
                    "[config-ezviz-cshic] SDK has no voice-talk functions\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 18;
        }
        g_voice_file = fopen("/tmp/ezviz-voice.raw", "wb");
        if (g_voice_file == NULL) {
            fprintf(stderr,
                    "[config-ezviz-cshic] cannot open /tmp/ezviz-voice.raw: %s\n",
                    strerror(errno));
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 18;
        }
        g_voice_packets = 0;
        g_voice_device_packets = 0;
        LONG voice_handle = g_sdk.StartVoiceCom_V30(user_id, 1, TRUE,
                                                    voice_callback, NULL);
        if (voice_handle < 0) {
            sdk_error("NET_DVR_StartVoiceCom_V30");
            fclose(g_voice_file);
            g_voice_file = NULL;
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 18;
        }
        printf("[config-ezviz-cshic] voice channel opened (handle %ld); "
               "recording 5 seconds to /tmp/ezviz-voice.raw\n", (long)voice_handle);
        if (g_sdk.SetVoiceComClientVolume != NULL) {
            WORD host_volume = (WORD)(opt.voice_volume_set ? opt.voice_volume : 0);
            g_sdk.SetVoiceComClientVolume(voice_handle, host_volume);
            printf("[config-ezviz-cshic] host playback volume set to %u\n",
                   (unsigned)host_volume);
        }
        sleep(5);
        if (!g_sdk.StopVoiceCom(voice_handle)) {
            sdk_error("NET_DVR_StopVoiceCom");
        }
        fclose(g_voice_file);
        g_voice_file = NULL;
        printf("[config-ezviz-cshic] voice packets=%lu device_packets=%lu "
               "bytes stream written to /tmp/ezviz-voice.raw\n",
               g_voice_packets, g_voice_device_packets);
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    if (opt.audio_alarm_test_set) {
        if (g_sdk.STDXMLConfig == NULL) {
            fprintf(stderr,
                    "[config-ezviz-cshic] SDK has no NET_DVR_STDXMLConfig\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 16;
        }
        char *out = malloc(1024 * 1024);
        if (out == NULL) {
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 16;
        }
        char url[256];
        snprintf(url, sizeof(url),
                 "PUT /ISAPI/Event/triggers/notifications/AudioAlarm/%d/test?format=json\r\n",
                 opt.audio_alarm_test_id);
        printf("[config-ezviz-cshic] triggering AudioAlarm test id %d\n",
               opt.audio_alarm_test_id);
        if (stdxml_request_body(user_id, url, NULL, out, 1024 * 1024)) {
            printf("[config-ezviz-cshic] AudioAlarm test response:\n%s\n", out);
        }
        free(out);
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    if (audio_alarm_any) {
        if (g_sdk.STDXMLConfig == NULL) {
            fprintf(stderr,
                    "[config-ezviz-cshic] SDK has no NET_DVR_STDXMLConfig\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 16;
        }
        char *out = malloc(1024 * 1024);
        if (out == NULL) {
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 16;
        }
        if (stdxml_request_body(user_id,
                "GET /ISAPI/Event/triggers/notifications/AudioAlarm/capabilities?format=json\r\n",
                NULL, out, 1024 * 1024)) {
            printf("[config-ezviz-cshic] AudioAlarm capabilities:\n%s\n", out);
        }
        if (stdxml_request_body(user_id,
                "GET /ISAPI/Event/triggers/notifications/AudioAlarm?format=json\r\n",
                NULL, out, 1024 * 1024)) {
            printf("[config-ezviz-cshic] current AudioAlarm:\n%s\n", out);
        }
        if (!opt.audio_alarm_id_set) {
            free(out);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 0;
        }
        int id = opt.audio_alarm_id;
        int vol = opt.audio_alarm_volume_set ? opt.audio_alarm_volume : 100;
        int times = opt.audio_alarm_times_set ? opt.audio_alarm_times : 5;
        char payload[1024];
        snprintf(payload, sizeof(payload),
                 "{\"AudioAlarm\":{\"audioID\":%d,\"audioVolume\":%d,"
                 "\"alarmTimes\":%d,\"audioClass\":\"alertAudio\","
                 "\"alertAudioID\":%d,\"customAudioID\":1}}",
                 id, vol, times, id);
        printf("[config-ezviz-cshic] setting AudioAlarm: id=%d volume=%d times=%d\n",
               id, vol, times);
        if (!stdxml_request_body(user_id,
                "PUT /ISAPI/Event/triggers/notifications/AudioAlarm?format=json\r\n",
                payload, out, 1024 * 1024)) {
            free(out);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 16;
        }
        printf("[config-ezviz-cshic] AudioAlarm write accepted.\n");
        if (stdxml_request_body(user_id,
                "GET /ISAPI/Event/triggers/notifications/AudioAlarm?format=json\r\n",
                NULL, out, 1024 * 1024)) {
            printf("[config-ezviz-cshic] AudioAlarm after write:\n%s\n", out);
        }
        free(out);
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    if (opt.rtsp_set) {
        int rc = set_rtsp_service(user_id, opt.rtsp_enable, opt.dry_run);
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return rc == 0 ? 0 : 12;
    }

    if (opt.mic_volume_set) {
        BYTE audio[64];
        memset(audio, 0, sizeof(audio));
        DWORD audio_returned = 0;
        if (!g_sdk.GetDVRConfig(user_id, CMD_GET_AUDIO_INPUT, 1,
                                audio, (DWORD)sizeof(audio), &audio_returned)) {
            sdk_error("NET_DVR_GetDVRConfig(GET_AUDIO_INPUT)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 13;
        }
        if (audio_returned < 3) {
            fprintf(stderr,
                    "[config-ezviz-cshic] GET_AUDIO_INPUT returned an unexpected "
                    "size (%lu)\n", (unsigned long)audio_returned);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 13;
        }

        printf("[config-ezviz-cshic] current audio input:\n");
        printf("  type=%u volume=%u noise-filter=%s\n",
               audio[0], audio[1], audio[2] ? "yes" : "no");
        printf("[config-ezviz-cshic] planned audio input:\n");
        printf("  volume=%d (0..100)\n", opt.mic_volume);

        if (opt.dry_run) {
            printf("[config-ezviz-cshic] dry run; no audio write.\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 0;
        }

        audio[1] = (BYTE)opt.mic_volume;
        if (!g_sdk.SetDVRConfig(user_id, CMD_SET_AUDIO_INPUT, 1,
                                audio, AUDIO_INPUT_CFG_SIZE)) {
            sdk_error("NET_DVR_SetDVRConfig(SET_AUDIO_INPUT)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 13;
        }
        printf("[config-ezviz-cshic] audio input volume write accepted.\n");

        sleep(1);
        memset(audio, 0, sizeof(audio));
        audio_returned = 0;
        if (g_sdk.GetDVRConfig(user_id, CMD_GET_AUDIO_INPUT, 1,
                               audio, (DWORD)sizeof(audio), &audio_returned) &&
            audio_returned >= 3) {
            printf("[config-ezviz-cshic] current audio input after write:\n");
            printf("  type=%u volume=%u noise-filter=%s\n",
                   audio[0], audio[1], audio[2] ? "yes" : "no");
        } else {
            printf("[config-ezviz-cshic] audio input read-back failed.\n");
        }

        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    if (opt.speaker_volume_set) {
        BYTE out[128];
        memset(out, 0, sizeof(out));
        put_le32(out, 0, AUDIOOUT_VOLUME_SIZE);
        DWORD out_returned = 0;
        if (!g_sdk.GetDVRConfig(user_id, CMD_GET_AUDIOOUT_VOLUME, 1,
                                out, (DWORD)sizeof(out), &out_returned)) {
            sdk_error("NET_DVR_GetDVRConfig(GET_AUDIOOUT_VOLUME)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 15;
        }
        if (out_returned < AUDIOOUT_VOLUME_SIZE) {
            fprintf(stderr,
                    "[config-ezviz-cshic] GET_AUDIOOUT_VOLUME returned an "
                    "unexpected size (%lu)\n", (unsigned long)out_returned);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 15;
        }
        printf("[config-ezviz-cshic] current speaker output volume: %u\n",
               out[AUDIOOUT_OFF_VOLUME]);
        printf("[config-ezviz-cshic] planned speaker output volume: %d\n",
               opt.speaker_volume);
        if (opt.dry_run) {
            printf("[config-ezviz-cshic] dry run; no speaker write.\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 0;
        }
        out[AUDIOOUT_OFF_VOLUME] = (BYTE)opt.speaker_volume;
        if (!g_sdk.SetDVRConfig(user_id, CMD_SET_AUDIOOUT_VOLUME, 1,
                                out, AUDIOOUT_VOLUME_SIZE)) {
            sdk_error("NET_DVR_SetDVRConfig(SET_AUDIOOUT_VOLUME)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 15;
        }
        printf("[config-ezviz-cshic] speaker output volume write accepted.\n");
        sleep(1);
        memset(out, 0, sizeof(out));
        put_le32(out, 0, AUDIOOUT_VOLUME_SIZE);
        out_returned = 0;
        if (g_sdk.GetDVRConfig(user_id, CMD_GET_AUDIOOUT_VOLUME, 1,
                               out, (DWORD)sizeof(out), &out_returned) &&
            out_returned >= AUDIOOUT_VOLUME_SIZE) {
            printf("[config-ezviz-cshic] current speaker output volume after write: %u\n",
                   out[AUDIOOUT_OFF_VOLUME]);
        } else {
            printf("[config-ezviz-cshic] speaker output read-back failed.\n");
        }
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    if (opt.logo_set) {
        BYTE logo[128];
        memset(logo, 0, sizeof(logo));
        put_le32(logo, 0, LOGO_OVERLAY_CFG_SIZE);
        DWORD logo_returned = 0;
        if (!g_sdk.GetDVRConfig(user_id, CMD_GET_LOGO_OVERLAYCFG, 1,
                                logo, (DWORD)sizeof(logo), &logo_returned)) {
            sdk_error("NET_DVR_GetDVRConfig(GET_LOGO_OVERLAYCFG)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 14;
        }
        if (logo_returned < LOGO_OVERLAY_CFG_SIZE) {
            fprintf(stderr,
                    "[config-ezviz-cshic] GET_LOGO_OVERLAYCFG returned an "
                    "unexpected size (%lu)\n", (unsigned long)logo_returned);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 14;
        }

        printf("[config-ezviz-cshic] current logo overlay:\n");
        printf("  enable=%u x=%u y=%u width=%u height=%u\n",
               logo[LOGO_OFF_ENABLE], get_le32(logo, 8), get_le32(logo, 12),
               get_le16(logo, 16), get_le16(logo, 18));
        printf("[config-ezviz-cshic] planned logo overlay:\n");
        printf("  enable=%d\n", opt.logo_enable);

        if (opt.dry_run) {
            printf("[config-ezviz-cshic] dry run; no logo write.\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 0;
        }

        logo[LOGO_OFF_ENABLE] = (BYTE)opt.logo_enable;
        if (!g_sdk.SetDVRConfig(user_id, CMD_SET_LOGO_OVERLAYCFG, 1,
                                logo, LOGO_OVERLAY_CFG_SIZE)) {
            sdk_error("NET_DVR_SetDVRConfig(SET_LOGO_OVERLAYCFG)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 14;
        }
        printf("[config-ezviz-cshic] logo overlay write accepted.\n");

        sleep(1);
        memset(logo, 0, sizeof(logo));
        logo_returned = 0;
        if (g_sdk.GetDVRConfig(user_id, CMD_GET_LOGO_OVERLAYCFG, 1,
                               logo, (DWORD)sizeof(logo), &logo_returned) &&
            logo_returned >= LOGO_OVERLAY_CFG_SIZE) {
            printf("[config-ezviz-cshic] current logo overlay after write:\n");
            printf("  enable=%u x=%u y=%u width=%u height=%u\n",
                   logo[LOGO_OFF_ENABLE], get_le32(logo, 8), get_le32(logo, 12),
                   get_le16(logo, 16), get_le16(logo, 18));
        } else {
            printf("[config-ezviz-cshic] logo overlay read-back failed.\n");
        }

        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    if (opt.osd_time_set || opt.osd_x_set || opt.osd_y_set ||
        opt.osd_font_set || opt.osd_align_set || opt.osd_date_set ||
        opt.osd_weekday_set || opt.osd_color_set || opt.dst_set ||
        opt.osd_text_set) {
        BYTE pic[32768];
        memset(pic, 0, sizeof(pic));
        put_le32(pic, 0, PICCFG_V30_SIZE);
        DWORD pic_returned = 0;
        if (!g_sdk.GetDVRConfig(user_id, CMD_GET_PICCFG_V30, 1,
                                pic, (DWORD)sizeof(pic), &pic_returned)) {
            sdk_error("NET_DVR_GetDVRConfig(GET_PICCFG_V30)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 15;
        }
        if (pic_returned < PICCFG_V30_SIZE) {
            fprintf(stderr,
                    "[config-ezviz-cshic] GET_PICCFG_V30 returned an unexpected "
                    "size (%lu)\n", (unsigned long)pic_returned);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 15;
        }

        int show = opt.osd_time_set ? opt.osd_time
                                    : (int)get_le32(pic, PIC_OFF_SHOW_OSD);
        int x = opt.osd_x_set ? opt.osd_x : (int)get_le16(pic, PIC_OFF_OSD_X);
        int y = opt.osd_y_set ? opt.osd_y : (int)get_le16(pic, PIC_OFF_OSD_Y);
        int font = opt.osd_font_set ? opt.osd_font
                                    : (int)pic[PIC_OFF_FONT_SIZE];
        int align = opt.osd_align_set ? opt.osd_align
                                      : (int)pic[PIC_OFF_ALIGNMENT];
        int date = opt.osd_date_set ? opt.osd_date
                                    : (int)pic[PIC_OFF_OSD_TYPE];
        int weekday = opt.osd_weekday_set ? opt.osd_weekday
                                          : (int)pic[PIC_OFF_DISP_WEEK];
        int color = opt.osd_color_set ? opt.osd_color : -1;
        printf("[config-ezviz-cshic] current OSD timestamp:\n");
        printf("  show=%s x=%u y=%u font=%u%s align=%u date=%u(%s) "
               "weekday=%u colorType=%u\n",
               get_le32(pic, PIC_OFF_SHOW_OSD) ? "yes" : "no",
               get_le16(pic, PIC_OFF_OSD_X), get_le16(pic, PIC_OFF_OSD_Y),
               pic[PIC_OFF_FONT_SIZE],
               pic[PIC_OFF_FONT_SIZE] == 0xFF ? " (adaptive)" : "",
               pic[PIC_OFF_ALIGNMENT], pic[PIC_OFF_OSD_TYPE],
               osd_date_name(pic[PIC_OFF_OSD_TYPE]),
               pic[PIC_OFF_DISP_WEEK], pic[PIC_OFF_OSD_COLOR]);
        char chan[CHANNEL_NAME_LEN];
        get_fixed_string(pic, PIC_OFF_CHANNEL_NAME, CHANNEL_NAME_LEN - 1,
                         chan, sizeof(chan));
        printf("  channel name: '%s' show=%s x=%u y=%u\n", chan,
               get_le32(pic, PIC_OFF_SHOW_CHANNEL_NAME) ? "yes" : "no",
               get_le16(pic, PIC_OFF_CHAN_X), get_le16(pic, PIC_OFF_CHAN_Y));
        printf("[config-ezviz-cshic] planned OSD timestamp:\n");
        printf("  show=%s x=%d y=%d font=%d%s align=%d date=%d(%s) "
               "weekday=%s color=%s\n",
               show ? "yes" : "no", x, y, font,
               font == 0xFF ? " (adaptive)" : "", align, date,
               osd_date_name(date), weekday ? "yes" : "no",
               color < 0 ? "keep" : osd_color_name(color));
        if (opt.osd_text_set) {
            printf("[config-ezviz-cshic] planned channel-name text:\n");
            printf("  text='%s' show=yes x=600 y=16\n", opt.osd_text);
        }

        if (opt.dst_set) {
            if (apply_dst(user_id, &opt, opt.dry_run) != 0) {
                g_sdk.Logout(user_id);
                g_sdk.Cleanup();
                sdk_unload();
                return 16;
            }
        }

        if (opt.dry_run) {
            printf("[config-ezviz-cshic] dry run; no OSD write.\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 0;
        }

        if (opt.osd_time_set) {
            put_le32(pic, PIC_OFF_SHOW_OSD, (uint32_t)opt.osd_time);
        }
        if (opt.osd_x_set) {
            put_le16(pic, PIC_OFF_OSD_X, (uint16_t)opt.osd_x);
        }
        if (opt.osd_y_set) {
            put_le16(pic, PIC_OFF_OSD_Y, (uint16_t)opt.osd_y);
        }
        if (opt.osd_font_set) {
            pic[PIC_OFF_FONT_SIZE] = (BYTE)opt.osd_font;
        }
        if (opt.osd_align_set) {
            pic[PIC_OFF_ALIGNMENT] = (BYTE)opt.osd_align;
        }
        if (opt.osd_date_set) {
            pic[PIC_OFF_OSD_TYPE] = (BYTE)opt.osd_date;
        }
        if (opt.osd_weekday_set) {
            pic[PIC_OFF_DISP_WEEK] = (BYTE)opt.osd_weekday;
        }
        if (opt.osd_text_set) {
            size_t text_len = strlen(opt.osd_text);
            memset(pic + PIC_OFF_CHANNEL_NAME, 0, CHANNEL_NAME_LEN);
            memcpy(pic + PIC_OFF_CHANNEL_NAME, opt.osd_text, text_len);
            put_le32(pic, PIC_OFF_SHOW_CHANNEL_NAME, 1);
            put_le16(pic, PIC_OFF_CHAN_X, 600);
            put_le16(pic, PIC_OFF_CHAN_Y, 16);
        }
        if (opt.osd_color_set) {
            if (opt.osd_color == 0) {
                pic[PIC_OFF_OSD_COLOR] = 0;
            } else {
                BYTE v = opt.osd_color == 1 ? 255 : 0;
                pic[PIC_OFF_OSD_COLOR] = 1;
                pic[PIC_OFF_OSD_RED] = v;
                pic[PIC_OFF_OSD_GREEN] = v;
                pic[PIC_OFF_OSD_BLUE] = v;
            }
        }
        /* HH:MM:SS, 24-hour, no milliseconds. */
        pic[PIC_OFF_HOUR_TYPE] = 0;
        pic[PIC_OFF_OSD_MILLISECOND] = 0;
        if (!g_sdk.SetDVRConfig(user_id, CMD_SET_PICCFG_V30, 1,
                                pic, PICCFG_V30_SIZE)) {
            sdk_error("NET_DVR_SetDVRConfig(SET_PICCFG_V30)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 15;
        }
        printf("[config-ezviz-cshic] OSD timestamp write accepted.\n");

        sleep(1);
        memset(pic, 0, sizeof(pic));
        pic_returned = 0;
        if (g_sdk.GetDVRConfig(user_id, CMD_GET_PICCFG_V30, 1,
                               pic, (DWORD)sizeof(pic), &pic_returned) &&
            pic_returned >= PICCFG_V30_SIZE) {
            printf("[config-ezviz-cshic] current OSD timestamp after write:\n");
            printf("  show=%s x=%u y=%u font=%u%s align=%u date=%u(%s) "
                   "weekday=%u colorType=%u\n",
                   get_le32(pic, PIC_OFF_SHOW_OSD) ? "yes" : "no",
                   get_le16(pic, PIC_OFF_OSD_X), get_le16(pic, PIC_OFF_OSD_Y),
                   pic[PIC_OFF_FONT_SIZE],
                   pic[PIC_OFF_FONT_SIZE] == 0xFF ? " (adaptive)" : "",
                   pic[PIC_OFF_ALIGNMENT], pic[PIC_OFF_OSD_TYPE],
                   osd_date_name(pic[PIC_OFF_OSD_TYPE]),
                   pic[PIC_OFF_DISP_WEEK], pic[PIC_OFF_OSD_COLOR]);
            get_fixed_string(pic, PIC_OFF_CHANNEL_NAME, CHANNEL_NAME_LEN - 1,
                             chan, sizeof(chan));
            printf("  channel name: '%s' show=%s x=%u y=%u\n", chan,
                   get_le32(pic, PIC_OFF_SHOW_CHANNEL_NAME) ? "yes" : "no",
                   get_le16(pic, PIC_OFF_CHAN_X), get_le16(pic, PIC_OFF_CHAN_Y));
        } else {
            printf("[config-ezviz-cshic] OSD read-back failed.\n");
        }

        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    if (opt.stream_mode) {
        BYTE comp[256];
        memset(comp, 0, sizeof(comp));
        put_le32(comp, 0, COMPRESSION_CFG_SIZE);
        DWORD comp_returned = 0;
        if (!g_sdk.GetDVRConfig(user_id, CMD_GET_COMPRESSCFG_V30, 1,
                                comp, (DWORD)sizeof(comp), &comp_returned)) {
            sdk_error("NET_DVR_GetDVRConfig(GET_COMPRESSCFG_V30)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 12;
        }
        if (comp_returned < COMPRESSION_CFG_SIZE ||
            comp_returned > sizeof(comp)) {
            fprintf(stderr,
                    "[config-ezviz-cshic] GET_COMPRESSCFG_V30 returned an "
                    "unexpected size (%lu; expected at least %d)\n",
                    (unsigned long)comp_returned, COMPRESSION_CFG_SIZE);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 12;
        }

        print_current_stream(comp);
        print_planned_stream(comp, &opt);
        printf("  reboot:  %s\n", opt.reboot ? "yes" : "no");

        if (opt.dry_run) {
            printf("[config-ezviz-cshic] dry run: not writing.\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 0;
        }

        if (opt.main_encoding_set) {
            comp[COMP_OFF_MAIN + COMP_OFF_VIDEO_ENC] = (BYTE)opt.main_encoding;
        }
        if (opt.main_resolution_set) {
            comp[COMP_OFF_MAIN + COMP_OFF_RESOLUTION] = (BYTE)opt.main_resolution;
        }
        if (opt.main_fps_set) {
            put_le32(comp, COMP_OFF_MAIN + COMP_OFF_FRAMERATE,
                     (uint32_t)opt.main_fps_code);
        }
        if (opt.main_bitrate_control_set) {
            comp[COMP_OFF_MAIN + COMP_OFF_BITRATE_TYPE] =
                (BYTE)opt.main_bitrate_control;
        }
        if (opt.main_max_bitrate_set) {
            put_le32(comp, COMP_OFF_MAIN + COMP_OFF_BITRATE,
                     (uint32_t)opt.main_bitrate_code);
        }
        if (opt.main_iframe_set) {
            put_le16(comp, COMP_OFF_MAIN + COMP_OFF_IFRAME,
                     (uint16_t)opt.main_iframe);
        }
        if (opt.main_quality_set) {
            comp[COMP_OFF_MAIN + COMP_OFF_QUALITY] = (BYTE)opt.main_quality;
        }
        if (opt.sub_encoding_set) {
            comp[COMP_OFF_SUB + COMP_OFF_VIDEO_ENC] = (BYTE)opt.sub_encoding;
        }
        if (opt.sub_resolution_set) {
            comp[COMP_OFF_SUB + COMP_OFF_RESOLUTION] = (BYTE)opt.sub_resolution;
        }
        if (opt.sub_fps_set) {
            put_le32(comp, COMP_OFF_SUB + COMP_OFF_FRAMERATE,
                     (uint32_t)opt.sub_fps_code);
        }
        if (opt.sub_bitrate_control_set) {
            comp[COMP_OFF_SUB + COMP_OFF_BITRATE_TYPE] =
                (BYTE)opt.sub_bitrate_control;
        }
        if (opt.sub_max_bitrate_set) {
            put_le32(comp, COMP_OFF_SUB + COMP_OFF_BITRATE,
                     (uint32_t)opt.sub_bitrate_code);
        }
        if (opt.sub_iframe_set) {
            put_le16(comp, COMP_OFF_SUB + COMP_OFF_IFRAME,
                     (uint16_t)opt.sub_iframe);
        }
        if (opt.sub_quality_set) {
            comp[COMP_OFF_SUB + COMP_OFF_QUALITY] = (BYTE)opt.sub_quality;
        }

        printf("[config-ezviz-cshic] writing stream configuration "
               "(SET_COMPRESSCFG_V30)...\n");
        if (!g_sdk.SetDVRConfig(user_id, CMD_SET_COMPRESSCFG_V30, 1, comp,
                                COMPRESSION_CFG_SIZE)) {
            sdk_error("NET_DVR_SetDVRConfig(SET_COMPRESSCFG_V30)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 13;
        }
        printf("[config-ezviz-cshic] stream write accepted.\n");

        if (opt.reboot) {
            printf("[config-ezviz-cshic] rebooting camera...\n");
            if (!g_sdk.RebootDVR(user_id)) {
                sdk_error("NET_DVR_RebootDVR");
            } else {
                printf("[config-ezviz-cshic] reboot request accepted.\n");
            }
            sleep(1);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 0;
        }

        sleep(2);
        BYTE comp_after[256];
        memset(comp_after, 0, sizeof(comp_after));
        put_le32(comp_after, 0, COMPRESSION_CFG_SIZE);
        DWORD comp_after_returned = 0;
        if (g_sdk.GetDVRConfig(user_id, CMD_GET_COMPRESSCFG_V30, 1,
                               comp_after, (DWORD)sizeof(comp_after),
                               &comp_after_returned) &&
            comp_after_returned >= COMPRESSION_CFG_SIZE) {
            print_current_stream(comp_after);
        } else {
            printf("[config-ezviz-cshic] stream read-back failed.\n");
        }
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    BYTE wifi[4096];
    memset(wifi, 0, sizeof(wifi));
    DWORD returned = 0;

    if (!g_sdk.GetDVRConfig(user_id, CMD_GET_WIFI_CFG, -1,
                            wifi, (DWORD)sizeof(wifi), &returned)) {
        sdk_error("NET_DVR_GetDVRConfig(GET_WIFI_CFG)");
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 4;
    }
    if (returned < WIFI_CFG_SIZE || returned > sizeof(wifi)) {
        fprintf(stderr,
                "[config-ezviz-cshic] GET_WIFI_CFG returned an unexpected size "
                "(%lu; expected %d..%zu)\n",
                (unsigned long)returned, WIFI_CFG_SIZE, sizeof(wifi));
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 4;
    }

    print_current_wifi(wifi);

    if (opt.wifi_only) {
        printf("[config-ezviz-cshic] WiFi-only AP setup: NETCFG/NTP commands "
               "are skipped.\n");
        char current_ssid[WIFI_LEN_SSID + 1];
        char current_ip[WIFI_LEN_IP + 1];
        get_fixed_string(wifi, WIFI_OFF_SSID, WIFI_LEN_SSID,
                         current_ssid, sizeof(current_ssid));
        get_fixed_string(wifi, WIFI_OFF_IP, WIFI_LEN_IP,
                         current_ip, sizeof(current_ip));
        uint32_t current_key_len = get_le32(wifi, WIFI_OFF_KEYLEN);
        if (opt.preserve_psk &&
            (current_key_len == 0 || current_key_len > WIFI_LEN_PSK)) {
            fprintf(stderr,
                    "[config-ezviz-cshic] --preserve-psk requested, but the "
                    "camera's current PSK length is %u; refusing to write.\n",
                    (unsigned)current_key_len);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 9;
        }
        if (!opt.force && strcmp(current_ssid, opt.oldssid) != 0) {
            fprintf(stderr,
                    "[config-ezviz-cshic] SSID mismatch: camera reports '%s', "
                    "--oldssid is '%s'. Refusing to write; use --force to override.\n",
                    current_ssid, opt.oldssid);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 5;
        }
        printf("[config-ezviz-cshic] planned WiFi-only configuration:\n");
        printf("  SSID:    %s -> %s\n", current_ssid, opt.newssid);
        if (opt.wifi_dhcp) {
            printf("  IP:      %s -> DHCP (initial join)\n", current_ip);
        } else {
            printf("  IP:      %s -> %s (static in WiFi_CFG)\n",
                   current_ip, opt.fixip);
            printf("  netmask: %s\n", opt.netmask);
            printf("  gateway: %s\n", opt.gateway);
            printf("  dns1:    %s\n", opt.dns1);
            printf("  dns2:    %s\n", opt.dns2);
        }
        if (opt.preserve_psk) {
            printf("  PSK:     keep current (not printed)\n");
        } else {
            printf("  PSK:     new value, %zu bytes (not printed)\n", psk_len);
        }
        if (ntp_any) {
            printf("[config-ezviz-cshic] NTP options are ignored in --wifi-only; "
                   "set them after the camera has joined the network.\n");
        }
        printf("  reboot:  %s\n", opt.reboot ? "yes" : "no");
        if (opt.dry_run) {
            printf("[config-ezviz-cshic] dry run: not writing.\n");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 0;
        }

        if (!opt.wifi_dhcp) {
            put_fixed_string(wifi, WIFI_OFF_IP, WIFI_LEN_IP, opt.fixip);
            put_fixed_string(wifi, WIFI_OFF_MASK, WIFI_LEN_MASK, opt.netmask);
            put_fixed_string(wifi, WIFI_OFF_GATEWAY, WIFI_LEN_GATEWAY, opt.gateway);
            put_fixed_string(wifi, WIFI_OFF_DNS1, WIFI_LEN_DNS, opt.dns1);
            put_fixed_string(wifi, WIFI_OFF_DNS2, WIFI_LEN_DNS, opt.dns2);
        }
        put_fixed_string(wifi, WIFI_OFF_SSID, WIFI_LEN_SSID, opt.newssid);
        if (!opt.preserve_psk) {
            memset(wifi + WIFI_OFF_PSK, 0, WIFI_LEN_PSK);
            memcpy(wifi + WIFI_OFF_PSK, opt.newwpapsk, psk_len);
            put_le32(wifi, WIFI_OFF_KEYLEN, (uint32_t)psk_len);
        }
        /* Default to the original WifiConfig behavior: static WiFi fields
         * and DHCP=0, but no NETCFG access.  --wifi-dhcp switches only the
         * initial join to DHCP when static association fails. */
        put_le32(wifi, 44, 0);
        put_le32(wifi, 48, 0);
        if (opt.wifi_dhcp) {
            put_le32(wifi, WIFI_OFF_DHCP, 1);
        } else {
            put_le32(wifi, WIFI_OFF_DHCP, WIFI_DHCP_DISABLED_VALUE);
        }
        put_le32(wifi, WIFI_OFF_AUTODNS, WIFI_AUTODNS_VALUE);
        printf("[config-ezviz-cshic] writing WiFi configuration (SET_WIFI_CFG; "
               "%s)...\n", opt.wifi_dhcp ? "DHCP initial join" : "static WiFi fields");
        if (!g_sdk.SetDVRConfig(user_id, CMD_SET_WIFI_CFG, -1, wifi, returned)) {
            sdk_error("NET_DVR_SetDVRConfig(SET_WIFI_CFG)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 6;
        }
        printf("[config-ezviz-cshic] WiFi write accepted.\n");
        if (opt.reboot) {
            printf("[config-ezviz-cshic] rebooting camera...\n");
            if (!g_sdk.RebootDVR(user_id)) {
                sdk_error("NET_DVR_RebootDVR");
            } else {
                printf("[config-ezviz-cshic] reboot request accepted.\n");
            }
            sleep(1);
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            if (opt.wifi_dhcp) {
                printf("[config-ezviz-cshic] camera should now join '%s' and "
                       "get a DHCP address. Reconnect the host to the target "
                       "network, find the camera IP (or check the DHCP lease), "
                       "then run the normal network mode to set the static IP "
                       "and NTP.\n", opt.newssid);
            } else {
                printf("[config-ezviz-cshic] camera should now join '%s' at the "
                       "static WiFi address %s. Reconnect the host to the target "
                       "network, verify the camera at %s, then run the normal "
                       "network mode to set NETCFG_V30 and NTP.\n",
                       opt.newssid, opt.fixip, opt.fixip);
            }
            return 0;
        }
        printf("[config-ezviz-cshic] WiFi write accepted; no reboot requested. "
               "The camera may not apply the new SSID until it is rebooted.\n");
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    BYTE netcfg[4096];
    memset(netcfg, 0, sizeof(netcfg));
    DWORD netcfg_returned = 0;
    if (!g_sdk.GetDVRConfig(user_id, CMD_GET_NETCFG_V30, -1,
                            netcfg, (DWORD)sizeof(netcfg), &netcfg_returned)) {
        sdk_error("NET_DVR_GetDVRConfig(GET_NETCFG_V30)");
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 7;
    }
    if (netcfg_returned < NETCFG_V30_MIN_SIZE || netcfg_returned > sizeof(netcfg)) {
        fprintf(stderr,
                "[config-ezviz-cshic] GET_NETCFG_V30 returned an unexpected size "
                "(%lu; expected at least %d)\n",
                (unsigned long)netcfg_returned, NETCFG_V30_MIN_SIZE);
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 7;
    }
    print_current_netcfg(netcfg);

    BYTE ntp[256];
    memset(ntp, 0, sizeof(ntp));
    DWORD ntp_returned = 0;
    bool ntp_ok = g_sdk.GetDVRConfig(user_id, CMD_GET_NTPCFG, -1,
                                     ntp, (DWORD)sizeof(ntp), &ntp_returned) != 0;
    if (ntp_ok && (ntp_returned < NTP_CFG_SIZE || ntp_returned > sizeof(ntp))) {
        fprintf(stderr,
                "[config-ezviz-cshic] GET_NTPCFG returned an unexpected size "
                "(%lu; expected at least %d)\n",
                (unsigned long)ntp_returned, NTP_CFG_SIZE);
        ntp_ok = false;
    }
    if (ntp_ok) {
        print_current_ntp(ntp);
    } else if (ntp_any) {
        sdk_error("NET_DVR_GetDVRConfig(GET_NTPCFG)");
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 8;
    } else {
        fprintf(stderr,
                "[config-ezviz-cshic] NTP configuration could not be read; "
                "no NTP change was requested, continuing.\n");
    }

    char current_ssid[WIFI_LEN_SSID + 1];
    char current_ip[WIFI_LEN_IP + 1];
    get_fixed_string(wifi, WIFI_OFF_SSID, WIFI_LEN_SSID,
                     current_ssid, sizeof(current_ssid));
    get_fixed_string(wifi, WIFI_OFF_IP, WIFI_LEN_IP,
                     current_ip, sizeof(current_ip));
    uint32_t current_key_len = get_le32(wifi, WIFI_OFF_KEYLEN);
    if (opt.preserve_psk &&
        (current_key_len == 0 || current_key_len > WIFI_LEN_PSK)) {
        fprintf(stderr,
                "[config-ezviz-cshic] --preserve-psk requested, but the camera's "
                "current PSK length is %u; refusing to write.\n",
                (unsigned)current_key_len);
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 9;
    }
    if (!opt.force && strcmp(current_ssid, opt.oldssid) != 0) {
        fprintf(stderr,
                "[config-ezviz-cshic] SSID mismatch: camera reports '%s', "
                "--oldssid is '%s'. Refusing to write; use --force to override.\n",
                current_ssid, opt.oldssid);
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 5;
    }

    printf("[config-ezviz-cshic] planned configuration:\n");
    printf("  SSID:    %s -> %s\n", current_ssid, opt.newssid);
    printf("  IP:      %s -> %s\n", current_ip, opt.fixip);
    printf("  netmask: %s\n", opt.netmask);
    printf("  gateway: %s\n", opt.gateway);
    printf("  dns1:    %s\n", opt.dns1);
    printf("  dns2:    %s\n", opt.dns2);
    printf("  DHCP:    off (NETCFG_V30 byUseDhcp=0)\n");
    if (opt.preserve_psk) {
        printf("  PSK:     keep current (not printed)\n");
    } else {
        printf("  PSK:     new value, %zu bytes (not printed)\n", psk_len);
    }
    if (ntp_any) {
        printf("  NTP:     enable=%d", opt.ntp_enable);
        if (opt.ntpserver != NULL) {
            printf(" server=%s", opt.ntpserver);
        }
        if (opt.timezone_set) {
            printf(" timezone=%s", opt.timezone);
        }
        if (opt.ntp_interval_set) {
            printf(" interval=%d", opt.ntp_interval);
        }
        if (opt.ntp_port_set) {
            printf(" port=%d", opt.ntp_port);
        }
        printf("\n");
    }
    printf("  reboot:  %s\n", opt.reboot ? "yes" : "no");

    if (opt.dry_run) {
        printf("[config-ezviz-cshic] dry run: not writing.\n");
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 0;
    }

    /* NTP first: least disruptive write. */
    if (ntp_any) {
        if (opt.ntpserver != NULL) {
            put_fixed_string(ntp, NTP_OFF_SERVER, NTP_LEN_SERVER, opt.ntpserver);
        }
        if (opt.timezone_set) {
            ntp[NTP_OFF_TZ_HOURS] = (BYTE)(int8_t)opt.tz_hours;
            ntp[NTP_OFF_TZ_MINUTES] = (BYTE)(int8_t)opt.tz_minutes;
        }
        if (opt.ntp_interval_set) {
            put_le16(ntp, NTP_OFF_INTERVAL, (uint16_t)opt.ntp_interval);
        }
        if (opt.ntp_port_set) {
            put_le16(ntp, NTP_OFF_PORT, (uint16_t)opt.ntp_port);
        }
        ntp[NTP_OFF_ENABLE] = (BYTE)opt.ntp_enable;

        printf("[config-ezviz-cshic] writing NTP configuration (SET_NTPCFG)...\n");
        if (!g_sdk.SetDVRConfig(user_id, CMD_SET_NTPCFG, -1, ntp, ntp_returned)) {
            sdk_error("NET_DVR_SetDVRConfig(SET_NTPCFG)");
            g_sdk.Logout(user_id);
            g_sdk.Cleanup();
            sdk_unload();
            return 10;
        }
        printf("[config-ezviz-cshic] NTP write accepted.\n");
    }

    /* NETCFG_V30 next: this is where the actual DHCP switch lives. */
    put_fixed_string(netcfg, NETCFG_OFF_IP, NETCFG_LEN_IP, opt.fixip);
    put_fixed_string(netcfg, NETCFG_OFF_MASK, NETCFG_LEN_MASK, opt.netmask);
    put_fixed_string(netcfg, NETCFG_OFF_DNS1, NETCFG_LEN_DNS, opt.dns1);
    put_fixed_string(netcfg, NETCFG_OFF_DNS2, NETCFG_LEN_DNS, opt.dns2);
    put_fixed_string(netcfg, NETCFG_OFF_GATEWAY, NETCFG_LEN_GATEWAY, opt.gateway);
    netcfg[NETCFG_OFF_DHCP] = 0;
    netcfg[NETCFG_OFF_ENABLE_DNS] = 0;

    printf("[config-ezviz-cshic] writing NETCFG_V30 (SET_NETCFG_V30)...\n");
    if (!g_sdk.SetDVRConfig(user_id, CMD_SET_NETCFG_V30, -1,
                            netcfg, netcfg_returned)) {
        sdk_error("NET_DVR_SetDVRConfig(SET_NETCFG_V30)");
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 11;
    }
    printf("[config-ezviz-cshic] NETCFG_V30 write accepted.\n");

    /* WiFi structure (SSID/PSK and mirrored network fields) last. */
    put_fixed_string(wifi, WIFI_OFF_IP, WIFI_LEN_IP, opt.fixip);
    put_fixed_string(wifi, WIFI_OFF_MASK, WIFI_LEN_MASK, opt.netmask);
    put_fixed_string(wifi, WIFI_OFF_GATEWAY, WIFI_LEN_GATEWAY, opt.gateway);
    put_fixed_string(wifi, WIFI_OFF_DNS1, WIFI_LEN_DNS, opt.dns1);
    put_fixed_string(wifi, WIFI_OFF_DNS2, WIFI_LEN_DNS, opt.dns2);
    put_fixed_string(wifi, WIFI_OFF_SSID, WIFI_LEN_SSID, opt.newssid);
    if (!opt.preserve_psk) {
        memset(wifi + WIFI_OFF_PSK, 0, WIFI_LEN_PSK);
        memcpy(wifi + WIFI_OFF_PSK, opt.newwpapsk, psk_len);
        put_le32(wifi, WIFI_OFF_KEYLEN, (uint32_t)psk_len);
    }

    /* Values that were required by the original working configuration. */
    put_le32(wifi, 44, 0);
    put_le32(wifi, 48, 0);
    put_le32(wifi, WIFI_OFF_DHCP, WIFI_DHCP_DISABLED_VALUE);
    put_le32(wifi, WIFI_OFF_AUTODNS, WIFI_AUTODNS_VALUE);

    printf("[config-ezviz-cshic] writing WiFi configuration (SET_WIFI_CFG)...\n");
    if (!g_sdk.SetDVRConfig(user_id, CMD_SET_WIFI_CFG, -1, wifi, returned)) {
        sdk_error("NET_DVR_SetDVRConfig(SET_WIFI_CFG)");
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 6;
    }
    printf("[config-ezviz-cshic] WiFi write accepted.\n");

    /* The AP setup service may reset NETCFG when SET_WIFI_CFG is written.
     * Put the authoritative DHCP/static fields back after the WiFi write. */
    printf("[config-ezviz-cshic] re-writing NETCFG_V30 after WiFi...\n");
    if (!g_sdk.SetDVRConfig(user_id, CMD_SET_NETCFG_V30, -1,
                            netcfg, netcfg_returned)) {
        sdk_error("NET_DVR_SetDVRConfig(SET_NETCFG_V30, final)");
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        return 11;
    }
    printf("[config-ezviz-cshic] final NETCFG_V30 write accepted.\n");

    {
        BYTE final_net[4096];
        memset(final_net, 0, sizeof(final_net));
        DWORD final_size = 0;
        if (g_sdk.GetDVRConfig(user_id, CMD_GET_NETCFG_V30, -1,
                               final_net, (DWORD)sizeof(final_net), &final_size) &&
            final_size >= NETCFG_V30_MIN_SIZE) {
            printf("[config-ezviz-cshic] NETCFG after WiFi: IP=%s DHCP=%s\n",
                   (char *)final_net + NETCFG_OFF_IP,
                   final_net[NETCFG_OFF_DHCP] ? "1" : "0");
        } else {
            printf("[config-ezviz-cshic] NETCFG read-back after WiFi failed.\n");
        }
    }

    if (opt.reboot) {
        printf("[config-ezviz-cshic] rebooting camera...\n");
        if (!g_sdk.RebootDVR(user_id)) {
            sdk_error("NET_DVR_RebootDVR");
        } else {
            printf("[config-ezviz-cshic] reboot request accepted.\n");
        }
        sleep(1);
        g_sdk.Logout(user_id);
        g_sdk.Cleanup();
        sdk_unload();
        printf("[config-ezviz-cshic] reboot requested. If the SSID changed, the "
               "camera will leave AP mode and join '%s' at %s. Reconnect the host "
               "to the target network/VLAN and verify the camera at %s.\n",
               opt.newssid, opt.fixip, opt.fixip);
        return 0;
    }

    /* Read back after a short delay when the camera remains on this network. */
    sleep(2);
    BYTE after[4096];
    memset(after, 0, sizeof(after));
    DWORD after_size = 0;
    if (g_sdk.GetDVRConfig(user_id, CMD_GET_WIFI_CFG, -1,
                           after, (DWORD)sizeof(after), &after_size) &&
        after_size >= WIFI_CFG_SIZE) {
        char ssid[WIFI_LEN_SSID + 1];
        char ip[WIFI_LEN_IP + 1];
        get_fixed_string(after, WIFI_OFF_SSID, WIFI_LEN_SSID, ssid, sizeof(ssid));
        get_fixed_string(after, WIFI_OFF_IP, WIFI_LEN_IP, ip, sizeof(ip));
        printf("[config-ezviz-cshic] read-back: SSID='%s' IP='%s'\n", ssid, ip);
    } else {
        printf("[config-ezviz-cshic] WiFi read-back failed; the camera may already "
               "be applying the new network settings.\n");
    }

    BYTE net_after[4096];
    memset(net_after, 0, sizeof(net_after));
    DWORD net_after_size = 0;
    if (g_sdk.GetDVRConfig(user_id, CMD_GET_NETCFG_V30, -1,
                           net_after, (DWORD)sizeof(net_after), &net_after_size) &&
        net_after_size >= NETCFG_V30_MIN_SIZE) {
        print_current_netcfg(net_after);
    } else {
        printf("[config-ezviz-cshic] NETCFG_V30 read-back failed.\n");
    }

    if (ntp_any) {
        BYTE ntp_after[256];
        memset(ntp_after, 0, sizeof(ntp_after));
        DWORD ntp_after_size = 0;
        if (g_sdk.GetDVRConfig(user_id, CMD_GET_NTPCFG, -1,
                               ntp_after, (DWORD)sizeof(ntp_after), &ntp_after_size) &&
            ntp_after_size >= NTP_CFG_SIZE) {
            print_current_ntp(ntp_after);
        } else {
            printf("[config-ezviz-cshic] NTP read-back failed.\n");
        }
    }

    g_sdk.Logout(user_id);
    g_sdk.Cleanup();
    sdk_unload();
    return 0;
}
