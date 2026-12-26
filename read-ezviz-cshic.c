/*
 * read-ezviz-cshic -- read local EZVIZ CS-H1c settings through HCNetSDK
 *
 * Read-only companion to config-ezviz-cshic.  No camera configuration is
 * written.  The EZVIZ verification code and the WiFi PSK are never printed.
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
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

/* Commands and wire layouts observed on the CS-H1c. */
#define CMD_GET_DEVICECFG_V40 1100
#define CMD_GET_WIFI_CFG 307
#define CMD_GET_NETCFG_V30 1000
#define CMD_GET_NTPCFG 224
#define CMD_GET_TIMECFG 118
#define CMD_GET_COMPRESSCFG_V30 1040
#define CMD_GET_PICCFG_V30 1002
#define CMD_GET_CAMERAPARAMCFG 1067
#define CMD_GET_AUDIO_INPUT 3201
#define CMD_GET_AUDIOOUT_VOLUME 3237
#define CMD_GET_EZVIZ_ACCESS_CFG 3398
#define CMD_GET_DEVSERVER_CFG 3257

#define DEVICECFG_V40_SIZE 180
#define WIFI_CFG_SIZE 296
#define NETCFG_V30_SIZE 1956
#define NTP_CFG_SIZE 80
#define COMPRESSION_CFG_SIZE 116
#define PICCFG_V30_SIZE 7752
#define CAMERAPARAMCFG_SIZE 152
#define AUDIO_INPUT_SIZE 8
#define AUDIOOUT_SIZE 68
#define EZVIZ_ACCESS_SIZE 516
#define DEVSERVER_SIZE 260

#define WIFI_OFF_SSID 108
#define WIFI_OFF_IP 4
#define WIFI_OFF_MASK 20
#define WIFI_OFF_DNS1 52
#define WIFI_OFF_DNS2 68
#define WIFI_OFF_GATEWAY 84
#define WIFI_OFF_DHCP 140
#define WIFI_OFF_AUTODNS 144
#define WIFI_OFF_KEYLEN 148
#define WIFI_LEN_SSID 32
#define WIFI_LEN_IP 16
#define WIFI_LEN_MASK 16
#define WIFI_LEN_DNS 16
#define WIFI_LEN_GATEWAY 16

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

#define NTP_OFF_SERVER 0
#define NTP_OFF_INTERVAL 64
#define NTP_OFF_ENABLE 66
#define NTP_OFF_TZ_HOURS 67
#define NTP_OFF_TZ_MINUTES 68
#define NTP_OFF_PORT 70
#define NTP_LEN_SERVER 64

#define COMP_OFF_MAIN 4
#define COMP_OFF_SUB 88
#define COMP_OFF_RESOLUTION 1
#define COMP_OFF_BITRATE_TYPE 2
#define COMP_OFF_QUALITY 3
#define COMP_OFF_BITRATE 4
#define COMP_OFF_FRAMERATE 8
#define COMP_OFF_IFRAME 12
#define COMP_OFF_VIDEO_ENC 16
#define COMP_OFF_AUDIO_ENC 17

#define PIC_OFF_CHANNEL_NAME 4
#define PIC_OFF_SHOW_CHANNEL_NAME 104
#define PIC_OFF_SHOW_OSD 7676
#define PIC_OFF_OSD_X 7680
#define PIC_OFF_OSD_Y 7682
#define PIC_OFF_OSD_TYPE 7684
#define PIC_OFF_DISP_WEEK 7685
#define PIC_OFF_OSD_ATTRIB 7686
#define PIC_OFF_HOUR_TYPE 7687
#define PIC_OFF_FONT_SIZE 7688
#define PIC_OFF_OSD_COLOR 7689
#define PIC_OFF_ALIGNMENT 7690

#define CAMERA_OFF_BRIGHTNESS 4
#define CAMERA_OFF_CONTRAST 5
#define CAMERA_OFF_SHARPNESS 6
#define CAMERA_OFF_SATURATION 7
#define CAMERA_OFF_HUE 8
#define CAMERA_OFF_ENABLE_FUNC 9
#define CAMERA_OFF_WDR 52
#define CAMERA_OFF_DAYNIGHT 72
#define CAMERA_OFF_BACKLIGHT 84
#define CAMERA_OFF_POWERLINE 116
#define CAMERA_OFF_MIRROR 118

#define EZVIZ_OFF_ENABLE 4
#define EZVIZ_OFF_STATUS 5
#define EZVIZ_OFF_REDIRECT 6
#define EZVIZ_OFF_DOMAIN 7
#define EZVIZ_OFF_NET_MODE 104
#define EZVIZ_OFF_OFFLINE 105
#define EZVIZ_OFF_TIMING 106

/* ------------------------------------------------------------------------- */
/* Dynamically loaded SDK                                                    */
/* ------------------------------------------------------------------------- */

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
    BOOL (*GetDeviceAbility)(LONG user_id, DWORD ability, char *in_buf,
                             DWORD in_len, char *out_buf, DWORD out_len);
    BOOL (*STDXMLConfig)(LONG user_id, NET_DVR_XML_CONFIG_INPUT *input,
                         NET_DVR_XML_CONFIG_OUTPUT *output);
    DWORD (*GetLastError)(void);
    char *(*GetErrorMsg)(LONG *error_no);
    BOOL (*SetLogPrint)(BOOL log_print);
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
            fprintf(stderr, "[read-ezviz-cshic] missing SDK symbol %s: %s\n",
                    name, err);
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
            fprintf(stderr, "[read-ezviz-cshic] cannot read %s: %s\n",
                    path, strerror(errno));
            return -1;
        }
        found = true;
    } else {
        const char *env_dir = getenv("EZVIZ_SDK_DIR");
        const char *dirs[2];
        size_t n = 0;
        if (env_dir != NULL && env_dir[0] != '\0') {
            dirs[n++] = env_dir;
        }
        char cand[8][1024];
        size_t c = 0;
        for (size_t i = 0; i < n; i++) {
            snprintf(cand[c++], sizeof(cand[0]), "%s", dirs[i]);
            snprintf(cand[c++], sizeof(cand[0]), "%s/ezviz_sdk/lib", dirs[i]);
            snprintf(cand[c++], sizeof(cand[0]), "%s/../ezviz_sdk/lib", dirs[i]);
        }
        snprintf(cand[c++], sizeof(cand[0]), "./ezviz_sdk/lib");
        snprintf(cand[c++], sizeof(cand[0]), "../ezviz_sdk/lib");
        snprintf(cand[c++], sizeof(cand[0]), "/app/lib");
        for (size_t i = 0; i < c; i++) {
            snprintf(path, sizeof(path), "%.*s/libhcnetsdk.so",
                     (int)(sizeof(cand[0]) - 1), cand[i]);
            if (access(path, R_OK) == 0) {
                found = true;
                break;
            }
        }
    }

    if (!found) {
        fprintf(stderr,
                "[read-ezviz-cshic] libhcnetsdk.so not found. Use --sdk-dir "
                "or set EZVIZ_SDK_DIR.\n");
        return -1;
    }
    if (verbose) {
        fprintf(stderr, "[read-ezviz-cshic] loading %s\n", path);
    }
    g_sdk.handle = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (g_sdk.handle == NULL) {
        fprintf(stderr, "[read-ezviz-cshic] dlopen(%s) failed: %s\n",
                path, dlerror());
        return -1;
    }

#define LOAD_REQUIRED(field, symbol)                                             \
    do {                                                                         \
        g_sdk.field = (__typeof__(g_sdk.field))sdk_sym(g_sdk.handle, symbol, true); \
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
    LOAD_REQUIRED(GetDeviceAbility, "NET_DVR_GetDeviceAbility");
    LOAD_REQUIRED(STDXMLConfig, "NET_DVR_STDXMLConfig");
    LOAD_REQUIRED(GetLastError, "NET_DVR_GetLastError");
    g_sdk.GetErrorMsg = (__typeof__(g_sdk.GetErrorMsg))sdk_sym(
        g_sdk.handle, "NET_DVR_GetErrorMsg", false);
    g_sdk.SetLogPrint = (__typeof__(g_sdk.SetLogPrint))sdk_sym(
        g_sdk.handle, "NET_DVR_SetLogPrint", false);
#undef LOAD_REQUIRED
    return 0;
}

static void sdk_error(const char *where) {
    DWORD code = g_sdk.GetLastError ? g_sdk.GetLastError() : 0;
    char *message = NULL;
    LONG err = (LONG)code;
    if (g_sdk.GetErrorMsg != NULL) {
        message = g_sdk.GetErrorMsg(&err);
    }
    fprintf(stderr, "[read-ezviz-cshic] %s failed: SDK error %u%s%s\n",
            where, (unsigned)code, message != NULL ? " (" : "",
            message != NULL ? message : "");
    if (message != NULL) {
        fprintf(stderr, ")\n");
    }
}

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static uint16_t get_le16(const BYTE *buf, size_t off) {
    return (uint16_t)buf[off] | (uint16_t)((uint16_t)buf[off + 1] << 8);
}

static uint32_t get_le32(const BYTE *buf, size_t off) {
    return (uint32_t)buf[off] |
           ((uint32_t)buf[off + 1] << 8) |
           ((uint32_t)buf[off + 2] << 16) |
           ((uint32_t)buf[off + 3] << 24);
}

static void put_le32(BYTE *buf, size_t off, uint32_t value) {
    buf[off + 0] = (BYTE)(value & 0xffu);
    buf[off + 1] = (BYTE)((value >> 8) & 0xffu);
    buf[off + 2] = (BYTE)((value >> 16) & 0xffu);
    buf[off + 3] = (BYTE)((value >> 24) & 0xffu);
}

static void get_fixed_string(const BYTE *buf, size_t off, size_t len,
                             char *out, size_t out_size) {
    size_t n = len;
    if (out_size == 0) {
        return;
    }
    if (n >= out_size) {
        n = out_size - 1;
    }
    size_t i = 0;
    while (i < n && buf[off + i] != 0) {
        out[i] = (char)buf[off + i];
        i++;
    }
    out[i] = '\0';
}

static const char *yes_no(int value) {
    return value ? "yes" : "no";
}

static const char *codec_name(int code) {
    switch (code) {
        case 1: return "H.264";
        case 10: return "H.265";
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

static const char *bitrate_control_name(int value) {
    switch (value) {
        case 0: return "CBR";
        case 1: return "VBR";
        default: return "other";
    }
}

static int fps_from_code(int code) {
    static const int codes[] = {0,0,0,0,0,1,2,4,6,8,10,12,16,20,15,18,22,25,30};
    if (code >= 0 && code < (int)(sizeof(codes) / sizeof(codes[0]))) {
        return codes[code];
    }
    return 0;
}

static int bitrate_kbps_from_code(int code) {
    static const int kbps[] = {0,16,32,48,64,80,96,128,160,192,224,256,320,384,
                               448,512,640,768,896,1024,1280,1536,1792,2048,
                               2560,3072,4096,5120,6144,7168,8192,12288};
    if (code >= 0 && code < (int)(sizeof(kbps) / sizeof(kbps[0]))) {
        return kbps[code];
    }
    return 0;
}

static const char *daynight_name(int value) {
    switch (value) {
        case 0: return "day";
        case 1: return "night";
        case 2: return "auto";
        case 3: return "schedule";
        case 4: return "alarm-triggered";
        case 5: return "auto2 (no light sensor)";
        case 6: return "black-light";
        case 7: return "black-light auto";
        case 8: return "black-light schedule";
        default: return "unknown";
    }
}

static const char *audio_name(int code) {
    switch (code) {
        case 0: return "G.722";
        case 1: return "G.711U";
        case 2: return "G.711A";
        case 5: return "MP2L2";
        case 6: return "G.276";
        case 7: return "AAC";
        case 8: return "PCM";
        case 12: return "AAC_LC";
        case 13: return "AAC_LD";
        case 14: return "Opus";
        case 15: return "MP3";
        default: return "unknown";
    }
}

static const char *osd_type_name(int code) {
    switch (code) {
        case 0: return "YYYY-MM-DD";
        case 1: return "MM-DD-YYYY";
        case 2: return "YYYY<date>";
        case 3: return "DD<date>YYYY";
        case 4: return "DD-MM-YYYY";
        case 5: return "DD<date>YYYY";
        case 6: return "MM/DD/YYYY";
        case 7: return "YYYY/MM/DD";
        case 8: return "DD/MM/YYYY";
        default: return "unknown";
    }
}

static const char *resolution_name(int code) {
    switch (code) {
        case 27: return "1920x1080";
        case 19: return "1280x720";
        case 3: return "704x480";
        case 1: return "352x240";
        default: return "unknown";
    }
}

static void print_fps_list(const char *list) {
    const char *p = list;
    bool first = true;
    printf("[");
    while (*p != '\0') {
        while (*p == ',' || *p == ' ') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        char *end = NULL;
        long code = strtol(p, &end, 10);
        if (end == p) {
            break;
        }
        int fps = 0;
        switch ((int)code) {
            case 0: fps = 0; break;
            case 1: fps = 0; break;
            case 2: fps = 0; break;
            case 3: fps = 0; break;
            case 4: fps = 0; break;
            case 5: fps = 1; break;
            case 6: fps = 2; break;
            case 7: fps = 4; break;
            case 8: fps = 6; break;
            case 9: fps = 8; break;
            case 10: fps = 10; break;
            case 11: fps = 12; break;
            case 12: fps = 16; break;
            case 13: fps = 20; break;
            case 14: fps = 15; break;
            case 15: fps = 18; break;
            case 16: fps = 22; break;
            case 17: fps = 25; break;
            case 18: fps = 30; break;
            default: fps = -1; break;
        }
        if (!first) {
            printf(",");
        }
        first = false;
        if (code <= 4) {
            printf("full");
        } else if (fps > 0) {
            printf("%d", fps);
        } else {
            printf("?");
        }
        p = end;
    }
    printf("]");
}

/* ------------------------------------------------------------------------- */
/* Ability XML                                                               */
/* ------------------------------------------------------------------------- */

static bool get_ability(LONG user_id, DWORD type, const char *in_xml,
                        char *out, size_t out_size) {
    memset(out, 0, out_size);
    return g_sdk.GetDeviceAbility(user_id, type, (char *)in_xml,
                                  (DWORD)strlen(in_xml), out,
                                  (DWORD)out_size) != 0;
}

static bool xml_tag_text(const char *start, const char *end, const char *tag,
                         char *out, size_t out_size) {
    char open[64];
    char close[64];
    snprintf(open, sizeof(open), "<%s>", tag);
    snprintf(close, sizeof(close), "</%s>", tag);
    const char *p = strstr(start, open);
    if (p == NULL || (end != NULL && p >= end)) {
        return false;
    }
    p += strlen(open);
    const char *q = strstr(p, close);
    if (q == NULL || (end != NULL && q > end)) {
        return false;
    }
    size_t n = (size_t)(q - p);
    while (n > 0 && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) {
        p++;
        n--;
    }
    while (n > 0 && (p[n - 1] == ' ' || p[n - 1] == '\n' ||
                     p[n - 1] == '\r' || p[n - 1] == '\t')) {
        n--;
    }
    if (n >= out_size) {
        n = out_size - 1;
    }
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

static bool xml_tag_attr(const char *start, const char *end, const char *tag,
                         const char *attr, char *out, size_t out_size) {
    char open[64];
    char needle[96];
    snprintf(open, sizeof(open), "<%s", tag);
    snprintf(needle, sizeof(needle), "%s=\"", attr);
    const char *p = strstr(start, open);
    if (p == NULL || (end != NULL && p >= end)) {
        return false;
    }
    const char *q = strstr(p, needle);
    if (q == NULL || (end != NULL && q >= end)) {
        return false;
    }
    q += strlen(needle);
    const char *r = strchr(q, '"');
    if (r == NULL) {
        return false;
    }
    size_t n = (size_t)(r - q);
    if (n >= out_size) {
        n = out_size - 1;
    }
    memcpy(out, q, n);
    out[n] = '\0';
    return true;
}

static void print_channel_ability(const char *section, const char *end,
                                  const char *label) {
    char range[128] = "";
    char max[32] = "";
    char res[64] = "";
    char fps[128] = "";
    char idx[32] = "";
    const char *p = strstr(section, "<VideoEncodeType>");
    if (p != NULL && p < end) {
        xml_tag_text(p, end, "Range", range, sizeof(range));
    }
    if (strcmp(range, "1") == 0) {
        printf("  %s codec: H.264 only (type 1)\n", label);
    } else if (strcmp(range, "10") == 0) {
        printf("  %s codec: H.265 only (type 10)\n", label);
    } else {
        printf("  %s encode-type range [%s]\n", label, range);
    }

    p = section;
    while (p != NULL && p < end &&
           (p = strstr(p, "<VideoResolutionEntry>")) != NULL && p < end) {
        const char *entry_end = strstr(p, "</VideoResolutionEntry>");
        if (entry_end == NULL || entry_end > end) {
            break;
        }
        idx[0] = res[0] = fps[0] = max[0] = '\0';
        xml_tag_text(p, entry_end, "Index", idx, sizeof(idx));
        xml_tag_text(p, entry_end, "Resolution", res, sizeof(res));
        xml_tag_text(p, entry_end, "VideoFrameRate", fps, sizeof(fps));
        const char *bitrate = strstr(p, "<VideoBitrate>");
        if (bitrate != NULL && bitrate < entry_end) {
            xml_tag_text(bitrate, entry_end, "Max", max, sizeof(max));
        }
        printf("    %s (index %s) fps ", res, idx);
        print_fps_list(fps);
        printf(" max %s kbps\n", max);
        p = entry_end + strlen("</VideoResolutionEntry>");
    }
}

static void print_osd_ability(const char *xml) {
    const char *start = strstr(xml, "<OSD>");
    if (start == NULL) {
        printf("  OSD ability not reported\n");
        return;
    }
    const char *end = strstr(start, "</OSD>");
    if (end == NULL) {
        end = xml + strlen(xml);
    }
    char dates[256] = "";
    char hours[64] = "";
    char week_enabled[32] = "";
    char channel_enabled[32] = "";
    xml_tag_attr(start, end, "OSDType", "opt", dates, sizeof(dates));
    xml_tag_attr(start, end, "OSDHourType", "opt", hours, sizeof(hours));
    const char *week = strstr(start, "<Week>");
    if (week != NULL && week < end) {
        xml_tag_text(week, end, "enabled", week_enabled, sizeof(week_enabled));
    }
    const char *channel = strstr(start, "<ChannelName>");
    if (channel != NULL && channel < end) {
        xml_tag_text(channel, end, "enabled", channel_enabled,
                     sizeof(channel_enabled));
    }
    printf("  date formats: %s\n", dates);
    printf("  hour formats: %s\n", hours);
    printf("  weekday overlay enabled: %s\n", week_enabled);
    printf("  channel-name overlay enabled: %s\n", channel_enabled);
}

/* ------------------------------------------------------------------------- */
/* Read sections                                                             */
/* ------------------------------------------------------------------------- */

static bool read_config(LONG user_id, DWORD command, LONG channel,
                        BYTE *buf, DWORD size, DWORD *returned,
                        const char *label, bool set_size) {
    memset(buf, 0, size);
    if (set_size) {
        put_le32(buf, 0, size);
    }
    DWORD got = 0;
    BOOL ok = g_sdk.GetDVRConfig(user_id, command, channel, buf, size, &got);
    if (returned != NULL) {
        *returned = got;
    }
    if (!ok) {
        sdk_error(label);
        return false;
    }
    return true;
}

static void print_device(LONG user_id) {
    BYTE buf[DEVICECFG_V40_SIZE];
    DWORD returned = 0;
    if (!read_config(user_id, CMD_GET_DEVICECFG_V40, -1, buf, sizeof(buf),
                     &returned, "GET_DEVICECFG_V40", true) ||
        returned < DEVICECFG_V40_SIZE) {
        return;
    }
    char name[64];
    char serial[64];
    char model[64];
    get_fixed_string(buf, 4, 32, name, sizeof(name));
    get_fixed_string(buf, 44, 48, serial, sizeof(serial));
    get_fixed_string(buf, 140, 40, model, sizeof(model));
    uint32_t sw = get_le32(buf, 92);
    uint32_t build = get_le32(buf, 96);
    uint16_t devtype = get_le16(buf, 138);
    printf("\nDevice\n");
    printf("  name: %s\n", name);
    printf("  serial: %s\n", serial);
    printf("  model/type name: %s\n", model);
    printf("  device type: %u\n", (unsigned)devtype);
    printf("  software version: 0x%08X (%u.%u.%u.%u)\n", sw,
           (unsigned)((sw >> 24) & 0xFFu),
           (unsigned)((sw >> 16) & 0xFFu),
           (unsigned)((sw >> 8) & 0xFFu),
           (unsigned)(sw & 0xFFu));
    printf("  software build: 0x%08X\n", build);
}

static void print_network(LONG user_id) {
    BYTE wifi[4096];
    BYTE netcfg[NETCFG_V30_SIZE];
    BYTE ntp[256];
    BYTE timebuf[64];
    DWORD wr = 0, nr = 0, tr = 0, time_ret = 0;

    printf("\nNetwork / time\n");
    if (read_config(user_id, CMD_GET_WIFI_CFG, -1, wifi, sizeof(wifi), &wr,
                    "GET_WIFI_CFG", false) && wr >= WIFI_CFG_SIZE) {
        char ssid[WIFI_LEN_SSID + 1];
        char ip[WIFI_LEN_IP + 1];
        char mask[WIFI_LEN_MASK + 1];
        char gateway[WIFI_LEN_GATEWAY + 1];
        char dns1[WIFI_LEN_DNS + 1];
        char dns2[WIFI_LEN_DNS + 1];
        get_fixed_string(wifi, WIFI_OFF_SSID, WIFI_LEN_SSID, ssid, sizeof(ssid));
        get_fixed_string(wifi, WIFI_OFF_IP, WIFI_LEN_IP, ip, sizeof(ip));
        get_fixed_string(wifi, WIFI_OFF_MASK, WIFI_LEN_MASK, mask, sizeof(mask));
        get_fixed_string(wifi, WIFI_OFF_GATEWAY, WIFI_LEN_GATEWAY,
                         gateway, sizeof(gateway));
        get_fixed_string(wifi, WIFI_OFF_DNS1, WIFI_LEN_DNS, dns1, sizeof(dns1));
        get_fixed_string(wifi, WIFI_OFF_DNS2, WIFI_LEN_DNS, dns2, sizeof(dns2));
        printf("  WiFi: SSID='%s' IP=%s mask=%s gateway=%s DNS1=%s DNS2=%s\n",
               ssid, ip, mask, gateway, dns1, dns2);
        printf("  WiFi struct: dhcp=%u autoDns=%u PSK=%s (%u bytes, not printed)\n",
               get_le32(wifi, WIFI_OFF_DHCP),
               get_le32(wifi, WIFI_OFF_AUTODNS),
               get_le32(wifi, WIFI_OFF_KEYLEN) > 0 ? "present" : "absent",
               (unsigned)get_le32(wifi, WIFI_OFF_KEYLEN));
    }
    if (read_config(user_id, CMD_GET_NETCFG_V30, -1, netcfg, sizeof(netcfg),
                    &nr, "GET_NETCFG_V30", true) && nr >= NETCFG_V30_SIZE) {
        char ip[NETCFG_LEN_IP + 1];
        char mask[NETCFG_LEN_MASK + 1];
        char gateway[NETCFG_LEN_GATEWAY + 1];
        char dns1[NETCFG_LEN_DNS + 1];
        char dns2[NETCFG_LEN_DNS + 1];
        get_fixed_string(netcfg, NETCFG_OFF_IP, NETCFG_LEN_IP, ip, sizeof(ip));
        get_fixed_string(netcfg, NETCFG_OFF_MASK, NETCFG_LEN_MASK, mask, sizeof(mask));
        get_fixed_string(netcfg, NETCFG_OFF_GATEWAY, NETCFG_LEN_GATEWAY,
                         gateway, sizeof(gateway));
        get_fixed_string(netcfg, NETCFG_OFF_DNS1, NETCFG_LEN_DNS, dns1, sizeof(dns1));
        get_fixed_string(netcfg, NETCFG_OFF_DNS2, NETCFG_LEN_DNS, dns2, sizeof(dns2));
        printf("  NETCFG: IP=%s mask=%s gateway=%s DNS1=%s DNS2=%s "
               "DHCP=%s autoDNS=%u\n",
               ip, mask, gateway, dns1, dns2,
               yes_no(netcfg[NETCFG_OFF_DHCP]),
               netcfg[NETCFG_OFF_ENABLE_DNS]);
    }
    if (read_config(user_id, CMD_GET_NTPCFG, -1, ntp, sizeof(ntp), &tr,
                    "GET_NTPCFG", false) && tr >= NTP_CFG_SIZE) {
        char server[NTP_LEN_SERVER + 1];
        get_fixed_string(ntp, NTP_OFF_SERVER, NTP_LEN_SERVER, server, sizeof(server));
        int tzh = (int)(int8_t)ntp[NTP_OFF_TZ_HOURS];
        int tzm = (int)(int8_t)ntp[NTP_OFF_TZ_MINUTES];
        printf("  NTP: server=%s enabled=%s interval=%u port=%u timezone=UTC%+03d:%02d\n",
               server, yes_no(ntp[NTP_OFF_ENABLE]),
               get_le16(ntp, NTP_OFF_INTERVAL), get_le16(ntp, NTP_OFF_PORT),
               tzh, tzm < 0 ? -tzm : tzm);
    }
    if (read_config(user_id, CMD_GET_TIMECFG, -1, timebuf, sizeof(timebuf),
                    &time_ret, "GET_TIMECFG", false) && time_ret >= 24) {
        printf("  camera time: %04u-%02u-%02u %02u:%02u:%02u\n",
               get_le32(timebuf, 0), get_le32(timebuf, 4), get_le32(timebuf, 8),
               get_le32(timebuf, 12), get_le32(timebuf, 16), get_le32(timebuf, 20));
    }
}

static void print_streams(LONG user_id) {
    BYTE comp[COMPRESSION_CFG_SIZE];
    DWORD got = 0;
    if (!read_config(user_id, CMD_GET_COMPRESSCFG_V30, 1, comp, sizeof(comp),
                     &got, "GET_COMPRESSCFG_V30", true) ||
        got < COMPRESSION_CFG_SIZE) {
        printf("\nStreams: could not read compression config\n");
        return;
    }
    printf("\nStreams\n");
    static const int offsets[] = {COMP_OFF_MAIN, COMP_OFF_SUB};
    static const char *labels[] = {"main", "sub"};
    for (int channel = 0; channel < 2; channel++) {
        int off = offsets[channel];
        const BYTE *b = comp + off;
        int enc = b[COMP_OFF_VIDEO_ENC];
        int res = b[COMP_OFF_RESOLUTION];
        int fps_code = (int)get_le32(comp, (size_t)off + COMP_OFF_FRAMERATE);
        int bitrate_code = (int)get_le32(comp, (size_t)off + COMP_OFF_BITRATE);
        int bitrate_type = b[COMP_OFF_BITRATE_TYPE];
        int quality = b[COMP_OFF_QUALITY];
        int iframe = (int)get_le16(comp, (size_t)off + COMP_OFF_IFRAME);
        int audio = b[COMP_OFF_AUDIO_ENC];
        printf("  %s: %s resolution-index=%d(%s) fps-index=%d fps=%d "
               "max-bitrate-index=%d max-bitrate=%d-kbps bitrate-control=%s "
               "I-frame=%d quality=%s(%d) audio-enc=%d(%s)\n",
               labels[channel], codec_name(enc), res, resolution_name(res),
               fps_code, fps_from_code(fps_code), bitrate_code,
               bitrate_kbps_from_code(bitrate_code),
               bitrate_control_name(bitrate_type), iframe,
               quality_name(quality), quality, audio, audio_name(audio));
    }
}

static void print_stream_ability(LONG user_id, bool verbose) {
    char xml[2 * 1024 * 1024];
    const char *input =
        "<AudioVideoCompressInfo><VideoChannelNumber>1</VideoChannelNumber>"
        "</AudioVideoCompressInfo>";
    if (!get_ability(user_id, 8, input, xml, sizeof(xml))) {
        printf("\nStream capability: query failed\n");
        return;
    }
    if (verbose) {
        printf("\nStream ability XML\n%s\n", xml);
    }
    printf("\nStream capability (AudioVideoCompressInfo)\n");
    const char *main = strstr(xml, "<MainChannel>");
    const char *main_end = main != NULL ? strstr(main, "</MainChannel>") : NULL;
    const char *sub = strstr(xml, "<SubChannelList>");
    const char *sub_end = sub != NULL ? strstr(sub, "</SubChannelList>") : NULL;
    if (main != NULL && main_end != NULL) {
        print_channel_ability(main, main_end, "main");
    }
    if (sub != NULL && sub_end != NULL) {
        print_channel_ability(sub, sub_end, "sub");
    }
    char audio_range[64] = "";
    const char *audio = strstr(xml, "<MainAudioEncodeType>");
    if (audio != NULL) {
        xml_tag_text(audio, NULL, "Range", audio_range, sizeof(audio_range));
    }
    if (strcmp(audio_range, "7") == 0) {
        printf("  main audio codec: AAC (type 7)\n");
    } else {
        printf("  main audio encode-type range [%s]\n", audio_range);
    }
}

static void print_osd(LONG user_id, LONG user_id_for_ability, bool verbose) {
    BYTE pic[32768];
    DWORD got = 0;
    printf("\nOSD\n");
    memset(pic, 0, sizeof(pic));
    put_le32(pic, 0, PICCFG_V30_SIZE);
    BOOL ok = g_sdk.GetDVRConfig(user_id, CMD_GET_PICCFG_V30, 1,
                                 pic, (DWORD)sizeof(pic), &got);
    if (ok && got >= PICCFG_V30_SIZE) {
        char chan[33];
        get_fixed_string(pic, PIC_OFF_CHANNEL_NAME, 32, chan, sizeof(chan));
        printf("  channel name: '%s' (show=%s)\n", chan,
               yes_no(get_le32(pic, PIC_OFF_SHOW_CHANNEL_NAME)));
        printf("  timestamp show=%s position=(%u,%u) type=%u (%s) weekday=%s "
               "attrib=%u hour=%s font=%u%s colorType=%u align=%u\n",
               yes_no(get_le32(pic, PIC_OFF_SHOW_OSD)),
               get_le16(pic, PIC_OFF_OSD_X), get_le16(pic, PIC_OFF_OSD_Y),
               pic[PIC_OFF_OSD_TYPE], osd_type_name(pic[PIC_OFF_OSD_TYPE]),
               yes_no(pic[PIC_OFF_DISP_WEEK]),
               pic[PIC_OFF_OSD_ATTRIB],
               pic[PIC_OFF_HOUR_TYPE] == 0 ? "24h" : "12h",
               pic[PIC_OFF_FONT_SIZE],
               pic[PIC_OFF_FONT_SIZE] == 0xFF ? " (adaptive)" : "",
               pic[PIC_OFF_OSD_COLOR], pic[PIC_OFF_ALIGNMENT]);
    } else {
        printf("  picture config read failed\n");
    }

    char xml[2 * 1024 * 1024];
    const char *input =
        "<VideoPicAbility version=\"2.0\"><channelNO>1</channelNO>"
        "</VideoPicAbility>";
    if (get_ability(user_id_for_ability, 14, input, xml, sizeof(xml))) {
        if (verbose) {
            printf("\nOSD ability XML\n%s\n", xml);
        }
        print_osd_ability(xml);
    } else {
        printf("  OSD ability query failed\n");
    }
}

static void print_image_ir(LONG user_id) {
    BYTE cam[CAMERAPARAMCFG_SIZE];
    BYTE srv[DEVSERVER_SIZE];
    DWORD got = 0;
    printf("\nImage / day-night / IR\n");
    if (read_config(user_id, CMD_GET_CAMERAPARAMCFG, 1, cam, sizeof(cam),
                    &got, "GET_CAMERAPARAMCFG", true) &&
        got >= CAMERAPARAMCFG_SIZE) {
        uint8_t fn = cam[CAMERA_OFF_ENABLE_FUNC];
        printf("  image: brightness=%u contrast=%u sharpness=%u saturation=%u hue=%u\n",
               cam[CAMERA_OFF_BRIGHTNESS], cam[CAMERA_OFF_CONTRAST],
               cam[CAMERA_OFF_SHARPNESS], cam[CAMERA_OFF_SATURATION],
               cam[CAMERA_OFF_HUE]);
        printf("  enable-func=0x%02X (smart-IR/anti-overexposure=%s, "
               "low-illumination=%s, strong-light-suppression=%s)\n",
               fn, yes_no(fn & 0x01), yes_no(fn & 0x02), yes_no(fn & 0x04));
        printf("  WDR mode=%u level=%u backlight-mode=%u level=%u mirror=%u "
               "powerline=%s\n",
               cam[CAMERA_OFF_WDR], cam[CAMERA_OFF_WDR + 1],
               cam[CAMERA_OFF_BACKLIGHT], cam[CAMERA_OFF_BACKLIGHT + 1],
               cam[CAMERA_OFF_MIRROR],
               cam[CAMERA_OFF_POWERLINE] == 0 ? "50Hz" : "60Hz");
        printf("  day-night type=%u (%s) schedule=%s begin=%02u:%02u:%02u "
               "end=%02u:%02u:%02u thresholds=%u/%u/%u\n",
               cam[CAMERA_OFF_DAYNIGHT],
               daynight_name(cam[CAMERA_OFF_DAYNIGHT]),
               yes_no(cam[CAMERA_OFF_DAYNIGHT + 1]),
               cam[CAMERA_OFF_DAYNIGHT + 2], cam[CAMERA_OFF_DAYNIGHT + 7],
               cam[CAMERA_OFF_DAYNIGHT + 8],
               cam[CAMERA_OFF_DAYNIGHT + 3], cam[CAMERA_OFF_DAYNIGHT + 9],
               cam[CAMERA_OFF_DAYNIGHT + 10],
               cam[CAMERA_OFF_DAYNIGHT + 4], cam[CAMERA_OFF_DAYNIGHT + 5],
               cam[CAMERA_OFF_DAYNIGHT + 6]);
    }
    bool got_ir = false;
    for (int ch = -1; ch <= 1; ch += 2) {
        memset(srv, 0, sizeof(srv));
        put_le32(srv, 0, DEVSERVER_SIZE);
        DWORD srv_ret = 0;
        if (g_sdk.GetDVRConfig(user_id, CMD_GET_DEVSERVER_CFG, ch, srv,
                               (DWORD)sizeof(srv), &srv_ret) &&
            srv_ret >= DEVSERVER_SIZE) {
            got_ir = true;
            printf("  DEVSERVER: IR-lamp-server=%s telnet=%s ABF=%s LED=%s "
                   "auto-defog=%s supplement-light=%s deicing=%s\n",
                   yes_no(srv[4]), yes_no(srv[5]), yes_no(srv[6]),
                   yes_no(srv[7]), yes_no(srv[8]), yes_no(srv[9]),
                   yes_no(srv[10]));
            break;
        }
    }
    if (!got_ir) {
        printf("  IR-lamp/supplement-light command (3257) is not supported by "
               "this camera; IR is tied to day/night mode\n");
    }
}

static void print_audio(LONG user_id) {
    BYTE in[64];
    BYTE out[AUDIOOUT_SIZE];
    DWORD got = 0;
    printf("\nAudio\n");
    if (read_config(user_id, CMD_GET_AUDIO_INPUT, 1, in, sizeof(in), &got,
                    "GET_AUDIO_INPUT", false) && got >= 3) {
        printf("  input: type=%u volume=%u noise-filter=%s\n",
               in[0], in[1], yes_no(in[2]));
    }
    if (read_config(user_id, CMD_GET_AUDIOOUT_VOLUME, 1, out, sizeof(out),
                    &got, "GET_AUDIOOUT_VOLUME", true) && got >= 5) {
        printf("  output volume=%u\n", out[4]);
    }
}

static void print_cloud(LONG user_id) {
    BYTE buf[EZVIZ_ACCESS_SIZE];
    DWORD got = 0;
    printf("\nEZVIZ cloud access\n");
    if (!read_config(user_id, CMD_GET_EZVIZ_ACCESS_CFG, 1, buf, sizeof(buf),
                     &got, "GET_EZVIZ_ACCESS_CFG", true) ||
        got < EZVIZ_ACCESS_SIZE) {
        printf("  could not read EZVIZ access config\n");
        return;
    }
    char domain[65];
    get_fixed_string(buf, EZVIZ_OFF_DOMAIN, 64, domain, sizeof(domain));
    printf("  enable=%s status=%u (%s) allow-redirect=%u domain=%s "
           "net-mode=%u offline-status=%u enable-timing=%s\n",
           yes_no(buf[EZVIZ_OFF_ENABLE]), buf[EZVIZ_OFF_STATUS],
           buf[EZVIZ_OFF_STATUS] == 1 ? "online" :
           (buf[EZVIZ_OFF_STATUS] == 2 ? "offline" : "reserved"),
           buf[EZVIZ_OFF_REDIRECT], domain, buf[EZVIZ_OFF_NET_MODE],
           buf[EZVIZ_OFF_OFFLINE], yes_no(buf[EZVIZ_OFF_TIMING]));
    printf("  verification/operate codes: present, redacted\n");
}

static bool stdxml_get(LONG user_id, const char *request, char *out,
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
    }
    return true;
}

static void print_services(LONG user_id, bool verbose) {
    char out[65536];
    printf("\nServices / EZVIZ capabilities\n");
    if (stdxml_get(user_id,
                   "GET /ISAPI/EZVIZ/IPC/System/servicesSwitch?format=json\r\n",
                   out, sizeof(out))) {
        printf("  servicesSwitch: %s\n", out);
    }
    if (stdxml_get(user_id,
                   "GET /ISAPI/EZVIZ/IPC/capabilities?format=json\r\n",
                   out, sizeof(out))) {
        if (verbose) {
            printf("  capabilities JSON:\n%s\n", out);
        } else {
            printf("  capabilities: %s\n", out);
        }
    }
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
    const char *sdk_dir;
    bool verbose;
} options_t;

static void usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage:\n"
        "  %s --ip IP --vericode CODE [OPTIONS]\n"
        "\n"
        "Required:\n"
        "  --ip IPv4              Camera address (alias --host; default 192.168.8.1)\n"
        "  --vericode CODE        Local device verification code (admin password)\n"
        "\n"
        "Connection:\n"
        "  --port PORT            HCNetSDK command port (default 8000; 8443 with TLS)\n"
        "  --https 0|1            Use TLS (default 0, or 1 if port is 8443)\n"
        "  --user USER            Login user (default admin)\n"
        "  --sdk-dir DIR          Directory containing libhcnetsdk.so\n"
        "\n"
        "Output:\n"
        "  --verbose              Include raw ability XML and more detail\n"
        "  -h, --help             Show this help\n"
        "  --version              Show version\n"
        "\n"
        "The read tool is read-only. It prints device/network/time, stream\n"
        "encoding and supported limits, OSD, image/day-night/IR, audio, EZVIZ\n"
        "cloud status (codes redacted), servicesSwitch and capabilities.\n"
        "\n"
        "Example (AP mode with plain 8000):\n"
        "  %s --ip 192.168.8.1 --vericode '<device-code>'\n"
        "\n"
        "Example (provisioned camera, TLS on 8443):\n"
        "  %s --ip 192.168.10.110 --port 8443 --https 1 --vericode '<device-code>'\n",
        prog, prog, prog);
}

static int parse_options(int argc, char **argv, options_t *opt) {
    static const struct option long_opts[] = {
        {"ip", required_argument, NULL, 'H'},
        {"host", required_argument, NULL, 'H'},
        {"port", required_argument, NULL, 'P'},
        {"https", required_argument, NULL, 'S'},
        {"user", required_argument, NULL, 'u'},
        {"vericode", required_argument, NULL, 'v'},
        {"sdk-dir", required_argument, NULL, 's'},
        {"verbose", no_argument, NULL, 'V'},
        {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, 'j'},
        {NULL, 0, NULL, 0},
    };
    memset(opt, 0, sizeof(*opt));
    opt->host = "192.168.8.1";
    opt->port = 0;
    opt->user = "admin";
    int c;
    while ((c = getopt_long(argc, argv, "h", long_opts, NULL)) != -1) {
        switch (c) {
            case 'H': opt->host = optarg; break;
            case 'P': opt->port = atoi(optarg); opt->port_set = true; break;
            case 'S':
                if (strcmp(optarg, "0") == 0) {
                    opt->https = false;
                } else if (strcmp(optarg, "1") == 0) {
                    opt->https = true;
                } else {
                    fprintf(stderr, "[read-ezviz-cshic] --https expects 0 or 1\n");
                    return -1;
                }
                opt->https_set = true;
                break;
            case 'u': opt->user = optarg; break;
            case 'v': opt->vericode = optarg; break;
            case 's': opt->sdk_dir = optarg; break;
            case 'V': opt->verbose = true; break;
            case 'h':
                usage(stdout, "read-ezviz-cshic");
                exit(0);
            case 'j':
                printf("read-ezviz-cshic 1.0\n");
                exit(0);
            default:
                usage(stderr, "read-ezviz-cshic");
                return -1;
        }
    }
    if (optind < argc) {
        fprintf(stderr, "[read-ezviz-cshic] unexpected argument: %s\n", argv[optind]);
        return -1;
    }
    if (!opt->port_set) {
        opt->port = opt->https_set ? (opt->https ? 8443 : 8000) : 8000;
    }
    if (!opt->https_set && opt->port == 8443) {
        opt->https = true;
    }
    if (opt->vericode == NULL || opt->vericode[0] == '\0') {
        fprintf(stderr, "[read-ezviz-cshic] missing --vericode\n");
        return -1;
    }
    if (opt->port <= 0 || opt->port > 65535) {
        fprintf(stderr, "[read-ezviz-cshic] invalid port: %d\n", opt->port);
        return -1;
    }
    if (strlen(opt->host) > NET_DVR_DEV_ADDRESS_MAX_LEN - 1) {
        fprintf(stderr, "[read-ezviz-cshic] IP address too long\n");
        return -1;
    }
    if (strlen(opt->vericode) > NET_DVR_LOGIN_PASSWD_MAX_LEN - 1) {
        fprintf(stderr, "[read-ezviz-cshic] --vericode too long\n");
        return -1;
    }
    if (strlen(opt->user) > NET_DVR_LOGIN_USERNAME_MAX_LEN - 1) {
        fprintf(stderr, "[read-ezviz-cshic] --user too long\n");
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    options_t opt;
    if (parse_options(argc, argv, &opt) != 0) {
        return 1;
    }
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
    printf("[read-ezviz-cshic] connecting to %s:%d (%s)...\n",
           opt.host, opt.port, opt.https ? "TLS" : "plain");
    LONG user_id = g_sdk.Login_V40(&login, &device);
    if (user_id < 0) {
        sdk_error("NET_DVR_Login_V40");
        g_sdk.Cleanup();
        sdk_unload();
        return 3;
    }
    printf("[read-ezviz-cshic] logged in (user id %ld)\n", (long)user_id);

    print_device(user_id);
    print_network(user_id);
    print_streams(user_id);
    print_stream_ability(user_id, opt.verbose);
    print_osd(user_id, user_id, opt.verbose);
    print_image_ir(user_id);
    print_audio(user_id);
    print_cloud(user_id);
    print_services(user_id, opt.verbose);

    printf("\n[read-ezviz-cshic] done\n");
    g_sdk.Logout(user_id);
    g_sdk.Cleanup();
    sdk_unload();
    return 0;
}
