/*
 * read-ezviz-cshic 1.26: no-SDK CS-H1c read-only audit using the MUXH protocol.
 * Covers login, MUXH framing, all config reads, cloud/services capabilities.
 * No extern library; only libc and OpenSSL are linked.
 */
#define _GNU_SOURCE
#define OPENSSL_SUPPRESS_DEPRECATED
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <stdbool.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <time.h>
#include <pthread.h>
static int g_login_count = 0;
static int g_cmd_count = 0;
static double g_program_start = 0;
static SSL_CTX *g_tls_ctx = NULL;
static SSL_SESSION *g_tls_session = NULL;
static int g_resume_enabled = 0;
static pthread_mutex_t g_tls_session_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_force_tls12 = 0;
#define LOGIN_FAMILY 0x5a000000u
#define LOGIN_FIELD12 0x00010000u
#define USERNAME_LEN 48
#define RSA_BLOCK 128
#define SEED_LEN 64
typedef struct {
    int fd;
    SSL_CTX *ctx;
    SSL *ssl;
    int session_reused;
} conn_t;
static conn_t g_login_conn;
static int g_login_conn_open = 0;
static int g_muxh_mode = 0;
static int g_muxh_disabled = 0;
static uint32_t g_muxh_seq = 0;
typedef uint8_t BYTE;
static void put_be32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static void put_be16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}

static int read_exact(conn_t *c, unsigned char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = c->ssl != NULL ? SSL_read(c->ssl, buf + got, (int)(len - got))
                               : (int)read(c->fd, buf + got, len - got);
        if (n <= 0) {
            if (c->ssl != NULL) {
                int e = SSL_get_error(c->ssl, n);
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                    return -1;
                }
            }
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static int write_exact(conn_t *c, const unsigned char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = c->ssl != NULL ? SSL_write(c->ssl, buf + sent, (int)(len - sent))
                               : (int)write(c->fd, buf + sent, len - sent);
        if (n <= 0) {
            if (c->ssl != NULL) {
                int e = SSL_get_error(c->ssl, n);
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                    return -1;
                }
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static unsigned char *read_frame(conn_t *c, size_t *body_len, uint32_t *field4,
                                 uint32_t *field8, uint32_t *field12) {
    unsigned char hdr[16];
    if (read_exact(c, hdr, sizeof(hdr)) != 0) {
        return NULL;
    }
    uint32_t total = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                     ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    if (total < 16 || total > 1024 * 1024) {
        return NULL;
    }
    *body_len = (size_t)total - 16;
    *field4 = ((uint32_t)hdr[4] << 24) | ((uint32_t)hdr[5] << 16) |
              ((uint32_t)hdr[6] << 8) | (uint32_t)hdr[7];
    *field8 = ((uint32_t)hdr[8] << 24) | ((uint32_t)hdr[9] << 16) |
              ((uint32_t)hdr[10] << 8) | (uint32_t)hdr[11];
    *field12 = ((uint32_t)hdr[12] << 24) | ((uint32_t)hdr[13] << 16) |
               ((uint32_t)hdr[14] << 8) | (uint32_t)hdr[15];
    unsigned char *body = malloc(*body_len + 1);
    if (body == NULL) {
        return NULL;
    }
    if (*body_len > 0 && read_exact(c, body, *body_len) != 0) {
        free(body);
        return NULL;
    }
    body[*body_len] = '\0';
    return body;
}

static unsigned char *build_frame(size_t body_len, uint32_t f4, uint32_t f8,
                                  uint32_t f12, const unsigned char *body) {
    unsigned char *buf = malloc(16 + body_len);
    if (buf == NULL) {
        return NULL;
    }
    put_be32(buf, (uint32_t)(16 + body_len));
    put_be32(buf + 4, f4);
    put_be32(buf + 8, f8);
    put_be32(buf + 12, f12);
    memcpy(buf + 16, body, body_len);
    return buf;
}

static void login_prefix(unsigned char prefix[20], const unsigned char local_ip[4],
                         const unsigned char mac[6]) {
    static const unsigned char first[8] = {0x05, 0x01, 0x3d, 0x4b, 0, 0, 1, 1};
    memcpy(prefix, first, 8);
    prefix[8] = local_ip[3];
    prefix[9] = local_ip[2];
    prefix[10] = local_ip[1];
    prefix[11] = local_ip[0];
    memcpy(prefix + 12, mac, 6);
    prefix[18] = 0x6f;
    prefix[19] = 0x00;
}

static int get_local_ipv4(int fd, unsigned char out[4]) {
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &slen) != 0) {
        return -1;
    }
    if (ss.ss_family != AF_INET) {
        return -1;
    }
    memcpy(out, &((struct sockaddr_in *)&ss)->sin_addr, 4);
    return 0;
}

static int get_local_mac(const unsigned char local_ip[4], unsigned char mac[6]) {
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) {
        memset(mac, 0, 6);
        return -1;
    }
    const char *chosen = NULL;
    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        if (local_ip[0] != 127 &&
            memcmp(&sin->sin_addr, local_ip, 4) == 0) {
            chosen = ifa->ifa_name;
            break;
        }
        if (chosen == NULL && local_ip[0] == 127 &&
            (sin->sin_addr.s_addr & 0xff) != 127) {
            chosen = ifa->ifa_name;
        }
    }
    if (chosen == NULL) {
        for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
            if (ifa->ifa_addr != NULL && ifa->ifa_addr->sa_family == AF_INET) {
                struct sockaddr_in *sin2 = (struct sockaddr_in *)ifa->ifa_addr;
                if ((sin2->sin_addr.s_addr & 0xff) != 127) {
                    chosen = ifa->ifa_name;
                    break;
                }
            }
        }
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd >= 0 && chosen != NULL) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, chosen, IFNAMSIZ - 1);
        if (ioctl(fd, SIOCGIFHWADDR, &ifr) == 0) {
            memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
            close(fd);
            freeifaddrs(ifaddr);
            return 0;
        }
    }
    if (fd >= 0) close(fd);
    freeifaddrs(ifaddr);
    memset(mac, 0, 6);
    return -1;
}

static int connect_tcp(const char *host, const char *port, int use_tls,
                       conn_t *c) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "[login] getaddrinfo: %s\n", gai_strerror(rc));
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        fprintf(stderr, "[login] TCP connect failed: %s\n", strerror(errno));
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = 8;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    c->fd = fd;
    c->ctx = NULL;
    c->ssl = NULL;
    if (!use_tls) {
        return 0;
    }
    if (g_tls_ctx == NULL) {
        g_tls_ctx = SSL_CTX_new(TLS_client_method());
        if (g_tls_ctx == NULL) {
            ERR_print_errors_fp(stderr);
            close(fd);
            c->fd = -1;
            return -1;
        }
        SSL_CTX_set_verify(g_tls_ctx, SSL_VERIFY_NONE, NULL);
        SSL_CTX_set_session_cache_mode(g_tls_ctx, SSL_SESS_CACHE_CLIENT);
        (void)SSL_CTX_set1_groups_list(g_tls_ctx,
                                       "X25519:P-256:X448:P-521:P-384");
        SSL_CTX_set_options(g_tls_ctx,
                            SSL_OP_NO_RENEGOTIATION |
                            SSL_OP_NO_TX_CERTIFICATE_COMPRESSION |
                            SSL_OP_NO_RX_CERTIFICATE_COMPRESSION);
        if (g_force_tls12) {
            (void)SSL_CTX_set_max_proto_version(g_tls_ctx, TLS1_2_VERSION);
        }
    }
    c->ssl = SSL_new(g_tls_ctx);
    if (c->ssl != NULL) {
        if (g_resume_enabled && g_tls_session != NULL) {
            SSL_set_session(c->ssl, g_tls_session);
        }
    }
    if (c->ssl == NULL || SSL_set_fd(c->ssl, fd) != 1 ||
        SSL_connect(c->ssl) != 1) {
        ERR_print_errors_fp(stderr);
        if (c->ssl) SSL_free(c->ssl);
        c->ssl = NULL;
        close(fd);
        c->fd = -1;
        return -1;
    }
    c->session_reused = SSL_session_reused(c->ssl);
    return 0;
}

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        uint8_t hi = (uint8_t)(a & 0x80);
        a = (uint8_t)(a << 1);
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

static uint8_t gf_pow(uint8_t a, unsigned int e) {
    uint8_t r = 1;
    while (e) {
        if (e & 1) r = gf_mul(r, a);
        a = gf_mul(a, a);
        e >>= 1;
    }
    return r;
}

static uint8_t sbox_byte(uint8_t x) {
    uint8_t inv = x ? gf_pow(x, 254) : 0;
    uint8_t r = (uint8_t)(inv ^ ((inv << 1) | (inv >> 7)) ^
                          ((inv << 2) | (inv >> 6)) ^
                          ((inv << 3) | (inv >> 5)) ^
                          ((inv << 4) | (inv >> 4)));
    return (uint8_t)(r ^ 0x63);
}

static void aes4_expand(const uint8_t key[16], uint8_t rk[5][16]) {
    uint8_t w[20][4];
    for (int i = 0; i < 4; i++) {
        memcpy(w[i], key + 4 * i, 4);
    }
    uint8_t rcon = 1;
    for (int i = 4; i < 20; i++) {
        uint8_t t[4];
        memcpy(t, w[i - 1], 4);
        if (i % 4 == 0) {
            uint8_t tmp = t[0];
            t[0] = sbox_byte(t[1]);
            t[1] = sbox_byte(t[2]);
            t[2] = sbox_byte(t[3]);
            t[3] = sbox_byte(tmp);
            t[0] ^= rcon;
            rcon = gf_mul(rcon, 2);
        }
        for (int j = 0; j < 4; j++) {
            w[i][j] = (uint8_t)(w[i - 4][j] ^ t[j]);
        }
    }
    for (int r = 0; r < 5; r++) {
        for (int c = 0; c < 4; c++) {
            memcpy(rk[r] + 4 * c, w[4 * r + c], 4);
        }
    }
}

static void aes4_encrypt(const uint8_t in[16], const uint8_t key[16],
                         uint8_t out[16]) {
    uint8_t rk[5][16];
    aes4_expand(key, rk);
    uint8_t st[16];
    for (int i = 0; i < 16; i++) st[i] = (uint8_t)(in[i] ^ rk[0][i]);
    for (int round = 1; round <= 3; round++) {
        uint8_t sb[16];
        for (int i = 0; i < 16; i++) sb[i] = sbox_byte(st[i]);
        const int shift[16] = {0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11};
        uint8_t sr[16];
        for (int i = 0; i < 16; i++) sr[i] = sb[shift[i]];
        uint8_t mc[16];
        for (int c = 0; c < 4; c++) {
            uint8_t *col = sr + 4 * c;
            uint8_t x0 = gf_mul(col[0], 2), x1 = gf_mul(col[1], 2);
            uint8_t x2 = gf_mul(col[2], 2), x3 = gf_mul(col[3], 2);
            mc[4*c+0] = (uint8_t)(x0 ^ col[3] ^ col[2] ^ x1 ^ col[1]);
            mc[4*c+1] = (uint8_t)(x1 ^ col[0] ^ col[3] ^ x2 ^ col[2]);
            mc[4*c+2] = (uint8_t)(x2 ^ col[1] ^ col[0] ^ x3 ^ col[3]);
            mc[4*c+3] = (uint8_t)(x3 ^ col[2] ^ col[1] ^ x0 ^ col[0]);
        }
        for (int i = 0; i < 16; i++) st[i] = (uint8_t)(mc[i] ^ rk[round][i]);
    }
    uint8_t sb[16];
    for (int i = 0; i < 16; i++) sb[i] = sbox_byte(st[i]);
    const int shift[16] = {0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11};
    for (int i = 0; i < 16; i++) st[i] = (uint8_t)(sb[shift[i]] ^ rk[4][i]);
    memcpy(out, st, 16);
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static uint32_t get_be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t get_be16(const unsigned char *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t get_le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static uint32_t auth_word(const unsigned char session_raw[4],
                          const unsigned char mac[6],
                          const unsigned char challenge[16],
                          uint32_t command_id, uint32_t addend) {
    uint32_t session_word = get_be32(session_raw);
    uint32_t mask = 0;
    for (int i = 0; i < 6; i++) {
        mask += (uint32_t)(mac[i] & ((session_word >> (5 * i)) & 0xFF));
    }
    uint32_t input = (uint32_t)((command_id * 2u) + mask);
    unsigned char block[16];
    memset(block, 0, sizeof(block));
    put_le32(block, input);
    unsigned char transformed[16];
    aes4_encrypt(block, challenge, transformed);
    unsigned char folded[4];
    for (int i = 0; i < 4; i++) {
        folded[i] = (unsigned char)(transformed[i] ^ transformed[i + 4] ^
                                    transformed[i + 8] ^ transformed[i + 12]);
    }
    return (uint32_t)(get_le32(folded) + addend);
}

static void close_conn(conn_t *c);
static unsigned char *build_stdxml_frame(const unsigned char local_ip[4],
                                           const unsigned char mac[6],
                                           const unsigned char session_raw[4],
                                           uint32_t auth_seed,
                                           const unsigned char challenge[16],
                                           const char *request,
                                           size_t *frame_len) {
    size_t req_len = strlen(request);
    size_t tail_len = 8 + 4 + 4 + 4 + req_len;
    size_t body_len = 4 + 4 + 8 + tail_len;
    unsigned char *body = malloc(body_len);
    unsigned char *frame = malloc(16 + body_len);
    if (body == NULL || frame == NULL) {
        free(body); free(frame); return NULL;
    }
    size_t pos = 0;
    body[pos++] = local_ip[3];
    body[pos++] = local_ip[2];
    body[pos++] = local_ip[1];
    body[pos++] = local_ip[0];
    memcpy(body + pos, session_raw, 4); pos += 4;
    memcpy(body + pos, mac, 6); pos += 6;
    put_be16(body + pos, 0); pos += 2;
    memset(body + pos, 0, 8); pos += 8;
    put_be32(body + pos, (uint32_t)(12 + req_len)); pos += 4;
    put_be32(body + pos, (uint32_t)req_len); pos += 4;
    body[pos++] = 0x01; body[pos++] = 0; body[pos++] = 0; body[pos++] = 0;
    memcpy(body + pos, request, req_len); pos += req_len;
    if (pos != body_len) { free(body); free(frame); return NULL; }
    uint32_t auth = auth_word(session_raw, mac, challenge, 0x117000u, auth_seed);
    put_be32(frame, (uint32_t)(16 + body_len));
    put_be32(frame + 4, 0x63000000u);
    put_be32(frame + 8, auth);
    put_be32(frame + 12, 0x117000u);
    memcpy(frame + 16, body, body_len);
    free(body);
    *frame_len = 16 + body_len;
    return frame;
}

static uint32_t muxh_header_f4(uint32_t command_id) {
    switch (command_id) {
        case 0x20141u:
        case 0x110000u:
            return 1;
        case 0x110040u:
        case 0x110010u:
        case 0x111096u:
        case 0x113201u:
        case 0x113026u:
            return 2;
        case 0x113420u:
            return 3;
        default:
            return 0;
    }
}

static uint16_t command_channel_flag(uint32_t command_id) {
    switch (command_id) {
        case 0x110040u:
        case 0x110010u:
        case 0x111096u:
        case 0x113201u:
        case 0x113026u:
        case 0x113420u:
            return 1;
        default:
            return 0;
    }
}

static unsigned char *build_raw_frame(const unsigned char local_ip[4],
                                       const unsigned char mac[6],
                                       const unsigned char session_raw[4],
                                       uint32_t auth_seed,
                                       const unsigned char challenge[16],
                                       uint32_t command_id,
                                       const unsigned char *tail,
                                       size_t tail_len,
                                       size_t *frame_len) {
    size_t body_len = 4 + 4 + 8 + tail_len;
    unsigned char *body = malloc(body_len);
    unsigned char *frame = malloc(16 + body_len);
    if (body == NULL || frame == NULL) {
        free(body); free(frame); return NULL;
    }
    size_t pos = 0;
    body[pos++] = local_ip[3];
    body[pos++] = local_ip[2];
    body[pos++] = local_ip[1];
    body[pos++] = local_ip[0];
    memcpy(body + pos, session_raw, 4); pos += 4;
    memcpy(body + pos, mac, 6); pos += 6;
    put_be16(body + pos, command_channel_flag(command_id)); pos += 2;
    if (tail_len > 0) {
        memcpy(body + pos, tail, tail_len);
        pos += tail_len;
    }
    if (pos != body_len) { free(body); free(frame); return NULL; }
    uint32_t auth = auth_word(session_raw, mac, challenge, command_id, auth_seed);
    uint32_t flags = command_channel_flag(command_id);
    uint32_t f4 = g_muxh_mode ? muxh_header_f4(command_id)
                              : (0x63000000u | (flags ? 2u : 0u));
    put_be32(frame, (uint32_t)(16 + body_len));
    put_be32(frame + 4, f4);
    put_be32(frame + 8, auth);
    put_be32(frame + 12, command_id);
    memcpy(frame + 16, body, body_len);
    free(body);
    *frame_len = 16 + body_len;
    return frame;
}

static unsigned char *muxh_wrap(const unsigned char *frame, size_t frame_len,
                                 uint32_t seq, size_t *out_len) {
    *out_len = 12 + frame_len;
    unsigned char *out = malloc(*out_len);
    if (out == NULL) return NULL;
    memcpy(out, "MUXH", 4);
    put_be32(out + 4, 12);
    put_be32(out + 8, seq);
    memcpy(out + 12, frame, frame_len);
    return out;
}

static unsigned char *read_muxh_frame(conn_t *c, size_t *resp_len,
                                      uint32_t *rf4, uint32_t *rf8,
                                      uint32_t *rf12, uint32_t want_seq) {
    unsigned char mh[12];
    if (read_exact(c, mh, sizeof(mh)) != 0) return NULL;
    if (memcmp(mh, "MUXH", 4) != 0) return NULL;
    uint32_t hlen = get_be32(mh + 4);
    uint32_t seq = get_be32(mh + 8);
    if (hlen != 12 || seq != want_seq) return NULL;
    return read_frame(c, resp_len, rf4, rf8, rf12);
}

static unsigned char *execute_raw(const char *host, const char *port,
                                  int use_tls,
                                  const unsigned char session_raw[4],
                                  uint32_t auth_seed,
                                  const struct timespec *login_start,
                                  const unsigned char challenge[16],
                                  uint32_t command_id,
                                  const unsigned char *tail,
                                  size_t tail_len,
                                  size_t *resp_len,
                                  uint32_t *rf4, uint32_t *rf8,
                                  uint32_t *rf12) {
    conn_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    conn_t *pc = &cmd;
    int using_login = g_login_conn_open;
    if (using_login) {
        pc = &g_login_conn;
    } else {
        double t_conn0 = now_sec();
        if (connect_tcp(host, port, use_tls, &cmd) != 0) {
            return NULL;
        }
        double t_conn = now_sec() - t_conn0;
        fprintf(stderr, "[perf] tls cmd=0x%08x connect=%.3fs reused=%d\n",
                command_id, t_conn, cmd.session_reused);
    }
    if (login_start != NULL) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        time_t elapsed = now.tv_sec - login_start->tv_sec;
        if (elapsed > 0) auth_seed += (uint32_t)elapsed;
    }
    unsigned char local_ip[4];
    if (get_local_ipv4(pc->fd, local_ip) != 0) {
        if (using_login) { close_conn(&g_login_conn); g_login_conn_open = 0; }
        else close_conn(&cmd);
        return NULL;
    }
    unsigned char mac[6];
    if (get_local_mac(local_ip, mac) != 0) memset(mac, 0, sizeof(mac));
    unsigned char cloud_nonce[16];
    if (using_login && command_id == 0x113420u) {
        if (RAND_bytes(cloud_nonce, sizeof(cloud_nonce)) != 1) {
            memset(cloud_nonce, 0, sizeof(cloud_nonce));
        }
        tail = cloud_nonce;
        tail_len = sizeof(cloud_nonce);
    }
    g_muxh_mode = using_login;
    size_t frame_len = 0;
    unsigned char *frame = build_raw_frame(local_ip, mac, session_raw, auth_seed,
                                           challenge, command_id, tail,
                                           tail_len, &frame_len);
    unsigned char *resp = NULL;
    if (using_login) {
        uint32_t seq = ++g_muxh_seq;
        size_t mlen = 0;
        unsigned char *mframe = muxh_wrap(frame, frame_len, seq, &mlen);
        free(frame);
        if (mframe == NULL || write_exact(pc, mframe, mlen) != 0) {
            free(mframe);
            close_conn(&g_login_conn);
            g_login_conn_open = 0;
            return NULL;
        }
        free(mframe);
        resp = read_muxh_frame(pc, resp_len, rf4, rf8, rf12, seq);
        if (resp == NULL) {
            close_conn(&g_login_conn);
            g_login_conn_open = 0;
        }
    } else {
        if (frame == NULL) {
            close_conn(&cmd);
            return NULL;
        }
        if (write_exact(pc, frame, frame_len) != 0) {
            free(frame);
            close_conn(&cmd);
            return NULL;
        }
        free(frame);
        resp = read_frame(pc, resp_len, rf4, rf8, rf12);
    }
    if (!using_login) {
        if (use_tls && cmd.ssl != NULL) {
            SSL_SESSION *ns = SSL_get1_session(cmd.ssl);
            if (ns != NULL) {
                int keep = SSL_SESSION_is_resumable(ns);
                pthread_mutex_lock(&g_tls_session_lock);
                if (keep) {
                    if (g_tls_session != NULL) SSL_SESSION_free(g_tls_session);
                    g_tls_session = ns;
                    ns = NULL;
                }
                pthread_mutex_unlock(&g_tls_session_lock);
                if (ns != NULL) SSL_SESSION_free(ns);
            }
        }
        close_conn(&cmd);
    }
    return resp;
}

static unsigned char *execute_stdxml(const char *host, const char *port,
                                     int use_tls,
                                     const unsigned char session_raw[4],
                                     uint32_t auth_seed,
                                     const struct timespec *login_start,
                                     const unsigned char challenge[16],
                                     const char *request,
                                     size_t *resp_len,
                                     uint32_t *rf4, uint32_t *rf8,
                                     uint32_t *rf12) {
    conn_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    conn_t *pc = &cmd;
    int using_login = g_login_conn_open;
    if (using_login) {
        pc = &g_login_conn;
    } else {
        double t_conn0 = now_sec();
        if (connect_tcp(host, port, use_tls, &cmd) != 0) {
            return NULL;
        }
        double t_conn = now_sec() - t_conn0;
        fprintf(stderr, "[perf] tls cmd=0x%08x connect=%.3fs reused=%d\n",
                0x117000u, t_conn, cmd.session_reused);
    }
    if (login_start != NULL) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        time_t elapsed = now.tv_sec - login_start->tv_sec;
        if (elapsed > 0) auth_seed += (uint32_t)elapsed;
    }
    unsigned char local_ip[4];
    if (get_local_ipv4(pc->fd, local_ip) != 0) {
        fprintf(stderr, "[services] client is not IPv4\n");
        if (using_login) { close_conn(&g_login_conn); g_login_conn_open = 0; }
        else close_conn(&cmd);
        return NULL;
    }
    unsigned char mac[6];
    if (get_local_mac(local_ip, mac) != 0) memset(mac, 0, sizeof(mac));
    g_muxh_mode = using_login;
    size_t frame_len = 0;
    unsigned char *frame = build_stdxml_frame(local_ip, mac, session_raw, auth_seed,
                                              challenge, request, &frame_len);
    unsigned char *resp = NULL;
    if (using_login) {
        uint32_t seq = ++g_muxh_seq;
        size_t mlen = 0;
        unsigned char *mframe = muxh_wrap(frame, frame_len, seq, &mlen);
        free(frame);
        if (mframe == NULL || write_exact(pc, mframe, mlen) != 0) {
            free(mframe);
            close_conn(&g_login_conn);
            g_login_conn_open = 0;
            return NULL;
        }
        free(mframe);
        resp = read_muxh_frame(pc, resp_len, rf4, rf8, rf12, seq);
        if (resp == NULL) {
            close_conn(&g_login_conn);
            g_login_conn_open = 0;
        }
    } else {
        if (frame == NULL) {
            close_conn(&cmd);
            return NULL;
        }
        if (write_exact(pc, frame, frame_len) != 0) {
            free(frame);
            close_conn(&cmd);
            return NULL;
        }
        free(frame);
        resp = read_frame(pc, resp_len, rf4, rf8, rf12);
    }
    if (!using_login) {
        if (use_tls && cmd.ssl != NULL) {
            SSL_SESSION *ns = SSL_get1_session(cmd.ssl);
            if (ns != NULL) {
                int keep = SSL_SESSION_is_resumable(ns);
                pthread_mutex_lock(&g_tls_session_lock);
                if (keep) {
                    if (g_tls_session != NULL) SSL_SESSION_free(g_tls_session);
                    g_tls_session = ns;
                    ns = NULL;
                }
                pthread_mutex_unlock(&g_tls_session_lock);
                if (ns != NULL) SSL_SESSION_free(ns);
            }
        }
        close_conn(&cmd);
    }
    return resp;
}

#define CMD_GET_DEVICE_CFG_V40 0x1110C2u
#define CMD_GET_WIFI_CFG       0x20141u
#define CMD_GET_NETCFG_V30     0x110000u
#define CMD_GET_NTP_CFG        0x20112u
#define CMD_GET_TIME_CFG       0x20500u
#define CMD_GET_COMPRESSION    0x110040u
#define CMD_GET_PIC_CFG        0x110010u
#define CMD_GET_CAMERA_PARAM   0x111096u
#define CMD_GET_AUDIO_INPUT    0x113201u
#define CMD_GET_AUDIOOUT       0x113026u
#define CMD_GET_EZVIZ_ACCESS   0x113420u
#define CMD_GET_ABILITY        0x11000u
#define STREAM_ABILITY_INPUT \
    "<AudioVideoCompressInfo><VideoChannelNumber>1</VideoChannelNumber>" \
    "</AudioVideoCompressInfo>"
#define OSD_ABILITY_INPUT \
    "<VideoPicAbility version=\"2.0\"><channelNO>1</channelNO>" \
    "</VideoPicAbility>"
#define SERVICES_SWITCH_REQUEST \
    "GET /ISAPI/EZVIZ/IPC/System/servicesSwitch?format=json\r\n"
#define CAPABILITIES_REQUEST \
    "GET /ISAPI/EZVIZ/IPC/capabilities?format=json\r\n"
#define DEVICE_CFG_SIZE 164
#define WIFI_CFG_SIZE  236
#define NETCFG_SIZE    492
#define NTP_CFG_SIZE   80
#define TIME_CFG_SIZE  24
#define COMP_CFG_SIZE  116
#define PIC_CFG_SIZE   1968
#define CAMERA_CFG_SIZE 152
#define AUDIO_IN_SIZE  8
#define AUDIOOUT_MIN_SIZE 5
#define EZVIZ_ACCESS_SIZE 516
#define WIFI_OFF_IP       4
#define WIFI_OFF_MASK     8
#define WIFI_OFF_DNS1     28
#define WIFI_OFF_DNS2     32
#define WIFI_OFF_GATEWAY  36
#define WIFI_OFF_SSID     48
#define WIFI_OFF_DHCP     120
#define WIFI_OFF_AUTODNS  124
#define WIFI_OFF_KEYLEN   128
#define WIFI_OFF_PSK      132
#define WIFI_ALT_OFF_DHCP 0x50
#define WIFI_ALT_OFF_AUTODNS 0x54
#define WIFI_ALT_OFF_KEYLEN 0x58
#define WIFI_ALT_OFF_PSK 0x5c
#define NETCFG_OFF_IP       4
#define NETCFG_OFF_MASK     28
#define NETCFG_OFF_DHCP     210
#define NETCFG_OFF_DNS1     220
#define NETCFG_OFF_DNS2     244
#define NETCFG_OFF_GATEWAY  364
#define COMP_OFF_MAIN 4
#define COMP_OFF_SUB  88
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
#define PIC_OFF_CHAN_X 108
#define PIC_OFF_CHAN_Y 110
#define PIC_OFF_OSD_BLOCK 0x78C
#define PIC_OFF_SHOW_OSD (PIC_OFF_OSD_BLOCK + 0)
#define PIC_OFF_OSD_X (PIC_OFF_OSD_BLOCK + 4)
#define PIC_OFF_OSD_Y (PIC_OFF_OSD_BLOCK + 6)
#define PIC_OFF_OSD_TYPE (PIC_OFF_OSD_BLOCK + 8)
#define PIC_OFF_DISP_WEEK (PIC_OFF_OSD_BLOCK + 9)
#define PIC_OFF_OSD_ATTRIB (PIC_OFF_OSD_BLOCK + 10)
#define PIC_OFF_HOUR_TYPE (PIC_OFF_OSD_BLOCK + 11)
#define PIC_OFF_FONT_SIZE (PIC_OFF_OSD_BLOCK + 12)
#define PIC_OFF_OSD_COLOR (PIC_OFF_OSD_BLOCK + 13)
#define PIC_OFF_ALIGNMENT (PIC_OFF_OSD_BLOCK + 14)
#define PIC_OFF_OSD_MS (PIC_OFF_OSD_BLOCK + 15)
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
typedef struct {
    unsigned char session[4];
    uint32_t auth_seed;
    unsigned char key[16];
    char serial[64];
    char host[128];
    char port[8];
    char user[48];
    char code[64];
    int use_tls;
    int commands_left;
    struct timespec login_start;
} session_t;
static void close_conn(conn_t *c) {
    if (c->ssl != NULL) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ctx != NULL) {
        SSL_CTX_free(c->ctx);
        c->ctx = NULL;
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

static void get_fixed_string(const unsigned char *buf, size_t off, size_t len,
                             char *out, size_t out_size) {
    size_t n = len;
    if (out_size == 0) return;
    if (n >= out_size) n = out_size - 1;
    size_t i = 0;
    while (i < n && buf[off + i] != 0) {
        out[i] = (char)buf[off + i];
        i++;
    }
    out[i] = '\0';
}

static int ipv4_text(const unsigned char *p, char *out, size_t out_size) {
    struct in_addr a;
    unsigned char b[4] = {p[3], p[2], p[1], p[0]};
    memcpy(&a, b, 4);
    return inet_ntop(AF_INET, &a, out, (socklen_t)out_size) == NULL ? -1 : 0;
}

static int login_camera(const char *host, const char *port, int use_tls,
                        const char *username, const char *code,
                        session_t *out) {
    conn_t c;
    memset(&c, 0, sizeof(c));
    c.fd = -1;
    if (g_login_conn_open) {
        close_conn(&g_login_conn);
        g_login_conn_open = 0;
    }
    memset(out, 0, sizeof(*out));
    RSA *rsa = NULL;
    BIGNUM *e = NULL;
    unsigned char *der = NULL;
    unsigned char *body = NULL;
    unsigned char *frame = NULL;
    unsigned char *s1 = NULL;
    unsigned char *s2 = NULL;
    unsigned char *challenge = NULL;
    int rc = -1;
    double t_login0 = now_sec(), t_connect = 0, t_s1 = 0, t_s2 = 0, t_mac = 0;
    g_resume_enabled = 0;
    printf("[read-ezviz-cshic] connecting to %s:%s (%s)...\n",
           host, port, use_tls ? "TLS" : "plain");
    if (connect_tcp(host, port, use_tls, &c) != 0) {
        goto done;
    }
    t_connect = now_sec();
    unsigned char local_ip[4];
    if (get_local_ipv4(c.fd, local_ip) != 0) {
        fprintf(stderr, "[read-ezviz-cshic] client is not IPv4\n");
        goto done;
    }
    unsigned char prefix[20], local_mac[6];
    if (get_local_mac(local_ip, local_mac) != 0) {
        memset(local_mac, 0, sizeof(local_mac));
    }
    t_mac = now_sec();
    fprintf(stderr, "[perf] local ip=%u.%u.%u.%u mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
            local_ip[0], local_ip[1], local_ip[2], local_ip[3],
            local_mac[0], local_mac[1], local_mac[2],
            local_mac[3], local_mac[4], local_mac[5]);
    login_prefix(prefix, local_ip, local_mac);
    if (strlen(username) > USERNAME_LEN || strlen(code) > 63) {
        fprintf(stderr, "[read-ezviz-cshic] username or vericode too long\n");
        goto done;
    }
    rsa = RSA_new();
    e = BN_new();
    if (rsa == NULL || e == NULL || BN_set_word(e, RSA_F4) != 1 ||
        RSA_generate_key_ex(rsa, 1024, e, NULL) != 1) {
        fprintf(stderr, "[read-ezviz-cshic] RSA key generation failed\n");
        goto done;
    }
    int der_len = i2d_RSAPublicKey(rsa, &der);
    if (der_len <= 0 || der == NULL) {
        fprintf(stderr, "[read-ezviz-cshic] RSA public key export failed\n");
        goto done;
    }
    size_t c1_len = 20 + USERNAME_LEN + (size_t)der_len;
    body = malloc(c1_len);
    if (body == NULL) goto done;
    memcpy(body, prefix, 20);
    memset(body + 20, 0, USERNAME_LEN);
    memcpy(body + 20, username, strlen(username));
    memcpy(body + 20 + USERNAME_LEN, der, (size_t)der_len);
    frame = build_frame(c1_len, LOGIN_FAMILY, 0, LOGIN_FIELD12, body);
    if (frame == NULL || write_exact(&c, frame, 16 + c1_len) != 0) {
        fprintf(stderr, "[read-ezviz-cshic] login C1 failed\n");
        goto done;
    }
    free(frame); frame = NULL;
    size_t s1_len = 0;
    uint32_t s1_f4 = 0, s1_f8 = 0, s1_f12 = 0;
    s1 = read_frame(&c, &s1_len, &s1_f4, &s1_f8, &s1_f12);
    t_s1 = now_sec();
    if (s1 == NULL || s1_len < RSA_BLOCK + SEED_LEN) {
        fprintf(stderr, "[read-ezviz-cshic] login S1 failed\n");
        goto done;
    }
    unsigned char plain[256];
    int plain_len = RSA_private_decrypt(RSA_BLOCK, s1, plain, rsa,
                                        RSA_PKCS1_PADDING);
    if (plain_len <= 0) {
        fprintf(stderr, "[read-ezviz-cshic] RSA challenge decrypt failed\n");
        ERR_print_errors_fp(stderr);
        goto done;
    }
    size_t challenge_len = (size_t)plain_len;
    while (challenge_len > 0 && plain[challenge_len - 1] == 0) {
        challenge_len--;
    }
    if (challenge_len == 0) {
        fprintf(stderr, "[read-ezviz-cshic] empty login challenge\n");
        goto done;
    }
    challenge = malloc(challenge_len);
    if (challenge == NULL) goto done;
    memcpy(challenge, plain, challenge_len);
    unsigned char seed[SEED_LEN];
    memcpy(seed, s1 + RSA_BLOCK, SEED_LEN);
    unsigned char sha[32];
    SHA256_CTX sha_ctx;
    SHA256_Init(&sha_ctx);
    SHA256_Update(&sha_ctx, username, strlen(username));
    SHA256_Update(&sha_ctx, seed, SEED_LEN);
    SHA256_Update(&sha_ctx, code, strlen(code));
    SHA256_Final(sha, &sha_ctx);
    char digest[65];
    for (int i = 0; i < 32; i++) {
        snprintf(digest + 2 * i, 3, "%02x", sha[i]);
    }
    digest[64] = '\0';
    unsigned char primary[EVP_MAX_MD_SIZE], secondary[EVP_MAX_MD_SIZE];
    unsigned int plen = 0, slen = 0;
    HMAC(EVP_md5(), challenge, (int)challenge_len,
         (const unsigned char *)username, strlen(username), primary, &plen);
    HMAC(EVP_md5(), challenge, (int)challenge_len,
         (const unsigned char *)digest, 64, secondary, &slen);
    if (plen < 16 || slen < 16) {
        fprintf(stderr, "[read-ezviz-cshic] login HMAC failed\n");
        goto done;
    }
    unsigned char c2body[20 + 32 + 16];
    memcpy(c2body, prefix, 20);
    memset(c2body + 20, 0, 32);
    memcpy(c2body + 20, primary, plen > 32 ? 32 : plen);
    memcpy(c2body + 20 + 32, secondary, 16);
    frame = build_frame(sizeof(c2body), LOGIN_FAMILY, 0, LOGIN_FIELD12, c2body);
    if (frame == NULL || write_exact(&c, frame, 16 + sizeof(c2body)) != 0) {
        fprintf(stderr, "[read-ezviz-cshic] login C2 failed\n");
        goto done;
    }
    free(frame); frame = NULL;
    size_t s2_len = 0;
    uint32_t s2_f4 = 0, s2_f8 = 0, s2_f12 = 0;
    s2 = read_frame(&c, &s2_len, &s2_f4, &s2_f8, &s2_f12);
    t_s2 = now_sec();
    if (s2 == NULL || s2_len < 4) {
        fprintf(stderr, "[read-ezviz-cshic] login S2 failed\n");
        goto done;
    }
    clock_gettime(CLOCK_MONOTONIC, &out->login_start);
    uint32_t session_be = get_be32(s2);
    if (session_be == 0) {
        fprintf(stderr, "[read-ezviz-cshic] camera rejected login\n");
        goto done;
    }
    memcpy(out->session, s2, 4);
    out->auth_seed = s1_f4;
    memset(out->key, 0, sizeof(out->key));
    memcpy(out->key, challenge, challenge_len < 16 ? challenge_len : 16);
    size_t serial_len = s2_len - 4;
    if (serial_len >= sizeof(out->serial)) serial_len = sizeof(out->serial) - 1;
    memcpy(out->serial, s2 + 4, serial_len);
    out->serial[serial_len] = '\0';
    snprintf(out->host, sizeof(out->host), "%s", host);
    snprintf(out->port, sizeof(out->port), "%s", port);
    snprintf(out->user, sizeof(out->user), "%s", username);
    snprintf(out->code, sizeof(out->code), "%s", code);
    out->use_tls = use_tls;
    out->commands_left = 64;
    if (g_tls_session != NULL) {
        SSL_SESSION_free(g_tls_session);
        g_tls_session = NULL;
    }
    if (use_tls && c.ssl != NULL) {
        g_tls_session = SSL_get1_session(c.ssl);
    }
    int resumable = (g_tls_session != NULL && SSL_SESSION_is_resumable(g_tls_session));
    fprintf(stderr, "[perf] login total=%.3fs connect=%.3fs mac=%.3fs "
            "s1=%.3fs s2=%.3fs tls_session_resumable=%d tls=%s\n",
            now_sec() - t_login0, t_connect - t_login0, t_mac - t_connect,
            t_s1 - t_connect, t_s2 - t_s1, resumable,
            (use_tls && c.ssl != NULL) ? SSL_get_version(c.ssl) : "plain");
    g_resume_enabled = 1;
    g_login_conn = c;
    g_login_conn_open = 1;
    g_muxh_seq = 0;
    memset(&c, 0, sizeof(c));
    c.fd = -1;
    printf("[read-ezviz-cshic] logged in (serial %s)\n", out->serial);
    g_login_count++;
    rc = 0;
done:
    close_conn(&c);
    if (s2) free(s2);
    if (s1) free(s1);
    if (challenge) free(challenge);
    if (frame) free(frame);
    if (body) free(body);
    if (der) free(der);
    if (e) BN_free(e);
    if (rsa) RSA_free(rsa);
    return rc;
}

static int ensure_session(session_t *sess) {
    if (sess->commands_left > 0) return 0;
    char host[128], port[8], user[48], code[64];
    snprintf(host, sizeof(host), "%s", sess->host);
    snprintf(port, sizeof(port), "%s", sess->port);
    snprintf(user, sizeof(user), "%s", sess->user);
    snprintf(code, sizeof(code), "%s", sess->code);
    int tls = sess->use_tls;
    printf("[read-ezviz-cshic] logging in again for a fresh command session...\n");
    return login_camera(host, port, tls, user, code, sess);
}

typedef enum { PF_RAW = 0, PF_ABILITY = 1, PF_STDXML = 2 } pf_kind_t;
#define PF_ENTRY_MAX 20
typedef struct {
    int kind;
    int consumed;
    int done;
    const char *label;
    uint32_t command;
    int channel_tail;
    uint32_t channel;
    size_t expected;
    unsigned char *tail;
    size_t tail_len;
    const char *request;
    unsigned char *resp;
    size_t len;
    uint32_t f8;
    double dt;
} pf_entry_t;
static pf_entry_t g_pf[PF_ENTRY_MAX];
static int g_pf_count = 0;
static char g_pf_host[128];
static char g_pf_port[16];
static int g_pf_use_tls = 0;
static session_t *g_pf_sess = NULL;
static void pf_add_raw(const char *label, uint32_t command,
                       int channel_tail, uint32_t channel, size_t expected) {
    if (g_pf_count >= PF_ENTRY_MAX) return;
    pf_entry_t *p = &g_pf[g_pf_count++];
    memset(p, 0, sizeof(*p));
    p->kind = PF_RAW;
    p->label = label;
    p->command = command;
    p->channel_tail = channel_tail;
    p->channel = channel;
    p->expected = expected;
    if (channel_tail) {
        p->tail = malloc(4);
        if (p->tail != NULL) {
            put_be32(p->tail, channel);
            p->tail_len = 4;
        }
    }
}

static void pf_add_ability(const char *label, uint32_t type, const char *input) {
    if (g_pf_count >= PF_ENTRY_MAX) return;
    pf_entry_t *p = &g_pf[g_pf_count++];
    memset(p, 0, sizeof(*p));
    p->kind = PF_ABILITY;
    p->label = label;
    p->command = CMD_GET_ABILITY;
    p->tail_len = 4 + strlen(input);
    p->tail = malloc(p->tail_len);
    if (p->tail != NULL) {
        put_be32(p->tail, type);
        memcpy(p->tail + 4, input, strlen(input));
    } else {
        p->tail_len = 0;
    }
}

static void pf_add_stdxml(const char *label, const char *request) {
    if (g_pf_count >= PF_ENTRY_MAX) return;
    pf_entry_t *p = &g_pf[g_pf_count++];
    memset(p, 0, sizeof(*p));
    p->kind = PF_STDXML;
    p->label = label;
    p->command = 0x117000u;
    p->request = request;
}

static void pf_build(int fast) {
    memset(g_pf, 0, sizeof(g_pf));
    g_pf_count = 0;
    pf_add_raw("GET_DEVICECFG_V40", CMD_GET_DEVICE_CFG_V40, 0, 0, DEVICE_CFG_SIZE);
    pf_add_raw("GET_WIFI_CFG", CMD_GET_WIFI_CFG, 0, 0, WIFI_CFG_SIZE);
    pf_add_raw("GET_NETCFG_V30", CMD_GET_NETCFG_V30, 0, 0, NETCFG_SIZE);
    pf_add_raw("GET_NTPCFG", CMD_GET_NTP_CFG, 0, 0, NTP_CFG_SIZE);
    pf_add_raw("GET_TIMECFG", CMD_GET_TIME_CFG, 0, 0, TIME_CFG_SIZE);
    pf_add_raw("GET_COMPRESSCFG_V30", CMD_GET_COMPRESSION, 1, 1, COMP_CFG_SIZE);
    pf_add_raw("GET_PICCFG_V30", CMD_GET_PIC_CFG, 1, 1, PIC_CFG_SIZE);
    pf_add_raw("GET_CAMERAPARAMCFG", CMD_GET_CAMERA_PARAM, 0, 0, CAMERA_CFG_SIZE);
    pf_add_raw("GET_AUDIO_INPUT", CMD_GET_AUDIO_INPUT, 1, 1, AUDIO_IN_SIZE);
    pf_add_raw("GET_AUDIOOUT_VOLUME", CMD_GET_AUDIOOUT, 1, 1, AUDIOOUT_MIN_SIZE);
    pf_add_raw("GET_EZVIZ_ACCESS_CFG", CMD_GET_EZVIZ_ACCESS, 1, 1, EZVIZ_ACCESS_SIZE);
    pf_add_stdxml("servicesSwitch", SERVICES_SWITCH_REQUEST);
    if (!fast) {
        pf_add_ability("stream ability", 8, STREAM_ABILITY_INPUT);
        pf_add_ability("osd ability", 14, OSD_ABILITY_INPUT);
        pf_add_stdxml("capabilities", CAPABILITIES_REQUEST);
    }
}

static pf_entry_t *pf_take_raw(uint32_t command, int channel_tail,
                               uint32_t channel, size_t expected) {
    for (int i = 0; i < g_pf_count; i++) {
        pf_entry_t *p = &g_pf[i];
        if (p->kind != PF_RAW || p->consumed) continue;
        if (p->command != command || p->channel_tail != channel_tail ||
            p->expected != expected) continue;
        if (channel_tail && p->channel != channel) continue;
        p->consumed = 1;
        return p;
    }
    return NULL;
}

static pf_entry_t *pf_take_ability(uint32_t type, const char *input) {
    size_t in_len = strlen(input);
    for (int i = 0; i < g_pf_count; i++) {
        pf_entry_t *p = &g_pf[i];
        if (p->kind != PF_ABILITY || p->consumed) continue;
        if (p->tail == NULL || p->tail_len != 4 + in_len) continue;
        if (get_be32(p->tail) != type) continue;
        if (memcmp(p->tail + 4, input, in_len) != 0) continue;
        p->consumed = 1;
        return p;
    }
    return NULL;
}

static pf_entry_t *pf_take_stdxml(const char *request) {
    for (int i = 0; i < g_pf_count; i++) {
        pf_entry_t *p = &g_pf[i];
        if (p->kind != PF_STDXML || p->consumed) continue;
        if (p->request == NULL || strcmp(p->request, request) != 0) continue;
        p->consumed = 1;
        return p;
    }
    return NULL;
}

static void *pf_worker(void *arg) {
    pf_entry_t *p = (pf_entry_t *)arg;
    double t0 = now_sec();
    size_t len = 0;
    uint32_t f4 = 0, f8 = 0, f12 = 0;
    unsigned char *resp = NULL;
    if (p->kind == PF_RAW) {
        resp = execute_raw(g_pf_host, g_pf_port, g_pf_use_tls,
                           g_pf_sess->session, g_pf_sess->auth_seed,
                           &g_pf_sess->login_start, g_pf_sess->key, p->command, p->tail, p->tail_len,
                           &len, &f4, &f8, &f12);
    } else if (p->kind == PF_ABILITY) {
        resp = execute_raw(g_pf_host, g_pf_port, g_pf_use_tls,
                           g_pf_sess->session, g_pf_sess->auth_seed,
                           &g_pf_sess->login_start, g_pf_sess->key, CMD_GET_ABILITY,
                           p->tail, p->tail_len, &len, &f4, &f8, &f12);
    } else {
        resp = execute_stdxml(g_pf_host, g_pf_port, g_pf_use_tls,
                              g_pf_sess->session, g_pf_sess->auth_seed,
                              &g_pf_sess->login_start, g_pf_sess->key, p->request, &len, &f4, &f8, &f12);
    }
    p->resp = resp;
    p->len = len;
    p->f8 = f8;
    p->dt = now_sec() - t0;
    p->done = 1;
    return NULL;
}

static void pf_run(int max_parallel) {
    if (g_pf_count == 0) return;
    if (max_parallel < 1) max_parallel = 1;
    if (max_parallel > g_pf_count) max_parallel = g_pf_count;
    for (int base = 0; base < g_pf_count; base += max_parallel) {
        int n = g_pf_count - base;
        if (n > max_parallel) n = max_parallel;
        pthread_t th[PF_ENTRY_MAX];
        double batch_t0 = now_sec();
        for (int i = 0; i < n; i++) {
            if (pthread_create(&th[i], NULL, pf_worker, &g_pf[base + i]) != 0) {
                pf_worker(&g_pf[base + i]);
                th[i] = 0;
            }
        }
        for (int i = 0; i < n; i++) {
            if (th[i] != 0) pthread_join(th[i], NULL);
        }
        int ok = 0;
        for (int i = 0; i < n; i++) {
            pf_entry_t *p = &g_pf[base + i];
            if (p->resp != NULL && p->f8 == 1) ok++;
        }
        fprintf(stderr, "[perf] prefetch %d-%d wall=%.3fs ok=%d\n",
                base + 1, base + n, now_sec() - batch_t0, ok);
    }
    for (int i = 0; i < g_pf_count; i++) {
        pf_entry_t *p = &g_pf[i];
        if (p->done) {
            g_cmd_count++;
            fprintf(stderr, "[perf] pf %-22s %.3fs status=%u\n",
                    p->label != NULL ? p->label : "?", p->dt, (unsigned)p->f8);
        }
    }
}

static unsigned char *read_cmd(const char *host, const char *port, int use_tls,
                               session_t *sess, uint32_t command,
                               int channel_tail, uint32_t channel,
                               size_t expected, size_t *out_len,
                               const char *label) {
    unsigned char ch[4];
    const unsigned char *tail = NULL;
    size_t tail_len = 0;
    if (channel_tail) {
        put_be32(ch, channel);
        tail = ch;
        tail_len = 4;
    }
    pf_entry_t *pf = pf_take_raw(command, channel_tail, channel, expected);
    if (pf != NULL) {
        if (pf->resp != NULL && pf->f8 == 1 && pf->len >= expected) {
            *out_len = pf->len;
            unsigned char *resp = pf->resp;
            pf->resp = NULL;
            return resp;
        }
        if (pf->resp != NULL) {
            free(pf->resp);
            pf->resp = NULL;
        }
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        if (ensure_session(sess) != 0) return NULL;
        size_t len = 0;
        uint32_t f4 = 0, f8 = 0, f12 = 0;
        double t_cmd0 = now_sec();
        g_cmd_count++;
        unsigned char *resp = execute_raw(host, port, use_tls, sess->session,
                                          sess->auth_seed, &sess->login_start, sess->key, command,
                                          tail, tail_len, &len, &f4, &f8, &f12);
        double dt_cmd = now_sec() - t_cmd0;
        fprintf(stderr, "[perf] cmd %s %.3fs status=%u\n", label, dt_cmd, (unsigned)f8);
        sess->commands_left--;
        if (resp != NULL && f8 == 1 && len >= expected) {
            *out_len = len;
            return resp;
        }
        free(resp);
        sess->commands_left = 0;
        if (attempt == 0) {
            fprintf(stderr, "[read-ezviz-cshic] %s failed; retrying with a fresh session\n",
                    label);
            continue;
        }
        if (f8 != 1) {
            fprintf(stderr, "[read-ezviz-cshic] %s status %u\n",
                    label, (unsigned)f8);
        } else if (len < expected) {
            fprintf(stderr, "[read-ezviz-cshic] %s short response %zu < %zu\n",
                    label, len, expected);
        } else {
            fprintf(stderr, "[read-ezviz-cshic] %s failed\n", label);
        }
        return NULL;
    }
    return NULL;
}

static char *clean_payload(const unsigned char *body, size_t len, bool xml) {
    size_t start = 0;
    if (xml) {
        for (size_t i = 0; i < len; i++) {
            if (body[i] == '<') { start = i; break; }
        }
    } else {
        for (size_t i = 0; i < len; i++) {
            if (body[i] == '{' || body[i] == '[') { start = i; break; }
        }
    }
    char *out = malloc(len - start + 1);
    if (out == NULL) return NULL;
    size_t j = 0;
    for (size_t i = start; i < len; i++) {
        if (body[i] != 0) out[j++] = (char)body[i];
    }
    while (j > 0 && (out[j - 1] == '\n' || out[j - 1] == '\r' ||
                     out[j - 1] == ' ' || out[j - 1] == '\t')) {
        j--;
    }
    out[j] = '\0';
    return out;
}

static char *query_ability(const char *host, const char *port, int use_tls,
                           session_t *sess, uint32_t type,
                           const char *input) {
    size_t in_len = strlen(input);
    unsigned char *tail = malloc(4 + in_len);
    if (tail == NULL) return NULL;
    put_be32(tail, type);
    memcpy(tail + 4, input, in_len);
    pf_entry_t *pf = pf_take_ability(type, input);
    if (pf != NULL) {
        if (pf->resp != NULL && pf->f8 == 1) {
            char *text = clean_payload(pf->resp, pf->len, true);
            free(pf->resp);
            pf->resp = NULL;
            if (text != NULL) {
                free(tail);
                return text;
            }
        } else if (pf->resp != NULL) {
            free(pf->resp);
            pf->resp = NULL;
        }
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        if (ensure_session(sess) != 0) { free(tail); return NULL; }
        size_t len = 0;
        uint32_t f4 = 0, f8 = 0, f12 = 0;
        double t_cmd0 = now_sec();
        g_cmd_count++;
        unsigned char *resp = execute_raw(host, port, use_tls, sess->session,
                                          sess->auth_seed, &sess->login_start, sess->key,
                                          CMD_GET_ABILITY, tail, 4 + in_len,
                                          &len, &f4, &f8, &f12);
        fprintf(stderr, "[perf] ability %u %.3fs status=%u\n",
                type, now_sec() - t_cmd0, (unsigned)f8);
        sess->commands_left--;
        if (resp != NULL && f8 == 1) {
            char *text = clean_payload(resp, len, true);
            free(resp);
            free(tail);
            return text;
        }
        free(resp);
        sess->commands_left = 0;
        if (attempt == 0) {
            fprintf(stderr, "[read-ezviz-cshic] ability %u failed; retrying\n",
                    type);
            continue;
        }
        fprintf(stderr, "[read-ezviz-cshic] ability %u failed\n", type);
    }
    free(tail);
    return NULL;
}

static char *stdxml_query(const char *host, const char *port, int use_tls,
                          session_t *sess, const char *request) {
    pf_entry_t *pf = pf_take_stdxml(request);
    if (pf != NULL) {
        if (pf->resp != NULL && pf->f8 == 1) {
            char *text = clean_payload(pf->resp, pf->len, false);
            free(pf->resp);
            pf->resp = NULL;
            if (text != NULL) return text;
        } else if (pf->resp != NULL) {
            free(pf->resp);
            pf->resp = NULL;
        }
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        if (ensure_session(sess) != 0) return NULL;
        size_t len = 0;
        uint32_t f4 = 0, f8 = 0, f12 = 0;
        double t_cmd0 = now_sec();
        g_cmd_count++;
        unsigned char *resp = execute_stdxml(host, port, use_tls, sess->session,
                                             sess->auth_seed, &sess->login_start, sess->key,
                                             request, &len, &f4, &f8, &f12);
        fprintf(stderr, "[perf] stdxml %.3fs status=%u\n",
                now_sec() - t_cmd0, (unsigned)f8);
        sess->commands_left--;
        if (resp != NULL && f8 == 1) {
            char *text = clean_payload(resp, len, false);
            free(resp);
            return text;
        }
        free(resp);
        sess->commands_left = 0;
        if (attempt == 0) {
            fprintf(stderr, "[read-ezviz-cshic] STDXML failed; retrying\n");
            continue;
        }
    }
    return NULL;
}

static const char *yes_no(int value) { return value ? "yes" : "no"; }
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
        while (*p == ',' || *p == ' ') p++;
        if (*p == '\0') break;
        char *end = NULL;
        long code = strtol(p, &end, 10);
        if (end == p) break;
        int fps = 0;
        switch ((int)code) {
            case 0: case 1: case 2: case 3: case 4: fps = 0; break;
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
        if (!first) printf(",");
        first = false;
        if (code <= 4) printf("full");
        else if (fps > 0) printf("%d", fps);
        else printf("?");
        p = end;
    }
    printf("]");
}

static bool xml_tag_text(const char *start, const char *end, const char *tag,
                         char *out, size_t out_size) {
    char open[64], close[64];
    snprintf(open, sizeof(open), "<%s>", tag);
    snprintf(close, sizeof(close), "</%s>", tag);
    const char *p = strstr(start, open);
    if (p == NULL || (end != NULL && p >= end)) return false;
    p += strlen(open);
    const char *q = strstr(p, close);
    if (q == NULL || (end != NULL && q > end)) return false;
    size_t n = (size_t)(q - p);
    while (n > 0 && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) {
        p++; n--;
    }
    while (n > 0 && (p[n - 1] == ' ' || p[n - 1] == '\n' ||
                     p[n - 1] == '\r' || p[n - 1] == '\t')) {
        n--;
    }
    if (n >= out_size) n = out_size - 1;
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

static bool xml_tag_attr(const char *start, const char *end, const char *tag,
                         const char *attr, char *out, size_t out_size) {
    char open[64], needle[96];
    snprintf(open, sizeof(open), "<%s", tag);
    snprintf(needle, sizeof(needle), "%s=\"", attr);
    const char *p = strstr(start, open);
    if (p == NULL || (end != NULL && p >= end)) return false;
    const char *q = strstr(p, needle);
    if (q == NULL || (end != NULL && q >= end)) return false;
    q += strlen(needle);
    const char *r = strchr(q, '"');
    if (r == NULL) return false;
    size_t n = (size_t)(r - q);
    if (n >= out_size) n = out_size - 1;
    memcpy(out, q, n);
    out[n] = '\0';
    return true;
}

static void print_channel_ability(const char *section, const char *end,
                                  const char *label) {
    char range[128] = "", max[32] = "", res[64] = "", fps[128] = "", idx[32] = "";
    const char *p = strstr(section, "<VideoEncodeType>");
    if (p != NULL && p < end) xml_tag_text(p, end, "Range", range, sizeof(range));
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
        if (entry_end == NULL || entry_end > end) break;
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
    if (end == NULL) end = xml + strlen(xml);
    char dates[256] = "", hours[64] = "", week_enabled[32] = "", channel_enabled[32] = "";
    xml_tag_attr(start, end, "OSDType", "opt", dates, sizeof(dates));
    xml_tag_attr(start, end, "OSDHourType", "opt", hours, sizeof(hours));
    const char *week = strstr(start, "<Week>");
    if (week != NULL && week < end) xml_tag_text(week, end, "enabled", week_enabled, sizeof(week_enabled));
    const char *channel = strstr(start, "<ChannelName>");
    if (channel != NULL && channel < end) {
        xml_tag_text(channel, end, "enabled", channel_enabled, sizeof(channel_enabled));
    }
    printf("  date formats: %s\n", dates);
    printf("  hour formats: %s\n", hours);
    printf("  weekday overlay enabled: %s\n", week_enabled);
    printf("  channel-name overlay enabled: %s\n", channel_enabled);
}

static void print_device(const char *host, const char *port, int use_tls,
                         session_t *sess) {
    size_t len = 0;
    unsigned char *buf = read_cmd(host, port, use_tls, sess,
                                  CMD_GET_DEVICE_CFG_V40, 0, 0, DEVICE_CFG_SIZE,
                                  &len, "GET_DEVICECFG_V40");
    if (buf == NULL) return;
    char name[64], serial[64], model[64];
    get_fixed_string(buf, 4, 32, name, sizeof(name));
    get_fixed_string(buf, 44, 48, serial, sizeof(serial));
    get_fixed_string(buf, 140, 24, model, sizeof(model));
    uint32_t sw = get_be32(buf + 92);
    uint32_t build = get_be32(buf + 96);
    uint16_t devtype = get_be16(buf + 138);
    printf("\nDevice\n");
    printf("  name: %s\n", name);
    printf("  serial: %s\n", serial);
    printf("  model/type name: %s\n", model);
    printf("  device type: %u\n", (unsigned)devtype);
    printf("  software version: 0x%08X (%u.%u.%u.%u)\n", sw,
           (unsigned)((sw >> 24) & 0xFFu), (unsigned)((sw >> 16) & 0xFFu),
           (unsigned)((sw >> 8) & 0xFFu), (unsigned)(sw & 0xFFu));
    printf("  software build: 0x%08X\n", build);
    free(buf);
}

static void print_network(const char *host, const char *port, int use_tls,
                          session_t *sess) {
    printf("\nNetwork / time\n");
    size_t len = 0;
    unsigned char *wifi = read_cmd(host, port, use_tls, sess, CMD_GET_WIFI_CFG,
                                   0, 0, WIFI_CFG_SIZE, &len, "GET_WIFI_CFG");
    if (wifi != NULL) {
        char ssid[33], ip[32], mask[32], gw[32], dns1[32], dns2[32];
        get_fixed_string(wifi, WIFI_OFF_SSID, 32, ssid, sizeof(ssid));
        ipv4_text(wifi + WIFI_OFF_IP, ip, sizeof(ip));
        ipv4_text(wifi + WIFI_OFF_MASK, mask, sizeof(mask));
        ipv4_text(wifi + WIFI_OFF_GATEWAY, gw, sizeof(gw));
        ipv4_text(wifi + WIFI_OFF_DNS1, dns1, sizeof(dns1));
        ipv4_text(wifi + WIFI_OFF_DNS2, dns2, sizeof(dns2));
        printf("  WiFi: SSID='%s' IP=%s mask=%s gateway=%s DNS1=%s DNS2=%s\n",
               ssid, ip, mask, gw, dns1, dns2);
        size_t dhcp_off = WIFI_OFF_DHCP, auto_off = WIFI_OFF_AUTODNS;
        size_t key_off = WIFI_OFF_KEYLEN, psk_off = WIFI_OFF_PSK;
        uint32_t key_length = get_be32(wifi + key_off);
        if (key_length < 8 || key_length > 63 || wifi[psk_off] < 32) {
            uint32_t alt_length = get_be32(wifi + WIFI_ALT_OFF_KEYLEN);
            if (alt_length >= 8 && alt_length <= 63 &&
                wifi[WIFI_ALT_OFF_PSK] >= 32) {
                dhcp_off = WIFI_ALT_OFF_DHCP;
                auto_off = WIFI_ALT_OFF_AUTODNS;
                key_off = WIFI_ALT_OFF_KEYLEN;
                psk_off = WIFI_ALT_OFF_PSK;
                key_length = alt_length;
            }
        }
        printf("  WiFi struct: dhcp=%u autoDns=%u PSK=%s (%u bytes, not printed)\n",
               (unsigned)get_be32(wifi + dhcp_off),
               (unsigned)get_be32(wifi + auto_off),
               key_length > 0 ? "present" : "absent",
               (unsigned)key_length);
        free(wifi);
    }
    unsigned char *netcfg = read_cmd(host, port, use_tls, sess, CMD_GET_NETCFG_V30,
                                     0, 0, NETCFG_SIZE, &len, "GET_NETCFG_V30");
    if (netcfg != NULL) {
        char ip[32], mask[32], gw[32], dns1[32], dns2[32];
        ipv4_text(netcfg + NETCFG_OFF_IP, ip, sizeof(ip));
        ipv4_text(netcfg + NETCFG_OFF_MASK, mask, sizeof(mask));
        ipv4_text(netcfg + NETCFG_OFF_GATEWAY, gw, sizeof(gw));
        ipv4_text(netcfg + NETCFG_OFF_DNS1, dns1, sizeof(dns1));
        ipv4_text(netcfg + NETCFG_OFF_DNS2, dns2, sizeof(dns2));
        printf("  NETCFG: IP=%s mask=%s gateway=%s DNS1=%s DNS2=%s DHCP=%s\n",
               ip, mask, gw, dns1, dns2,
               yes_no(netcfg[NETCFG_OFF_DHCP]));
        free(netcfg);
    }
    unsigned char *ntp = read_cmd(host, port, use_tls, sess, CMD_GET_NTP_CFG,
                                  0, 0, NTP_CFG_SIZE, &len, "GET_NTPCFG");
    if (ntp != NULL) {
        char server[65];
        get_fixed_string(ntp, 0, 64, server, sizeof(server));
        int tzh = (int)(int8_t)ntp[67];
        int tzm = (int)(int8_t)ntp[68];
        printf("  NTP: server=%s enabled=%s interval=%u port=%u timezone=UTC%+03d:%02d\n",
               server, yes_no(ntp[66]), (unsigned)get_be16(ntp + 64),
               (unsigned)get_be16(ntp + 70), tzh, tzm < 0 ? -tzm : tzm);
        free(ntp);
    }
    unsigned char *timebuf = read_cmd(host, port, use_tls, sess, CMD_GET_TIME_CFG,
                                      0, 0, TIME_CFG_SIZE, &len, "GET_TIMECFG");
    if (timebuf != NULL) {
        printf("  camera time: %04u-%02u-%02u %02u:%02u:%02u\n",
               (unsigned)get_be32(timebuf + 0), (unsigned)get_be32(timebuf + 4),
               (unsigned)get_be32(timebuf + 8), (unsigned)get_be32(timebuf + 12),
               (unsigned)get_be32(timebuf + 16), (unsigned)get_be32(timebuf + 20));
        free(timebuf);
    }
}

static void print_streams(const char *host, const char *port, int use_tls,
                          session_t *sess) {
    size_t len = 0;
    unsigned char *comp = read_cmd(host, port, use_tls, sess, CMD_GET_COMPRESSION,
                                   1, 1, COMP_CFG_SIZE, &len, "GET_COMPRESSCFG_V30");
    if (comp == NULL) {
        printf("\nStreams: could not read compression config\n");
        return;
    }
    printf("\nStreams\n");
    static const int offsets[] = {COMP_OFF_MAIN, COMP_OFF_SUB};
    static const char *labels[] = {"main", "sub"};
    for (int channel = 0; channel < 2; channel++) {
        int off = offsets[channel];
        const unsigned char *b = comp + off;
        int enc = b[COMP_OFF_VIDEO_ENC];
        int res = b[COMP_OFF_RESOLUTION];
        int fps_code = (int)get_be32(comp + off + COMP_OFF_FRAMERATE);
        int bitrate_code = (int)get_be32(comp + off + COMP_OFF_BITRATE);
        int bitrate_type = b[COMP_OFF_BITRATE_TYPE];
        int quality = b[COMP_OFF_QUALITY];
        int iframe = (int)get_be16(comp + off + COMP_OFF_IFRAME);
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
    free(comp);
}

static void print_stream_ability(const char *host, const char *port, int use_tls,
                                 session_t *sess, bool verbose) {
    const char *input = STREAM_ABILITY_INPUT;
    char *xml = query_ability(host, port, use_tls, sess, 8, input);
    if (xml == NULL) {
        printf("\nStream capability: query failed\n");
        return;
    }
    if (verbose) printf("\nStream ability XML\n%s\n", xml);
    printf("\nStream capability (AudioVideoCompressInfo)\n");
    const char *main = strstr(xml, "<MainChannel>");
    const char *main_end = main != NULL ? strstr(main, "</MainChannel>") : NULL;
    const char *sub = strstr(xml, "<SubChannelList>");
    const char *sub_end = sub != NULL ? strstr(sub, "</SubChannelList>") : NULL;
    if (main != NULL && main_end != NULL) print_channel_ability(main, main_end, "main");
    if (sub != NULL && sub_end != NULL) print_channel_ability(sub, sub_end, "sub");
    char audio_range[64] = "";
    const char *audio = strstr(xml, "<MainAudioEncodeType>");
    if (audio != NULL) xml_tag_text(audio, NULL, "Range", audio_range, sizeof(audio_range));
    if (strcmp(audio_range, "7") == 0) {
        printf("  main audio codec: AAC (type 7)\n");
    } else {
        printf("  main audio encode-type range [%s]\n", audio_range);
    }
    free(xml);
}

static void print_osd(const char *host, const char *port, int use_tls,
                      session_t *sess, bool verbose, bool fast) {
    printf("\nOSD\n");
    size_t len = 0;
    unsigned char *pic = read_cmd(host, port, use_tls, sess, CMD_GET_PIC_CFG,
                                  1, 1, PIC_CFG_SIZE, &len, "GET_PICCFG_V30");
    if (pic != NULL) {
        char chan[33];
        get_fixed_string(pic, PIC_OFF_CHANNEL_NAME, 32, chan, sizeof(chan));
        printf("  channel name: '%s' (show=%s x=%u y=%u)\n", chan,
               yes_no(get_be32(pic + PIC_OFF_SHOW_CHANNEL_NAME)),
               (unsigned)get_be16(pic + PIC_OFF_CHAN_X),
               (unsigned)get_be16(pic + PIC_OFF_CHAN_Y));
        printf("  timestamp show=%s position=(%u,%u) type=%u (%s) weekday=%s "
               "attrib=%u hour=%s font=%u%s colorType=%u align=%u\n",
               yes_no(get_be32(pic + PIC_OFF_SHOW_OSD)),
               (unsigned)get_be16(pic + PIC_OFF_OSD_X),
               (unsigned)get_be16(pic + PIC_OFF_OSD_Y),
               pic[PIC_OFF_OSD_TYPE], osd_type_name(pic[PIC_OFF_OSD_TYPE]),
               yes_no(pic[PIC_OFF_DISP_WEEK]), pic[PIC_OFF_OSD_ATTRIB],
               pic[PIC_OFF_HOUR_TYPE] == 0 ? "24h" : "12h",
               pic[PIC_OFF_FONT_SIZE],
               pic[PIC_OFF_FONT_SIZE] == 0xFF ? " (adaptive)" : "",
               pic[PIC_OFF_OSD_COLOR], pic[PIC_OFF_ALIGNMENT]);
        free(pic);
    } else {
        printf("  picture config read failed\n");
    }
    if (fast) return;
    const char *input = OSD_ABILITY_INPUT;
    char *xml = query_ability(host, port, use_tls, sess, 14, input);
    if (xml != NULL) {
        if (verbose) printf("\nOSD ability XML\n%s\n", xml);
        print_osd_ability(xml);
        free(xml);
    } else {
        printf("  OSD ability query failed\n");
    }
}

static void print_image_ir(const char *host, const char *port, int use_tls,
                           session_t *sess) {
    printf("\nImage / day-night / IR\n");
    size_t len = 0;
    unsigned char *cam = read_cmd(host, port, use_tls, sess, CMD_GET_CAMERA_PARAM,
                                  0, 0, CAMERA_CFG_SIZE, &len, "GET_CAMERAPARAMCFG");
    if (cam != NULL) {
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
        free(cam);
    }
    printf("  IR-lamp/supplement-light command (3257) is not supported by this camera; "
           "IR is tied to day/night mode\n");
}

static void print_audio(const char *host, const char *port, int use_tls,
                        session_t *sess) {
    printf("\nAudio\n");
    size_t len = 0;
    unsigned char *in = read_cmd(host, port, use_tls, sess, CMD_GET_AUDIO_INPUT,
                                 1, 1, AUDIO_IN_SIZE, &len, "GET_AUDIO_INPUT");
    if (in != NULL) {
        printf("  input: type=%u volume=%u noise-filter=%s\n",
               in[0], in[1], yes_no(in[2]));
        free(in);
    }
    unsigned char *out = read_cmd(host, port, use_tls, sess, CMD_GET_AUDIOOUT,
                                  1, 1, AUDIOOUT_MIN_SIZE, &len,
                                  "GET_AUDIOOUT_VOLUME");
    if (out != NULL) {
        printf("  output volume=%u\n", out[4]);
        free(out);
    }
}

static void print_cloud(const char *host, const char *port, int use_tls,
                        session_t *sess) {
    printf("\nEZVIZ cloud access\n");
    size_t len = 0;
    unsigned char *buf = read_cmd(host, port, use_tls, sess, CMD_GET_EZVIZ_ACCESS,
                                  1, 1, EZVIZ_ACCESS_SIZE, &len,
                                  "GET_EZVIZ_ACCESS_CFG");
    if (buf == NULL) {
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
    free(buf);
}

static void print_services(const char *host, const char *port, int use_tls,
                           session_t *sess, bool verbose, bool fast) {
    printf("\nServices / EZVIZ capabilities\n");
    char *json = stdxml_query(host, port, use_tls, sess,
                              SERVICES_SWITCH_REQUEST);
    if (json != NULL) {
        printf("  servicesSwitch: %s\n", json);
        free(json);
    }
    if (fast) return;
    json = stdxml_query(host, port, use_tls, sess, CAPABILITIES_REQUEST);
    if (json != NULL) {
        if (verbose) printf("  capabilities JSON:\n%s\n", json);
        else printf("  capabilities: %s\n", json);
        free(json);
    }
}

static void usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage:\n"
        "  %s --ip IP --vericode CODE [OPTIONS]\n"
        "\n"
        "Required:\n"
        "  --ip IPv4              Camera address (alias --host; default 192.168.8.1)\n"
        "  --vericode CODE        Local device verification code (required)\n"
        "\n"
        "Connection:\n"
        "  --port PORT            Command port (default 8000, or 8443 with --https 1)\n"
        "  --https 0|1            Use TLS (default 0; 1 for 8443)\n"
        "  --user USER            Login user (default admin)\n"
        "\n"
        "Output:\n"
        "  --fast                 Skip ability and capabilities queries (faster)\n"
        "  --no-muxh              Fall back to one TLS connection per command\n"
        "  --tls12                Limit TLS to 1.2 (tests TLS 1.2 resumption)\n"
        "  --parallel N           Prefetch commands over N TLS connections (default 1)\n"
        "  --no-parallel          Fetch commands strictly sequentially\n"
        "  --verbose              Include raw ability XML and capabilities JSON\n"
        "  -h, --help             Show this help\n"
        "  --version              Show version\n"
        "\n"
        "No library is loaded. The command-port client uses OpenSSL for\n"
        "TLS, RSA and the login hashes. It prints device/network/time, stream,\n"
        "stream capability, OSD, image/day-night, audio, EZVIZ cloud status\n"
        "(codes redacted), servicesSwitch and capabilities.\n",
        prog);
}

int main(int argc, char **argv) {
    g_program_start = now_sec();
    const char *host = "192.168.8.1";
    int port = 0;
    bool port_set = false;
    bool https = false;
    bool https_set = false;
    const char *user = "admin";
    const char *vericode = NULL;
    bool verbose = false;
    bool fast = false;
    int parallel = 1;
    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "--ip") == 0 || strcmp(argv[i], "--host") == 0) &&
            i + 1 < argc) {
            host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
            port_set = true;
        } else if (strcmp(argv[i], "--https") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "0") == 0) https = false;
            else if (strcmp(v, "1") == 0) https = true;
            else {
                fprintf(stderr, "[read-ezviz-cshic] --https expects 0 or 1\n");
                return 1;
            }
            https_set = true;
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            user = argv[++i];
        } else if (strcmp(argv[i], "--vericode") == 0 && i + 1 < argc) {
            vericode = argv[++i];
        } else if (strcmp(argv[i], "--sdk-dir") == 0 && i + 1 < argc) {
            ++i;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
        } else if (strcmp(argv[i], "--fast") == 0) {
            fast = true;
        } else if (strcmp(argv[i], "--no-parallel") == 0) {
            parallel = 1;
        } else if (strcmp(argv[i], "--persistent") == 0) {
        } else if (strcmp(argv[i], "--tls12") == 0) {
            g_force_tls12 = 1;
        } else if (strcmp(argv[i], "--no-muxh") == 0) {
            g_muxh_disabled = 1;
        } else if (strcmp(argv[i], "--parallel") == 0 && i + 1 < argc) {
            parallel = atoi(argv[++i]);
            if (parallel < 1) parallel = 1;
            if (parallel > PF_ENTRY_MAX) parallel = PF_ENTRY_MAX;
        } else if (strcmp(argv[i], "--version") == 0) {
            printf("read-ezviz-cshic 1.26\n");
            return 0;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(stdout, argv[0]);
            return 0;
        } else {
            fprintf(stderr, "[read-ezviz-cshic] unknown argument: %s\n", argv[i]);
            usage(stderr, argv[0]);
            return 1;
        }
    }
    if (vericode == NULL || vericode[0] == '\0') {
        fprintf(stderr, "[read-ezviz-cshic] missing --vericode\n");
        return 1;
    }
    if (!port_set) {
        port = https_set ? (https ? 8443 : 8000) : 8000;
    }
    if (!https_set && port == 8443) https = true;
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "[read-ezviz-cshic] invalid port: %d\n", port);
        return 1;
    }
    if (strlen(host) > 128) {
        fprintf(stderr, "[read-ezviz-cshic] IP address too long\n");
        return 1;
    }
    if (strlen(vericode) > 63) {
        fprintf(stderr, "[read-ezviz-cshic] vericode too long\n");
        return 1;
    }
    if (strlen(user) > 47) {
        fprintf(stderr, "[read-ezviz-cshic] user too long\n");
        return 1;
    }
    char portbuf[16];
    snprintf(portbuf, sizeof(portbuf), "%d", port);
    session_t sess;
    if (login_camera(host, portbuf, https ? 1 : 0, user, vericode, &sess) != 0) {
        return 3;
    }
    if (g_muxh_disabled && g_login_conn_open) {
        close_conn(&g_login_conn);
        g_login_conn_open = 0;
    }
    g_pf_sess = &sess;
    snprintf(g_pf_host, sizeof(g_pf_host), "%s", host);
    snprintf(g_pf_port, sizeof(g_pf_port), "%s", portbuf);
    g_pf_use_tls = https ? 1 : 0;
    if (parallel > 1) {
        if (g_login_conn_open) {
            close_conn(&g_login_conn);
            g_login_conn_open = 0;
        }
        pf_build(fast);
        pf_run(parallel);
    }
    print_device(host, portbuf, https ? 1 : 0, &sess);
    print_network(host, portbuf, https ? 1 : 0, &sess);
    print_streams(host, portbuf, https ? 1 : 0, &sess);
    if (!fast) {
        print_stream_ability(host, portbuf, https ? 1 : 0, &sess, verbose);
    }
    print_osd(host, portbuf, https ? 1 : 0, &sess, verbose, fast);
    print_image_ir(host, portbuf, https ? 1 : 0, &sess);
    print_audio(host, portbuf, https ? 1 : 0, &sess);
    print_cloud(host, portbuf, https ? 1 : 0, &sess);
    print_services(host, portbuf, https ? 1 : 0, &sess, verbose, fast);
    if (g_login_conn_open) {
        close_conn(&g_login_conn);
        g_login_conn_open = 0;
    }
    printf("\n[read-ezviz-cshic] done\n");
    fprintf(stderr, "[perf] summary logins=%d commands=%d total=%.3fs\n",
            g_login_count, g_cmd_count, now_sec() - g_program_start);
    return 0;
}
