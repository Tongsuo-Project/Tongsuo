/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

/*
 * End-to-end QUIC h3-29 (draft-29, 0xff00001d, TLS ext 0xffa5) and
 * QUIC v1 (RFC 9000, 0x00000001, TLS ext 0x0039) integration test.
 *
 * Simulates an online dual-stack QUIC gateway (such as Tengine + XQUIC +
 * Tongsuo) using only public Tongsuo QUIC-TLS & EVP APIs:
 *   - Real draft-29 and RFC 9001 Initial salt HKDF-Extract & HKDF-Expand-Label
 *   - Real QUIC Long/Short packet framing & AES-GCM AEAD packet protection
 *   - RFC 9000 varint-encoded QUIC Transport Parameters inside 0xffa5 / 0x0039
 *   - Concurrent dual-stack (h3-29 + h3) multiplexing on a single gateway
 *   - h3-29 0-RTT session resumption with encrypted 0-RTT STREAM payload
 *   - Cross-version codepoint mismatch defense (CONNECTION_CLOSE 0x016d)
 *   - Verified over in-memory datagram queues and real 127.0.0.1 UDP sockets
 */

#include <string.h>
#include <openssl/opensslconf.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include "testutil.h"
#include "internal/sockets.h"

#undef OSSL_NO_USABLE_TLS1_3
#if defined(OPENSSL_NO_TLS1_3) \
    || (defined(OPENSSL_NO_EC) && defined(OPENSSL_NO_DH))
# define OSSL_NO_USABLE_TLS1_3
#endif

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *defctxnull = NULL;
static OSSL_PROVIDER *thisprov = NULL;
static char *certsdir = NULL;
static char *cert = NULL;
static char *privkey = NULL;

#ifndef OSSL_NO_USABLE_TLS1_3

# define QUIC_VER_V1             0x00000001UL
# define QUIC_VER_DRAFT29        0xff00001dUL

# define QUIC_PKT_INITIAL        0
# define QUIC_PKT_0RTT           1
# define QUIC_PKT_HANDSHAKE      2
# define QUIC_PKT_1RTT           3

# define QUIC_FRAME_CRYPTO       0x06
# define QUIC_FRAME_STREAM       0x08
# define QUIC_FRAME_CONN_CLOSE   0x1c

# define QUIC_TP_ORIG_DCID       0x00
# define QUIC_TP_MAX_IDLE_TO     0x01
# define QUIC_TP_INIT_MAX_DATA   0x04
# define QUIC_TP_INIT_MAX_SDATA  0x05
# define QUIC_TP_INIT_MAX_SBIDI  0x08
# define QUIC_TP_INIT_SCID       0x0f

# define QUIC_CID_LEN            8
# define QUIC_AEAD_TAG_LEN       16
# define QUIC_MAX_DATAGRAM       2048
# define QUIC_QUEUE_CAP          32
# define QUIC_MAX_STEPS          2000

/* draft-ietf-quic-tls-29 Section 5.2 Initial salt */
static const uint8_t quic_draft29_salt[20] = {
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97,
    0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99
};

/* RFC 9001 Section 5.2 QUIC v1 Initial salt */
static const uint8_t quic_v1_salt[20] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};

struct quic_aead_secret {
    int ready;
    char cipher_name[32];
    size_t key_len;
    uint8_t key[32];
    uint8_t iv[12];
    uint64_t pn;
};

struct quic_dgram_item {
    uint8_t data[QUIC_MAX_DATAGRAM];
    size_t len;
    int from_slot;
};

struct quic_dgram_bus {
    int use_udp;
    /* In-memory datagram queues (server_rx and per-client_rx) */
    struct quic_dgram_item srv_q[QUIC_QUEUE_CAP];
    size_t srv_head;
    size_t srv_tail;
    struct quic_dgram_item cli_q[2][QUIC_QUEUE_CAP];
    size_t cli_head[2];
    size_t cli_tail[2];
# if !defined(OPENSSL_NO_SOCK) && !defined(OPENSSL_NO_DGRAM)
    int srv_fd;
    int cli_fd[2];
    BIO_ADDR *srv_addr;
    BIO_ADDR *cli_addr[2];
# endif
};

struct quic_decoded_tp {
    int has_orig_dcid;
    uint8_t orig_dcid[QUIC_CID_LEN];
    size_t orig_dcid_len;
    int has_init_scid;
    uint8_t init_scid[QUIC_CID_LEN];
    size_t init_scid_len;
    uint64_t max_idle_timeout;
    uint64_t initial_max_data;
    uint64_t initial_max_stream_data;
    uint64_t initial_max_streams_bidi;
};

struct quic_node {
    int is_server;
    int slot;
    uint32_t version;
    uint8_t dcid[QUIC_CID_LEN];
    uint8_t scid[QUIC_CID_LEN];
    SSL *ssl;
    struct quic_dgram_bus *bus;
    struct quic_aead_secret rsec[OSSL_ENCRYPTION_LEVEL_NUM];
    struct quic_aead_secret wsec[OSSL_ENCRYPTION_LEVEL_NUM];
    uint64_t crypto_tx_off[OSSL_ENCRYPTION_LEVEL_NUM];
    uint64_t rx_pkts[OSSL_ENCRYPTION_LEVEL_NUM];
    uint8_t app_rx[512];
    size_t app_rx_len;
    int got_0rtt_app;
    int got_conn_close;
    uint64_t conn_close_err;
    int alert_sent;
    uint8_t last_alert;
};

/* --- RFC 9000 Section 16 Variable-Length Integer Encoding/Decoding --- */
static size_t quic_put_varint(uint8_t *out, uint64_t v)
{
    if (v <= 63) {
        out[0] = (uint8_t)v;
        return 1;
    }
    if (v <= 16383) {
        out[0] = (uint8_t)(0x40 | ((v >> 8) & 0x3f));
        out[1] = (uint8_t)(v & 0xff);
        return 2;
    }
    if (v <= 1073741823UL) {
        out[0] = (uint8_t)(0x80 | ((v >> 24) & 0x3f));
        out[1] = (uint8_t)((v >> 16) & 0xff);
        out[2] = (uint8_t)((v >> 8) & 0xff);
        out[3] = (uint8_t)(v & 0xff);
        return 4;
    }
    out[0] = (uint8_t)(0xc0 | ((v >> 56) & 0x3f));
    out[1] = (uint8_t)((v >> 48) & 0xff);
    out[2] = (uint8_t)((v >> 40) & 0xff);
    out[3] = (uint8_t)((v >> 32) & 0xff);
    out[4] = (uint8_t)((v >> 24) & 0xff);
    out[5] = (uint8_t)((v >> 16) & 0xff);
    out[6] = (uint8_t)((v >> 8) & 0xff);
    out[7] = (uint8_t)(v & 0xff);
    return 8;
}

static int quic_get_varint(const uint8_t *in, size_t in_len,
                           uint64_t *val, size_t *consumed)
{
    size_t n;
    size_t i;
    uint64_t v;

    if (in_len == 0)
        return 0;
    n = (size_t)1 << (in[0] >> 6);
    if (in_len < n)
        return 0;
    v = (uint64_t)(in[0] & 0x3f);
    for (i = 1; i < n; i++)
        v = (v << 8) | (uint64_t)in[i];
    *val = v;
    *consumed = n;
    return 1;
}

static size_t quic_encode_tp_varint(uint8_t *buf, uint64_t id, uint64_t val)
{
    uint8_t tmp[8];
    size_t vlen = quic_put_varint(tmp, val);
    size_t off = 0;

    off += quic_put_varint(buf + off, id);
    off += quic_put_varint(buf + off, vlen);
    memcpy(buf + off, tmp, vlen);
    return off + vlen;
}

static size_t quic_encode_tp_bytes(uint8_t *buf, uint64_t id,
                                   const uint8_t *data, size_t len)
{
    size_t off = 0;

    off += quic_put_varint(buf + off, id);
    off += quic_put_varint(buf + off, len);
    memcpy(buf + off, data, len);
    return off + len;
}

static size_t build_transport_params(uint8_t *out, int is_server,
                                     const uint8_t *scid,
                                     const uint8_t *orig_dcid,
                                     uint64_t max_data,
                                     uint64_t max_streams)
{
    size_t off = 0;

    if (is_server && orig_dcid != NULL)
        off += quic_encode_tp_bytes(out + off, QUIC_TP_ORIG_DCID,
                                    orig_dcid, QUIC_CID_LEN);
    off += quic_encode_tp_bytes(out + off, QUIC_TP_INIT_SCID,
                                scid, QUIC_CID_LEN);
    off += quic_encode_tp_varint(out + off, QUIC_TP_MAX_IDLE_TO, 30000);
    off += quic_encode_tp_varint(out + off, QUIC_TP_INIT_MAX_DATA, max_data);
    off += quic_encode_tp_varint(out + off, QUIC_TP_INIT_MAX_SDATA, 65536);
    off += quic_encode_tp_varint(out + off, QUIC_TP_INIT_MAX_SBIDI,
                                 max_streams);
    return off;
}

static int decode_transport_params(const uint8_t *in, size_t len,
                                   struct quic_decoded_tp *tp)
{
    size_t off = 0;

    memset(tp, 0, sizeof(*tp));
    while (off < len) {
        uint64_t id = 0, plen = 0, v = 0;
        size_t c1 = 0, c2 = 0, cv = 0;

        if (!quic_get_varint(in + off, len - off, &id, &c1))
            return 0;
        off += c1;
        if (!quic_get_varint(in + off, len - off, &plen, &c2))
            return 0;
        off += c2;
        if (plen > len - off)
            return 0;

        switch (id) {
        case QUIC_TP_ORIG_DCID:
            if (plen > sizeof(tp->orig_dcid))
                return 0;
            memcpy(tp->orig_dcid, in + off, (size_t)plen);
            tp->orig_dcid_len = (size_t)plen;
            tp->has_orig_dcid = 1;
            break;
        case QUIC_TP_INIT_SCID:
            if (plen > sizeof(tp->init_scid))
                return 0;
            memcpy(tp->init_scid, in + off, (size_t)plen);
            tp->init_scid_len = (size_t)plen;
            tp->has_init_scid = 1;
            break;
        case QUIC_TP_MAX_IDLE_TO:
            if (!quic_get_varint(in + off, (size_t)plen, &v, &cv) || cv != plen)
                return 0;
            tp->max_idle_timeout = v;
            break;
        case QUIC_TP_INIT_MAX_DATA:
            if (!quic_get_varint(in + off, (size_t)plen, &v, &cv) || cv != plen)
                return 0;
            tp->initial_max_data = v;
            break;
        case QUIC_TP_INIT_MAX_SDATA:
            if (!quic_get_varint(in + off, (size_t)plen, &v, &cv) || cv != plen)
                return 0;
            tp->initial_max_stream_data = v;
            break;
        case QUIC_TP_INIT_MAX_SBIDI:
            if (!quic_get_varint(in + off, (size_t)plen, &v, &cv) || cv != plen)
                return 0;
            tp->initial_max_streams_bidi = v;
            break;
        default:
            break;
        }
        off += (size_t)plen;
    }
    return 1;
}

/* --- QUIC HKDF-Extract & HKDF-Expand-Label via Public EVP_KDF API --- */
static int quic_hkdf_extract_pub(const char *md_name,
                                 const uint8_t *salt, size_t salt_len,
                                 const uint8_t *ikm, size_t ikm_len,
                                 uint8_t *out, size_t out_len)
{
    int ret = 0;
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;
    OSSL_PARAM params[6], *p = params;
    int mode = EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY;
    int key_check = 0;

    kdf = EVP_KDF_fetch(libctx, "HKDF", NULL);
    if (kdf == NULL)
        return 0;
    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL)
        goto err;

    *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_FIPS_KEY_CHECK, &key_check);
    *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                            (char *)md_name, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                             (void *)salt, salt_len);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                             (void *)ikm, ikm_len);
    *p = OSSL_PARAM_construct_end();

    ret = (EVP_KDF_derive(kctx, out, out_len, params) > 0);
err:
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ret;
}

static int quic_hkdf_expand_label_pub(const char *md_name,
                                      const uint8_t *secret, size_t secret_len,
                                      const char *label,
                                      uint8_t *out, size_t out_len)
{
    int ret = 0;
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;
    OSSL_PARAM params[6], *p = params;
    int mode = EVP_PKEY_HKDEF_MODE_EXPAND_ONLY;
    int key_check = 0;
    uint8_t hkdf_label[64];
    size_t label_len = strlen(label);
    size_t info_len;

    if (6 + label_len > 255 || 4 + 6 + label_len > sizeof(hkdf_label))
        return 0;

    hkdf_label[0] = (uint8_t)((out_len >> 8) & 0xff);
    hkdf_label[1] = (uint8_t)(out_len & 0xff);
    hkdf_label[2] = (uint8_t)(6 + label_len);
    memcpy(hkdf_label + 3, "tls13 ", 6);
    memcpy(hkdf_label + 9, label, label_len);
    hkdf_label[9 + label_len] = 0x00;
    info_len = 10 + label_len;

    kdf = EVP_KDF_fetch(libctx, "HKDF", NULL);
    if (kdf == NULL)
        return 0;
    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL)
        goto err;

    *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_FIPS_KEY_CHECK, &key_check);
    *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                            (char *)md_name, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                             (void *)secret, secret_len);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                             hkdf_label, info_len);
    *p = OSSL_PARAM_construct_end();

    ret = (EVP_KDF_derive(kctx, out, out_len, params) > 0);
err:
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ret;
}

static int setup_aead_from_secret(struct quic_aead_secret *dst,
                                  const char *cipher_name,
                                  const char *md_name,
                                  size_t key_len,
                                  const uint8_t *secret, size_t secret_len)
{
    memset(dst, 0, sizeof(*dst));
    if (strlen(cipher_name) >= sizeof(dst->cipher_name)
            || key_len > sizeof(dst->key))
        return 0;

    strcpy(dst->cipher_name, cipher_name);
    dst->key_len = key_len;
    if (!quic_hkdf_expand_label_pub(md_name, secret, secret_len,
                                    "quic key", dst->key, key_len)
            || !quic_hkdf_expand_label_pub(md_name, secret, secret_len,
                                           "quic iv", dst->iv, sizeof(dst->iv)))
        return 0;

    dst->pn = 0;
    dst->ready = 1;
    return 1;
}

static int derive_initial_secrets(struct quic_node *node,
                                  const uint8_t *client_dcid)
{
    const uint8_t *salt = (node->version == QUIC_VER_DRAFT29)
        ? quic_draft29_salt : quic_v1_salt;
    uint8_t init_sec[32];
    uint8_t cli_in[32], srv_in[32];

    if (!quic_hkdf_extract_pub("SHA256", salt, 20,
                               client_dcid, QUIC_CID_LEN,
                               init_sec, sizeof(init_sec))
            || !quic_hkdf_expand_label_pub("SHA256", init_sec, sizeof(init_sec),
                                           "client in", cli_in, sizeof(cli_in))
            || !quic_hkdf_expand_label_pub("SHA256", init_sec, sizeof(init_sec),
                                           "server in", srv_in, sizeof(srv_in)))
        return 0;

    if (node->is_server) {
        return setup_aead_from_secret(&node->rsec[ssl_encryption_initial],
                                      "AES-128-GCM", "SHA256", 16,
                                      cli_in, sizeof(cli_in))
            && setup_aead_from_secret(&node->wsec[ssl_encryption_initial],
                                      "AES-128-GCM", "SHA256", 16,
                                      srv_in, sizeof(srv_in));
    }
    return setup_aead_from_secret(&node->wsec[ssl_encryption_initial],
                                  "AES-128-GCM", "SHA256", 16,
                                  cli_in, sizeof(cli_in))
        && setup_aead_from_secret(&node->rsec[ssl_encryption_initial],
                                  "AES-128-GCM", "SHA256", 16,
                                  srv_in, sizeof(srv_in));
}

static void make_quic_nonce(uint8_t nonce[12], const uint8_t iv[12],
                            uint64_t pn)
{
    int i;

    memcpy(nonce, iv, 12);
    for (i = 0; i < 8; i++)
        nonce[11 - i] ^= (uint8_t)((pn >> (i * 8)) & 0xff);
}

static int quic_aead_seal(struct quic_aead_secret *sec, uint64_t pn,
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *pt, size_t pt_len,
                          uint8_t *ct)
{
    int ret = 0, outl = 0, finl = 0;
    EVP_CIPHER *ciph = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    uint8_t nonce[12];

    if (!sec->ready)
        return 0;
    make_quic_nonce(nonce, sec->iv, pn);

    ciph = EVP_CIPHER_fetch(libctx, sec->cipher_name, NULL);
    if (ciph == NULL)
        return 0;
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        goto err;

    if (EVP_EncryptInit_ex(ctx, ciph, NULL, NULL, NULL) != 1
            || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1
            || EVP_EncryptInit_ex(ctx, NULL, NULL, sec->key, nonce) != 1
            || EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1
            || EVP_EncryptUpdate(ctx, ct, &outl, pt, (int)pt_len) != 1
            || EVP_EncryptFinal_ex(ctx, ct + outl, &finl) != 1
            || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                   QUIC_AEAD_TAG_LEN,
                                   ct + outl + finl) != 1)
        goto err;

    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(ciph);
    return ret;
}

static int quic_aead_open(struct quic_aead_secret *sec, uint64_t pn,
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *ct, size_t ct_len,
                          uint8_t *pt, size_t *pt_len)
{
    int ret = 0, outl = 0, finl = 0;
    EVP_CIPHER *ciph = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    uint8_t nonce[12];
    size_t body_len;

    if (!sec->ready || ct_len < QUIC_AEAD_TAG_LEN)
        return 0;
    body_len = ct_len - QUIC_AEAD_TAG_LEN;
    make_quic_nonce(nonce, sec->iv, pn);

    ciph = EVP_CIPHER_fetch(libctx, sec->cipher_name, NULL);
    if (ciph == NULL)
        return 0;
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        goto err;

    if (EVP_DecryptInit_ex(ctx, ciph, NULL, NULL, NULL) != 1
            || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1
            || EVP_DecryptInit_ex(ctx, NULL, NULL, sec->key, nonce) != 1
            || EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1
            || EVP_DecryptUpdate(ctx, pt, &outl, ct, (int)body_len) != 1
            || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                                   QUIC_AEAD_TAG_LEN,
                                   (void *)(ct + body_len)) != 1
            || EVP_DecryptFinal_ex(ctx, pt + outl, &finl) != 1)
        goto err;

    *pt_len = (size_t)(outl + finl);
    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(ciph);
    return ret;
}

/* --- Datagram Bus (In-Memory Queue & Real 127.0.0.1 UDP Sockets) --- */
static int bus_init(struct quic_dgram_bus *bus, int use_udp, int *skipped)
{
    memset(bus, 0, sizeof(*bus));
    *skipped = 0;
# if !defined(OPENSSL_NO_SOCK) && !defined(OPENSSL_NO_DGRAM)
    bus->srv_fd = -1;
    bus->cli_fd[0] = -1;
    bus->cli_fd[1] = -1;
    if (use_udp) {
        struct in_addr ina;
        union BIO_sock_info_u info;
        int i;

        memset(&ina, 0, sizeof(ina));
        ina.s_addr = htonl(0x7f000001UL);

        bus->srv_addr = BIO_ADDR_new();
        if (bus->srv_addr == NULL
                || !BIO_ADDR_rawmake(bus->srv_addr, AF_INET,
                                     &ina, sizeof(ina), 0))
            return 0;

        bus->srv_fd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
        if (bus->srv_fd < 0
                || BIO_bind(bus->srv_fd, bus->srv_addr, 0) <= 0
                || !BIO_socket_nbio(bus->srv_fd, 1)) {
            *skipped = 1;
            return 1;
        }
        memset(&info, 0, sizeof(info));
        info.addr = bus->srv_addr;
        if (!BIO_sock_info(bus->srv_fd, BIO_SOCK_INFO_ADDRESS, &info))
            return 0;

        for (i = 0; i < 2; i++) {
            bus->cli_addr[i] = BIO_ADDR_new();
            if (bus->cli_addr[i] == NULL
                    || !BIO_ADDR_rawmake(bus->cli_addr[i], AF_INET,
                                         &ina, sizeof(ina), 0))
                return 0;
            bus->cli_fd[i] = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
            if (bus->cli_fd[i] < 0
                    || BIO_bind(bus->cli_fd[i], bus->cli_addr[i], 0) <= 0
                    || !BIO_socket_nbio(bus->cli_fd[i], 1)) {
                *skipped = 1;
                return 1;
            }
            memset(&info, 0, sizeof(info));
            info.addr = bus->cli_addr[i];
            if (!BIO_sock_info(bus->cli_fd[i], BIO_SOCK_INFO_ADDRESS, &info))
                return 0;
        }
        /* Probe loopback UDP send permission (e.g. restricted sandboxes) */
        {
            BIO *probe_tx = BIO_new_dgram(bus->cli_fd[0], BIO_NOCLOSE);
            BIO *probe_rx = BIO_new_dgram(bus->srv_fd, BIO_NOCLOSE);
            uint8_t pbyte = 0x5a;
            int tries, drained = 0;

            if (probe_tx == NULL || probe_rx == NULL
                    || BIO_dgram_set_peer(probe_tx, bus->srv_addr) <= 0
                    || BIO_write(probe_tx, &pbyte, 1) != 1) {
                BIO_free(probe_tx);
                BIO_free(probe_rx);
                ERR_clear_error();
                *skipped = 1;
                return 1;
            }
            for (tries = 0; tries < 500; tries++) {
                if (BIO_read(probe_rx, &pbyte, 1) == 1) {
                    drained = 1;
                    break;
                }
                OSSL_sleep(1);
            }
            BIO_free(probe_tx);
            BIO_free(probe_rx);
            ERR_clear_error();
            if (!drained) {
                *skipped = 1;
                return 1;
            }
        }
        bus->use_udp = 1;
    }
# else
    if (use_udp) {
        *skipped = 1;
        return 1;
    }
# endif
    return 1;
}

static void bus_cleanup(struct quic_dgram_bus *bus)
{
# if !defined(OPENSSL_NO_SOCK) && !defined(OPENSSL_NO_DGRAM)
    int i;

    if (bus->srv_fd >= 0)
        BIO_closesocket(bus->srv_fd);
    BIO_ADDR_free(bus->srv_addr);
    for (i = 0; i < 2; i++) {
        if (bus->cli_fd[i] >= 0)
            BIO_closesocket(bus->cli_fd[i]);
        BIO_ADDR_free(bus->cli_addr[i]);
    }
# else
    (void)bus;
# endif
}

static int bus_send_packet(struct quic_dgram_bus *bus, int from_server,
                           int slot, const uint8_t *pkt, size_t pkt_len)
{
    if (pkt_len > QUIC_MAX_DATAGRAM || slot < 0 || slot >= 2)
        return 0;

# if !defined(OPENSSL_NO_SOCK) && !defined(OPENSSL_NO_DGRAM)
    if (bus->use_udp) {
        int fd = from_server ? bus->srv_fd : bus->cli_fd[slot];
        const BIO_ADDR *dst = from_server ? bus->cli_addr[slot] : bus->srv_addr;
        BIO *dgram = BIO_new_dgram(fd, BIO_NOCLOSE);
        int wr;

        if (dgram == NULL)
            return 0;
        if (BIO_dgram_set_peer(dgram, dst) <= 0) {
            BIO_free(dgram);
            return 0;
        }
        wr = BIO_write(dgram, pkt, (int)pkt_len);
        BIO_free(dgram);
        return (wr == (int)pkt_len);
    }
# endif

    if (from_server) {
        size_t next = (bus->cli_tail[slot] + 1) % QUIC_QUEUE_CAP;

        if (next == bus->cli_head[slot])
            return 0;
        memcpy(bus->cli_q[slot][bus->cli_tail[slot]].data, pkt, pkt_len);
        bus->cli_q[slot][bus->cli_tail[slot]].len = pkt_len;
        bus->cli_q[slot][bus->cli_tail[slot]].from_slot = slot;
        bus->cli_tail[slot] = next;
    } else {
        size_t next = (bus->srv_tail + 1) % QUIC_QUEUE_CAP;

        if (next == bus->srv_head)
            return 0;
        memcpy(bus->srv_q[bus->srv_tail].data, pkt, pkt_len);
        bus->srv_q[bus->srv_tail].len = pkt_len;
        bus->srv_q[bus->srv_tail].from_slot = slot;
        bus->srv_tail = next;
    }
    return 1;
}

static int bus_recv_packet(struct quic_dgram_bus *bus, int for_server,
                           int slot, uint8_t *pkt, size_t *pkt_len,
                           int *peer_slot)
{
# if !defined(OPENSSL_NO_SOCK) && !defined(OPENSSL_NO_DGRAM)
    if (bus->use_udp) {
        int fd = for_server ? bus->srv_fd : bus->cli_fd[slot];
        BIO *dgram = BIO_new_dgram(fd, BIO_NOCLOSE);
        BIO_ADDR *peer = BIO_ADDR_new();
        int rd;

        if (dgram == NULL || peer == NULL) {
            BIO_free(dgram);
            BIO_ADDR_free(peer);
            return 0;
        }
        rd = BIO_read(dgram, pkt, QUIC_MAX_DATAGRAM);
        if (rd <= 0) {
            BIO_free(dgram);
            BIO_ADDR_free(peer);
            return 0;
        }
        *pkt_len = (size_t)rd;
        if (for_server && BIO_dgram_get_peer(dgram, peer) > 0) {
            if (BIO_ADDR_rawport(peer) == BIO_ADDR_rawport(bus->cli_addr[1]))
                *peer_slot = 1;
            else
                *peer_slot = 0;
        } else {
            *peer_slot = slot;
        }
        BIO_free(dgram);
        BIO_ADDR_free(peer);
        return 1;
    }
# endif

    if (for_server) {
        if (bus->srv_head == bus->srv_tail)
            return 0;
        *pkt_len = bus->srv_q[bus->srv_head].len;
        *peer_slot = bus->srv_q[bus->srv_head].from_slot;
        memcpy(pkt, bus->srv_q[bus->srv_head].data, *pkt_len);
        bus->srv_head = (bus->srv_head + 1) % QUIC_QUEUE_CAP;
        return 1;
    } else {
        if (bus->cli_head[slot] == bus->cli_tail[slot])
            return 0;
        *pkt_len = bus->cli_q[slot][bus->cli_head[slot]].len;
        *peer_slot = slot;
        memcpy(pkt, bus->cli_q[slot][bus->cli_head[slot]].data, *pkt_len);
        bus->cli_head[slot] = (bus->cli_head[slot] + 1) % QUIC_QUEUE_CAP;
        return 1;
    }
}

/*
 * On non-blocking loopback UDP sockets (e.g. macOS XNU lo0 under CI load),
 * datagrams sent via sendto() may arrive asynchronously on the receiver's
 * socket queue.  Yield 1 ms when an active UDP poll step sees no packets;
 * in-memory queues are synchronous and stop immediately when drained.
 */
static int bus_wait_more(const struct quic_dgram_bus *bus, int got_pkt)
{
    if (got_pkt)
        return 1;
    if (!bus->use_udp)
        return 0;
    OSSL_sleep(1);
    return 1;
}

/* --- QUIC Packet Assembly & Disassembly (Long & Short Headers + AEAD) --- */
static OSSL_ENCRYPTION_LEVEL pkt_type_to_level(uint8_t pkt_type)
{
    switch (pkt_type) {
    case QUIC_PKT_INITIAL:
        return ssl_encryption_initial;
    case QUIC_PKT_0RTT:
        return ssl_encryption_early_data;
    case QUIC_PKT_HANDSHAKE:
        return ssl_encryption_handshake;
    default:
        return ssl_encryption_application;
    }
}

static uint8_t level_to_pkt_type(OSSL_ENCRYPTION_LEVEL level)
{
    switch (level) {
    case ssl_encryption_initial:
        return QUIC_PKT_INITIAL;
    case ssl_encryption_early_data:
        return QUIC_PKT_0RTT;
    case ssl_encryption_handshake:
        return QUIC_PKT_HANDSHAKE;
    default:
        return QUIC_PKT_1RTT;
    }
}

static int node_send_frame(struct quic_node *node, OSSL_ENCRYPTION_LEVEL level,
                           const uint8_t *frame, size_t frame_len)
{
    uint8_t pkt[QUIC_MAX_DATAGRAM];
    size_t hdr_len = 0;
    uint8_t pkt_type = level_to_pkt_type(level);
    struct quic_aead_secret *sec = &node->wsec[level];
    uint64_t pn;
    size_t pay_len;

    if (!sec->ready)
        return 0;
    pn = sec->pn++;

    if (pkt_type != QUIC_PKT_1RTT) {
        /*
         * Long Header: 1|1|type(2)|0011 (4-byte PN), Version(4),
         * DCID, SCID, [Token], Len, PN
         */
        pkt[hdr_len++] = (uint8_t)(0xc3 | ((pkt_type & 0x03) << 4));
        pkt[hdr_len++] = (uint8_t)((node->version >> 24) & 0xff);
        pkt[hdr_len++] = (uint8_t)((node->version >> 16) & 0xff);
        pkt[hdr_len++] = (uint8_t)((node->version >> 8) & 0xff);
        pkt[hdr_len++] = (uint8_t)(node->version & 0xff);
        pkt[hdr_len++] = QUIC_CID_LEN;
        memcpy(pkt + hdr_len, node->dcid, QUIC_CID_LEN);
        hdr_len += QUIC_CID_LEN;
        pkt[hdr_len++] = QUIC_CID_LEN;
        memcpy(pkt + hdr_len, node->scid, QUIC_CID_LEN);
        hdr_len += QUIC_CID_LEN;
        if (pkt_type == QUIC_PKT_INITIAL)
            hdr_len += quic_put_varint(pkt + hdr_len, 0); /* Token Length = 0 */
        pay_len = 4 + frame_len + QUIC_AEAD_TAG_LEN;
        hdr_len += quic_put_varint(pkt + hdr_len, pay_len);
    } else {
        /* Short Header (1-RTT): 0|1|000011 (4-byte PN), DCID, PN */
        pkt[hdr_len++] = 0x43;
        memcpy(pkt + hdr_len, node->dcid, QUIC_CID_LEN);
        hdr_len += QUIC_CID_LEN;
    }

    pkt[hdr_len++] = (uint8_t)((pn >> 24) & 0xff);
    pkt[hdr_len++] = (uint8_t)((pn >> 16) & 0xff);
    pkt[hdr_len++] = (uint8_t)((pn >> 8) & 0xff);
    pkt[hdr_len++] = (uint8_t)(pn & 0xff);

    if (hdr_len + frame_len + QUIC_AEAD_TAG_LEN > sizeof(pkt))
        return 0;

    if (!quic_aead_seal(sec, pn, pkt, hdr_len, frame, frame_len, pkt + hdr_len))
        return 0;

    return bus_send_packet(node->bus, node->is_server, node->slot,
                           pkt, hdr_len + frame_len + QUIC_AEAD_TAG_LEN);
}

static int node_send_stream_data(struct quic_node *node,
                                 OSSL_ENCRYPTION_LEVEL level,
                                 uint64_t stream_id,
                                 const uint8_t *msg, size_t msg_len)
{
    uint8_t frame[1024];
    size_t off = 0;

    frame[off++] = QUIC_FRAME_STREAM | 0x02; /* LEN bit set */
    off += quic_put_varint(frame + off, stream_id);
    off += quic_put_varint(frame + off, msg_len);
    if (off + msg_len > sizeof(frame))
        return 0;
    memcpy(frame + off, msg, msg_len);
    off += msg_len;
    return node_send_frame(node, level, frame, off);
}

static int node_send_conn_close(struct quic_node *node,
                                OSSL_ENCRYPTION_LEVEL level,
                                uint64_t err_code)
{
    uint8_t frame[32];
    size_t off = 0;

    if (!node->wsec[level].ready)
        level = ssl_encryption_initial;
    frame[off++] = QUIC_FRAME_CONN_CLOSE;
    off += quic_put_varint(frame + off, err_code);
    off += quic_put_varint(frame + off, QUIC_FRAME_CRYPTO);
    off += quic_put_varint(frame + off, 0); /* Reason Phrase Length = 0 */
    return node_send_frame(node, level, frame, off);
}

static uint32_t read_u32_be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
        | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Peek QUIC packet version & DCID so gateway can instantiate per-version SSL */
static int gateway_peek_initial(const uint8_t *pkt, size_t pkt_len,
                                uint32_t *ver_out,
                                uint8_t dcid_out[QUIC_CID_LEN],
                                uint8_t scid_out[QUIC_CID_LEN])
{
    if (pkt_len < 1 + 4 + 1 + QUIC_CID_LEN + 1 + QUIC_CID_LEN)
        return 0;
    if ((pkt[0] & 0x80) == 0)
        return 0;
    *ver_out = read_u32_be(pkt + 1);
    if (pkt[5] != QUIC_CID_LEN || pkt[6 + QUIC_CID_LEN] != QUIC_CID_LEN)
        return 0;
    memcpy(dcid_out, pkt + 6, QUIC_CID_LEN);
    memcpy(scid_out, pkt + 7 + QUIC_CID_LEN, QUIC_CID_LEN);
    return 1;
}

static int node_process_packet(struct quic_node *node,
                               const uint8_t *pkt, size_t pkt_len)
{
    size_t off = 0;
    uint8_t pkt_type;
    OSSL_ENCRYPTION_LEVEL level;
    uint64_t pn;
    size_t ct_len;
    uint8_t pt[QUIC_MAX_DATAGRAM];
    size_t pt_len = 0;
    size_t foff = 0;

    if (pkt_len < 1 + QUIC_CID_LEN + 4 + QUIC_AEAD_TAG_LEN)
        return 0;

    if ((pkt[0] & 0x80) != 0) {
        uint32_t ver;
        uint8_t dlen, slen;
        uint64_t tok_len = 0, rem_len = 0;
        size_t vc = 0;

        pkt_type = (uint8_t)((pkt[0] >> 4) & 0x03);
        off = 1;
        ver = read_u32_be(pkt + off);
        if (ver != node->version)
            return 0;
        off += 4;
        dlen = pkt[off++];
        if (off + dlen + 1 > pkt_len)
            return 0;
        off += dlen;
        slen = pkt[off++];
        if (off + slen > pkt_len)
            return 0;
        off += slen;
        if (pkt_type == QUIC_PKT_INITIAL) {
            if (!quic_get_varint(pkt + off, pkt_len - off, &tok_len, &vc))
                return 0;
            off += vc + (size_t)tok_len;
        }
        if (!quic_get_varint(pkt + off, pkt_len - off, &rem_len, &vc))
            return 0;
        off += vc;
        if (rem_len < 4 + QUIC_AEAD_TAG_LEN || off + rem_len > pkt_len)
            return 0;
        ct_len = (size_t)rem_len - 4;
    } else {
        pkt_type = QUIC_PKT_1RTT;
        off = 1 + QUIC_CID_LEN;
        ct_len = pkt_len - off - 4;
    }

    pn = (uint64_t)read_u32_be(pkt + off);
    off += 4;

    level = pkt_type_to_level(pkt_type);
    if (!quic_aead_open(&node->rsec[level], pn, pkt, off,
                        pkt + off, ct_len, pt, &pt_len))
        return 0;
    node->rx_pkts[level]++;

    while (foff < pt_len) {
        uint8_t ftype = pt[foff++];

        if (ftype == 0x00)
            continue; /* PADDING */
        if (ftype == QUIC_FRAME_CRYPTO) {
            uint64_t coff = 0, clen = 0;
            size_t c1 = 0, c2 = 0;

            (void)coff;
            if (!quic_get_varint(pt + foff, pt_len - foff, &coff, &c1))
                return 0;
            foff += c1;
            if (!quic_get_varint(pt + foff, pt_len - foff, &clen, &c2))
                return 0;
            foff += c2;
            if (clen > pt_len - foff)
                return 0;
            if (!SSL_provide_quic_data(node->ssl, level, pt + foff,
                                       (size_t)clen))
                return 0;
            foff += (size_t)clen;
        } else if ((ftype & 0xf8) == QUIC_FRAME_STREAM) {
            uint64_t sid = 0, slen = 0;
            size_t c1 = 0, c2 = 0;

            (void)sid;
            if (!quic_get_varint(pt + foff, pt_len - foff, &sid, &c1))
                return 0;
            foff += c1;
            if ((ftype & 0x02) != 0) {
                if (!quic_get_varint(pt + foff, pt_len - foff, &slen, &c2))
                    return 0;
                foff += c2;
            } else {
                slen = pt_len - foff;
            }
            if (slen > pt_len - foff
                    || node->app_rx_len + (size_t)slen > sizeof(node->app_rx))
                return 0;
            memcpy(node->app_rx + node->app_rx_len, pt + foff, (size_t)slen);
            node->app_rx_len += (size_t)slen;
            if (level == ssl_encryption_early_data)
                node->got_0rtt_app = 1;
            foff += (size_t)slen;
        } else if (ftype == QUIC_FRAME_CONN_CLOSE) {
            uint64_t errc = 0, fty = 0, rlen = 0;
            size_t c1 = 0, c2 = 0, c3 = 0;

            (void)fty;
            if (!quic_get_varint(pt + foff, pt_len - foff, &errc, &c1))
                return 0;
            foff += c1;
            if (!quic_get_varint(pt + foff, pt_len - foff, &fty, &c2))
                return 0;
            foff += c2;
            if (!quic_get_varint(pt + foff, pt_len - foff, &rlen, &c3))
                return 0;
            foff += c3 + (size_t)rlen;
            node->got_conn_close = 1;
            node->conn_close_err = errc;
        } else {
            return 0;
        }
    }
    return 1;
}

/* --- SSL_QUIC_METHOD Callbacks Wired to Real QUIC Packet Framing --- */
static int cipher_to_quic_alg(const SSL_CIPHER *cipher,
                              const char **cipher_name,
                              const char **md_name,
                              size_t *key_len)
{
    uint32_t id = SSL_CIPHER_get_id(cipher) & 0xffff;

    switch (id) {
    case 0x1301:
        *cipher_name = "AES-128-GCM";
        *md_name = "SHA256";
        *key_len = 16;
        return 1;
    case 0x1302:
        *cipher_name = "AES-256-GCM";
        *md_name = "SHA384";
        *key_len = 32;
        return 1;
    default:
        return 0;
    }
}

static int integ_set_read_secret(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                 const SSL_CIPHER *cipher,
                                 const uint8_t *secret, size_t secret_len)
{
    struct quic_node *node = (struct quic_node *)SSL_get_app_data(ssl);
    const char *cname = NULL, *mname = NULL;
    size_t klen = 0;

    if (node == NULL || !cipher_to_quic_alg(cipher, &cname, &mname, &klen))
        return 0;
    return setup_aead_from_secret(&node->rsec[level], cname, mname, klen,
                                  secret, secret_len);
}

static int integ_set_write_secret(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                  const SSL_CIPHER *cipher,
                                  const uint8_t *secret, size_t secret_len)
{
    struct quic_node *node = (struct quic_node *)SSL_get_app_data(ssl);
    const char *cname = NULL, *mname = NULL;
    size_t klen = 0;

    if (node == NULL || !cipher_to_quic_alg(cipher, &cname, &mname, &klen))
        return 0;
    return setup_aead_from_secret(&node->wsec[level], cname, mname, klen,
                                  secret, secret_len);
}

static int integ_add_handshake_data(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                    const uint8_t *data, size_t len)
{
    struct quic_node *node = (struct quic_node *)SSL_get_app_data(ssl);
    size_t sent = 0;

    if (node == NULL)
        return 0;

    /* Fragment large TLS flights (e.g. Certificate) into <= 900B frames */
    while (sent < len) {
        size_t chunk = (len - sent > 900) ? 900 : (len - sent);
        uint8_t frame[1024];
        size_t foff = 0;

        frame[foff++] = QUIC_FRAME_CRYPTO;
        foff += quic_put_varint(frame + foff, node->crypto_tx_off[level]);
        foff += quic_put_varint(frame + foff, chunk);
        memcpy(frame + foff, data + sent, chunk);
        foff += chunk;

        if (!node_send_frame(node, level, frame, foff))
            return 0;

        node->crypto_tx_off[level] += chunk;
        sent += chunk;
    }
    return 1;
}

static int integ_flush_flight(SSL *ssl)
{
    (void)ssl;
    return 1;
}

static int integ_send_alert(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                            uint8_t alert)
{
    struct quic_node *node = (struct quic_node *)SSL_get_app_data(ssl);

    if (node != NULL && alert != SSL_AD_CLOSE_NOTIFY) {
        node->alert_sent = 1;
        node->last_alert = alert;
        /* RFC 9001 Section 4.8: QUIC CRYPTO_ERROR = 0x0100 + TLS alert */
        (void)node_send_conn_close(node, level,
                                   (uint64_t)0x0100 + (uint64_t)alert);
    }
    return 1;
}

static const SSL_QUIC_METHOD integ_quic_method = {
    integ_set_read_secret,
    integ_set_write_secret,
    integ_add_handshake_data,
    integ_flush_flight,
    integ_send_alert
};

/* Gateway ALPN callback supporting both h3-29 and h3 per QUIC version */
static int gateway_alpn_select_cb(SSL *ssl, const unsigned char **out,
                                  unsigned char *outlen,
                                  const unsigned char *in, unsigned int inlen,
                                  void *arg)
{
    struct quic_node *node = (struct quic_node *)SSL_get_app_data(ssl);
    static const unsigned char proto_h3_29[] = { 5, 'h', '3', '-', '2', '9' };
    static const unsigned char proto_h3[] = { 2, 'h', '3' };
    const unsigned char *avail;
    unsigned int avail_len;

    (void)arg;
    if (node != NULL && node->version == QUIC_VER_DRAFT29) {
        avail = proto_h3_29;
        avail_len = sizeof(proto_h3_29);
    } else {
        avail = proto_h3;
        avail_len = sizeof(proto_h3);
    }

    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              avail, avail_len, in, inlen)
        != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;

    return SSL_TLSEXT_ERR_OK;
}

static SSL_CTX *create_gateway_server_ctx(void)
{
    SSL_CTX *sctx = SSL_CTX_new_ex(libctx, NULL, TLS_method());

    if (sctx == NULL)
        return NULL;
    if (SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION) != 1
            || SSL_CTX_set_ciphersuites(sctx,
                                        "TLS_AES_128_GCM_SHA256:"
                                        "TLS_AES_256_GCM_SHA384") != 1
            || SSL_CTX_use_certificate_file(sctx, cert, SSL_FILETYPE_PEM) != 1
            || SSL_CTX_use_PrivateKey_file(sctx, privkey, SSL_FILETYPE_PEM) != 1
            || SSL_CTX_check_private_key(sctx) != 1
            || SSL_CTX_set_max_early_data(sctx, 0xffffffffu) != 1) {
        SSL_CTX_free(sctx);
        return NULL;
    }
    SSL_CTX_set_alpn_select_cb(sctx, gateway_alpn_select_cb, NULL);
    return sctx;
}

static SSL_CTX *create_sdk_client_ctx(void)
{
    SSL_CTX *cctx = SSL_CTX_new_ex(libctx, NULL, TLS_method());

    if (cctx == NULL)
        return NULL;
    if (SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION) != 1
            || SSL_CTX_set_ciphersuites(cctx,
                                        "TLS_AES_128_GCM_SHA256:"
                                        "TLS_AES_256_GCM_SHA384") != 1
            || SSL_CTX_set_max_early_data(cctx, 0xffffffffu) != 1) {
        SSL_CTX_free(cctx);
        return NULL;
    }
    return cctx;
}

static int init_client_node(struct quic_node *cli, SSL_CTX *cctx,
                            struct quic_dgram_bus *bus, int slot,
                            uint32_t quic_ver, int use_legacy_ext,
                            SSL_SESSION *resume_sess)
{
    static const unsigned char alpn_29[] = { 5, 'h', '3', '-', '2', '9' };
    static const unsigned char alpn_v1[] = { 2, 'h', '3' };
    uint8_t tp_buf[128];
    size_t tp_len;

    memset(cli, 0, sizeof(*cli));
    cli->is_server = 0;
    cli->slot = slot;
    cli->version = quic_ver;
    cli->bus = bus;
    if (RAND_bytes_ex(libctx, cli->dcid, QUIC_CID_LEN, 0) <= 0
            || RAND_bytes_ex(libctx, cli->scid, QUIC_CID_LEN, 0) <= 0)
        return 0;

    if (!derive_initial_secrets(cli, cli->dcid))
        return 0;

    cli->ssl = SSL_new(cctx);
    if (cli->ssl == NULL)
        return 0;
    if (!SSL_set_app_data(cli->ssl, cli)
            || !SSL_set_quic_method(cli->ssl, &integ_quic_method))
        return 0;

    SSL_set_quic_use_legacy_codepoint(cli->ssl, use_legacy_ext);
    SSL_set_connect_state(cli->ssl);

    if (SSL_set_alpn_protos(cli->ssl,
                            quic_ver == QUIC_VER_DRAFT29 ? alpn_29 : alpn_v1,
                            quic_ver == QUIC_VER_DRAFT29
                            ? sizeof(alpn_29) : sizeof(alpn_v1)) != 0)
        return 0;

    tp_len = build_transport_params(tp_buf, 0, cli->scid, NULL,
                                    quic_ver == QUIC_VER_DRAFT29
                                    ? 524288 : 1048576,
                                    100);
    if (!SSL_set_quic_transport_params(cli->ssl, tp_buf, tp_len))
        return 0;

    if (resume_sess != NULL) {
        if (!SSL_set_session(cli->ssl, resume_sess))
            return 0;
        SSL_set_quic_early_data_enabled(cli->ssl, 1);
    }
    return 1;
}

static int accept_gateway_server_node(struct quic_node *srv, SSL_CTX *sctx,
                                      struct quic_dgram_bus *bus, int slot,
                                      const uint8_t *first_pkt, size_t pkt_len,
                                      int enable_early_data)
{
    uint32_t ver = 0;
    uint8_t init_dcid[QUIC_CID_LEN], cli_scid[QUIC_CID_LEN];
    uint8_t tp_buf[128];
    size_t tp_len;
    static const uint8_t early_ctx_29[] = "gateway-h3-29";
    static const uint8_t early_ctx_v1[] = "gateway-h3-v1";

    if (!gateway_peek_initial(first_pkt, pkt_len, &ver, init_dcid, cli_scid))
        return 0;

    memset(srv, 0, sizeof(*srv));
    srv->is_server = 1;
    srv->slot = slot;
    srv->version = ver;
    srv->bus = bus;
    memcpy(srv->dcid, cli_scid, QUIC_CID_LEN);
    if (RAND_bytes_ex(libctx, srv->scid, QUIC_CID_LEN, 0) <= 0)
        return 0;

    if (!derive_initial_secrets(srv, init_dcid))
        return 0;

    srv->ssl = SSL_new(sctx);
    if (srv->ssl == NULL)
        return 0;
    if (!SSL_set_app_data(srv->ssl, srv)
            || !SSL_set_quic_method(srv->ssl, &integ_quic_method))
        return 0;

    /*
     * Core online gateway routing logic:
     * QUIC draft-29 (0xff00001d) -> legacy codepoint 0xffa5 (use_legacy = 1)
     * QUIC v1 (0x00000001)       -> RFC 9000 codepoint 0x0039 (use_legacy = 0)
     */
    SSL_set_quic_use_legacy_codepoint(srv->ssl,
                                      ver == QUIC_VER_DRAFT29 ? 1 : 0);
    SSL_set_accept_state(srv->ssl);

    if (!SSL_set_quic_early_data_context(srv->ssl,
                                         ver == QUIC_VER_DRAFT29
                                         ? early_ctx_29 : early_ctx_v1,
                                         sizeof(early_ctx_29)))
        return 0;
    if (enable_early_data)
        SSL_set_quic_early_data_enabled(srv->ssl, 1);

    tp_len = build_transport_params(tp_buf, 1, srv->scid, init_dcid,
                                    2097152, 128);
    return SSL_set_quic_transport_params(srv->ssl, tp_buf, tp_len);
}

/*
 * Integration Scenario 1 (idx=0 dgram_mem, idx=1 real 127.0.0.1 UDP sockets):
 * Concurrent dual-stack gateway serving wireless legacy SDK h3-29 (0xff00001d,
 * ext 0xffa5) AND modern SDK h3 (0x00000001, ext 0x0039) simultaneously on a
 * single server SSL_CTX & port, followed by encrypted 1-RTT STREAM exchange.
 */
static int test_dual_stack_concurrent_gateway(int idx)
{
    int testresult = 0, skipped = 0;
    struct quic_dgram_bus bus;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    struct quic_node cli[2], srv[2];
    int srv_created[2] = { 0, 0 };
    int cli_done[2] = { 0, 0 };
    int srv_done[2] = { 0, 0 };
    int step, i;
    static const char *req_29 = "GET /wireless/sdk/v2 HTTP/3 (h3-29)";
    static const char *rsp_29 = "HTTP/3 200 OK [served over h3-29 0xffa5]";
    static const char *req_v1 = "GET /wireless/sdk/v5 HTTP/3 (h3-v1)";
    static const char *rsp_v1 = "HTTP/3 200 OK [served over h3 0x0039]";

    memset(cli, 0, sizeof(cli));
    memset(srv, 0, sizeof(srv));
    if (!TEST_true(bus_init(&bus, idx == 1, &skipped)))
        return 0;
    if (skipped) {
        bus_cleanup(&bus);
        return TEST_skip("UDP loopback sockets unavailable");
    }

    sctx = create_gateway_server_ctx();
    cctx = create_sdk_client_ctx();
    if (!TEST_ptr(sctx) || !TEST_ptr(cctx))
        goto end;

    /* Slot 0: Legacy wireless SDK (h3-29, draft-29 0xff00001d, ext 0xffa5) */
    /* Slot 1: Modern wireless SDK (h3, RFC 9000 v1 0x00000001, ext 0x0039) */
    if (!TEST_true(init_client_node(&cli[0], cctx, &bus, 0,
                                    QUIC_VER_DRAFT29, 1, NULL))
            || !TEST_true(init_client_node(&cli[1], cctx, &bus, 1,
                                           QUIC_VER_V1, 0, NULL)))
        goto end;

    /* Both clients initiate QUIC Initial flights concurrently */
    for (i = 0; i < 2; i++) {
        int r = SSL_do_handshake(cli[i].ssl);

        if (!TEST_int_le(r, 0)
                || !TEST_int_eq(SSL_get_error(cli[i].ssl, r),
                                SSL_ERROR_WANT_READ))
            goto end;
    }

    /* Event loop multiplexing UDP packets for both connections on gateway */
    for (step = 0; step < QUIC_MAX_STEPS; step++) {
        uint8_t pkt[QUIC_MAX_DATAGRAM];
        size_t pkt_len = 0;
        int slot = 0, got_pkt = 0;

        while (bus_recv_packet(&bus, 1, 0, pkt, &pkt_len, &slot)) {
            got_pkt = 1;
            if (!srv_created[slot]) {
                if (!TEST_true(accept_gateway_server_node(&srv[slot], sctx,
                                                          &bus, slot,
                                                          pkt, pkt_len, 0)))
                    goto end;
                srv_created[slot] = 1;
            }
            if (!TEST_true(node_process_packet(&srv[slot], pkt, pkt_len)))
                goto end;
            if (!srv_done[slot]) {
                int r = SSL_do_handshake(srv[slot].ssl);

                if (r == 1)
                    srv_done[slot] = 1;
                else if (SSL_get_error(srv[slot].ssl, r) != SSL_ERROR_WANT_READ)
                    goto end;
            }
        }

        for (i = 0; i < 2; i++) {
            while (bus_recv_packet(&bus, 0, i, pkt, &pkt_len, &slot)) {
                got_pkt = 1;
                if (!TEST_true(node_process_packet(&cli[i], pkt, pkt_len)))
                    goto end;
                if (!cli_done[i]) {
                    int r = SSL_do_handshake(cli[i].ssl);
                    int err = (r == 1) ? 0 : SSL_get_error(cli[i].ssl, r);

                    if (r == 1)
                        cli_done[i] = 1;
                    else if (err != SSL_ERROR_WANT_READ)
                        goto end;
                }
            }
        }

        if (cli_done[0] && cli_done[1] && srv_done[0] && srv_done[1])
            break;
        if (!bus_wait_more(&bus, got_pkt))
            break;
    }

    if (!TEST_true(cli_done[0] && cli_done[1] && srv_done[0] && srv_done[1]))
        goto end;

    /* Validate negotiated ALPNs and decoded varint QUIC transport parameters */
    for (i = 0; i < 2; i++) {
        const unsigned char *alpn = NULL;
        unsigned int alpn_len = 0;
        const uint8_t *raw_tp = NULL;
        size_t raw_tp_len = 0;
        struct quic_decoded_tp ctp, stp;
        const char *exp_alpn = (i == 0) ? "h3-29" : "h3";

        SSL_get0_alpn_selected(srv[i].ssl, &alpn, &alpn_len);
        if (!TEST_mem_eq(alpn, alpn_len, exp_alpn, strlen(exp_alpn)))
            goto end;

        SSL_get_peer_quic_transport_params(srv[i].ssl, &raw_tp, &raw_tp_len);
        if (!TEST_ptr(raw_tp)
                || !TEST_true(decode_transport_params(raw_tp, raw_tp_len, &ctp))
                || !TEST_int_eq(ctp.has_init_scid, 1)
                || !TEST_mem_eq(ctp.init_scid, ctp.init_scid_len,
                                cli[i].scid, QUIC_CID_LEN)
                || !TEST_uint64_t_eq(ctp.initial_max_data,
                                     i == 0 ? 524288 : 1048576))
            goto end;

        SSL_get_peer_quic_transport_params(cli[i].ssl, &raw_tp, &raw_tp_len);
        if (!TEST_ptr(raw_tp)
                || !TEST_true(decode_transport_params(raw_tp, raw_tp_len, &stp))
                || !TEST_int_eq(stp.has_orig_dcid, 1)
                || !TEST_mem_eq(stp.orig_dcid, stp.orig_dcid_len,
                                cli[i].dcid, QUIC_CID_LEN)
                || !TEST_uint64_t_eq(stp.initial_max_data, 2097152))
            goto end;
    }

    /* Exchange 1-RTT AEAD-encrypted HTTP/3 STREAM requests & responses */
    if (!TEST_true(node_send_stream_data(&cli[0], ssl_encryption_application,
                                         0, (const uint8_t *)req_29,
                                         strlen(req_29)))
            || !TEST_true(node_send_stream_data(&cli[1],
                                                ssl_encryption_application,
                                                0, (const uint8_t *)req_v1,
                                                strlen(req_v1))))
        goto end;

    for (step = 0; step < QUIC_MAX_STEPS; step++) {
        uint8_t pkt[QUIC_MAX_DATAGRAM];
        size_t pkt_len = 0;
        int slot = 0, got_pkt = 0;

        while (bus_recv_packet(&bus, 1, 0, pkt, &pkt_len, &slot)) {
            got_pkt = 1;
            if (!TEST_true(node_process_packet(&srv[slot], pkt, pkt_len)))
                goto end;
        }
        if (srv[0].app_rx_len >= strlen(req_29)
                && srv[1].app_rx_len >= strlen(req_v1))
            break;
        if (!bus_wait_more(&bus, got_pkt))
            break;
    }

    if (!TEST_mem_eq(srv[0].app_rx, srv[0].app_rx_len, req_29, strlen(req_29))
            || !TEST_mem_eq(srv[1].app_rx, srv[1].app_rx_len,
                            req_v1, strlen(req_v1)))
        goto end;

    if (!TEST_true(node_send_stream_data(&srv[0], ssl_encryption_application,
                                         0, (const uint8_t *)rsp_29,
                                         strlen(rsp_29)))
            || !TEST_true(node_send_stream_data(&srv[1],
                                                ssl_encryption_application,
                                                0, (const uint8_t *)rsp_v1,
                                                strlen(rsp_v1))))
        goto end;

    for (step = 0; step < QUIC_MAX_STEPS; step++) {
        uint8_t pkt[QUIC_MAX_DATAGRAM];
        size_t pkt_len = 0;
        int slot = 0, got_pkt = 0;

        for (i = 0; i < 2; i++) {
            while (bus_recv_packet(&bus, 0, i, pkt, &pkt_len, &slot)) {
                got_pkt = 1;
                if (!TEST_true(node_process_packet(&cli[i], pkt, pkt_len)))
                    goto end;
            }
        }
        if (cli[0].app_rx_len >= strlen(rsp_29)
                && cli[1].app_rx_len >= strlen(rsp_v1))
            break;
        if (!bus_wait_more(&bus, got_pkt))
            break;
    }

    if (!TEST_mem_eq(cli[0].app_rx, cli[0].app_rx_len, rsp_29, strlen(rsp_29))
            || !TEST_mem_eq(cli[1].app_rx, cli[1].app_rx_len,
                            rsp_v1, strlen(rsp_v1)))
        goto end;

    testresult = 1;
end:
    for (i = 0; i < 2; i++) {
        SSL_free(cli[i].ssl);
        SSL_free(srv[i].ssl);
    }
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    bus_cleanup(&bus);
    return testresult;
}

/*
 * Integration Scenario 2 (idx=0 dgram_mem, idx=1 real 127.0.0.1 UDP sockets):
 * Wireless h3-29 client completes 1-RTT 0xffa5 handshake -> receives encrypted
 * NewSessionTicket -> reconnects sending 0-RTT AEAD-encrypted STREAM request
 * alongside ClientHello (0xffa5) -> gateway accepts 0-RTT and replies in 1-RTT.
 */
static int test_h3_29_0rtt_resumption_flow(int idx)
{
    int testresult = 0, skipped = 0;
    struct quic_dgram_bus bus;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    struct quic_node cli, srv;
    SSL_SESSION *saved_sess = NULL;
    int srv_created = 0, cli_done = 0, srv_done = 0;
    int step, r;
    static const char *early_req = "POST /api/0rtt-heartbeat HTTP/3 (h3-29)";

    memset(&cli, 0, sizeof(cli));
    memset(&srv, 0, sizeof(srv));
    if (!TEST_true(bus_init(&bus, idx == 1, &skipped)))
        return 0;
    if (skipped) {
        bus_cleanup(&bus);
        return TEST_skip("UDP loopback sockets unavailable");
    }

    sctx = create_gateway_server_ctx();
    cctx = create_sdk_client_ctx();
    if (!TEST_ptr(sctx) || !TEST_ptr(cctx))
        goto end;

    /* Connection 1: Initial 1-RTT h3-29 handshake to obtain NewSessionTicket */
    if (!TEST_true(init_client_node(&cli, cctx, &bus, 0,
                                    QUIC_VER_DRAFT29, 1, NULL)))
        goto end;

    r = SSL_do_handshake(cli.ssl);
    if (!TEST_int_le(r, 0)
            || !TEST_int_eq(SSL_get_error(cli.ssl, r), SSL_ERROR_WANT_READ))
        goto end;
    for (step = 0; step < QUIC_MAX_STEPS; step++) {
        uint8_t pkt[QUIC_MAX_DATAGRAM];
        size_t pkt_len = 0;
        int slot = 0, got_pkt = 0;

        while (bus_recv_packet(&bus, 1, 0, pkt, &pkt_len, &slot)) {
            got_pkt = 1;
            if (!srv_created) {
                if (!TEST_true(accept_gateway_server_node(&srv, sctx, &bus, 0,
                                                          pkt, pkt_len, 0)))
                    goto end;
                srv_created = 1;
            }
            if (!TEST_true(node_process_packet(&srv, pkt, pkt_len)))
                goto end;
            if (!srv_done) {
                r = SSL_do_handshake(srv.ssl);
                if (r == 1)
                    srv_done = 1;
                else if (SSL_get_error(srv.ssl, r) != SSL_ERROR_WANT_READ)
                    goto end;
            }
        }
        while (bus_recv_packet(&bus, 0, 0, pkt, &pkt_len, &slot)) {
            got_pkt = 1;
            if (!TEST_true(node_process_packet(&cli, pkt, pkt_len)))
                goto end;
            if (!cli_done) {
                r = SSL_do_handshake(cli.ssl);
                if (r == 1)
                    cli_done = 1;
                else if (SSL_get_error(cli.ssl, r) != SSL_ERROR_WANT_READ)
                    goto end;
            }
        }
        if (cli_done && srv_done)
            break;
        if (!bus_wait_more(&bus, got_pkt))
            break;
    }
    if (!TEST_true(cli_done && srv_done))
        goto end;

    /*
     * Wait for all post-handshake 1-RTT packets (NewSessionTicket) sent by
     * the server to arrive on the client before snapshotting the session.
     */
    for (step = 0; step < QUIC_MAX_STEPS; step++) {
        uint8_t pkt[QUIC_MAX_DATAGRAM];
        size_t pkt_len = 0;
        int slot = 0, got_pkt = 0;
        SSL_SESSION *cur_sess;
        uint64_t srv_app_tx = srv.wsec[ssl_encryption_application].pn;
        uint64_t cli_app_rx;

        while (bus_recv_packet(&bus, 0, 0, pkt, &pkt_len, &slot)) {
            got_pkt = 1;
            if (!TEST_true(node_process_packet(&cli, pkt, pkt_len)))
                goto end;
        }
        if (!TEST_true(SSL_process_quic_post_handshake(cli.ssl)))
            goto end;

        cur_sess = SSL_get0_session(cli.ssl);
        cli_app_rx = cli.rx_pkts[ssl_encryption_application];
        if (srv_app_tx > 0 && cli_app_rx >= srv_app_tx
                && cur_sess != NULL
                && SSL_SESSION_has_ticket(cur_sess)
                && SSL_SESSION_get_max_early_data(cur_sess) == 0xffffffffu)
            break;
        if (!bus_wait_more(&bus, got_pkt))
            break;
    }
    saved_sess = SSL_get1_session(cli.ssl);
    if (!TEST_ptr(saved_sess)
            || !TEST_true(SSL_SESSION_has_ticket(saved_sess))
            || !TEST_uint_eq(SSL_SESSION_get_max_early_data(saved_sess),
                             0xffffffffu))
        goto end;

    SSL_set_quiet_shutdown(cli.ssl, 1);
    SSL_set_quiet_shutdown(srv.ssl, 1);
    SSL_shutdown(cli.ssl);
    SSL_shutdown(srv.ssl);
    SSL_free(cli.ssl);
    SSL_free(srv.ssl);
    memset(&cli, 0, sizeof(cli));
    memset(&srv, 0, sizeof(srv));
    srv_created = cli_done = srv_done = 0;

    /* Use fresh transport sockets for the resumed 0-RTT connection */
    bus_cleanup(&bus);
    if (!TEST_true(bus_init(&bus, idx == 1, &skipped)))
        goto end;
    if (skipped) {
        testresult = TEST_skip("UDP loopback sockets unavailable");
        goto end;
    }

    /* Connection 2: Resumed h3-29 0-RTT connection (0xffa5 + 0-RTT STREAM) */
    if (!TEST_true(init_client_node(&cli, cctx, &bus, 0, QUIC_VER_DRAFT29, 1,
                                    saved_sess)))
        goto end;

    if (!TEST_int_eq(SSL_connect(cli.ssl), -1)
            || !TEST_int_eq(SSL_quic_write_level(cli.ssl),
                            ssl_encryption_early_data)
            || !TEST_true(node_send_stream_data(&cli,
                                                ssl_encryption_early_data, 0,
                                                (const uint8_t *)early_req,
                                                strlen(early_req))))
        goto end;

    for (step = 0; step < QUIC_MAX_STEPS; step++) {
        uint8_t pkt[QUIC_MAX_DATAGRAM];
        size_t pkt_len = 0;
        int slot = 0, got_pkt = 0;

        while (bus_recv_packet(&bus, 1, 0, pkt, &pkt_len, &slot)) {
            got_pkt = 1;
            if (!srv_created) {
                if (!TEST_true(accept_gateway_server_node(&srv, sctx, &bus, 0,
                                                          pkt, pkt_len, 1)))
                    goto end;
                srv_created = 1;
            }
            if (!srv_done) {
                /* Process ClientHello first so server sets 0-RTT read key */
                if (!TEST_true(node_process_packet(&srv, pkt, pkt_len)))
                    goto end;
                r = SSL_accept(srv.ssl);
                if (r == 1)
                    srv_done = 1;
                else if (SSL_get_error(srv.ssl, r) != SSL_ERROR_WANT_READ)
                    goto end;
            } else {
                if (!TEST_true(node_process_packet(&srv, pkt, pkt_len)))
                    goto end;
            }
        }
        while (bus_recv_packet(&bus, 0, 0, pkt, &pkt_len, &slot)) {
            got_pkt = 1;
            if (!TEST_true(node_process_packet(&cli, pkt, pkt_len)))
                goto end;
            if (!cli_done) {
                r = SSL_do_handshake(cli.ssl);
                if (r == 1)
                    cli_done = 1;
                else if (SSL_get_error(cli.ssl, r) != SSL_ERROR_WANT_READ)
                    goto end;
            }
        }
        if (cli_done && srv_done && srv.got_0rtt_app)
            break;
        if (!bus_wait_more(&bus, got_pkt))
            break;
    }

    if (!TEST_true(cli_done && srv_done)
            || !TEST_int_eq(SSL_session_reused(cli.ssl), 1)
            || !TEST_int_eq(SSL_get_early_data_status(srv.ssl),
                            SSL_EARLY_DATA_ACCEPTED)
            || !TEST_int_eq(srv.got_0rtt_app, 1)
            || !TEST_mem_eq(srv.app_rx, srv.app_rx_len,
                            early_req, strlen(early_req)))
        goto end;

    testresult = 1;
end:
    SSL_SESSION_free(saved_sess);
    SSL_free(cli.ssl);
    SSL_free(srv.ssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    bus_cleanup(&bus);
    return testresult;
}

/*
 * Integration Scenario 3 (idx 0..1):
 * Cross-version codepoint mismatch defense over real QUIC Initial packets:
 *   0: QUIC draft-29 packet (0xff00001d) carrying RFC 9000 ext 0x0039
 *   1: QUIC v1 packet (0x00000001) carrying draft-29 ext 0xffa5
 * Gateway MUST reject the handshake and transmit CONNECTION_CLOSE (0x016d).
 */
static int test_cross_version_mismatch_defense(int idx)
{
    int testresult = 0, skipped = 0;
    struct quic_dgram_bus bus;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    struct quic_node cli, srv;
    uint32_t pkt_ver = (idx == 0) ? QUIC_VER_DRAFT29 : QUIC_VER_V1;
    int mismatched_legacy_ext = (idx == 0) ? 0 : 1;
    uint8_t pkt[QUIC_MAX_DATAGRAM];
    size_t pkt_len = 0;
    int slot = 0, r;

    memset(&cli, 0, sizeof(cli));
    memset(&srv, 0, sizeof(srv));
    if (!TEST_true(bus_init(&bus, 0, &skipped)))
        return 0;

    sctx = create_gateway_server_ctx();
    cctx = create_sdk_client_ctx();
    if (!TEST_ptr(sctx) || !TEST_ptr(cctx))
        goto end;

    if (!TEST_true(init_client_node(&cli, cctx, &bus, 0,
                                    pkt_ver, mismatched_legacy_ext, NULL)))
        goto end;

    r = SSL_do_handshake(cli.ssl);
    if (!TEST_int_le(r, 0)
            || !TEST_int_eq(SSL_get_error(cli.ssl, r), SSL_ERROR_WANT_READ))
        goto end;

    while (bus_recv_packet(&bus, 1, 0, pkt, &pkt_len, &slot)) {
        if (srv.ssl == NULL
                && !TEST_true(accept_gateway_server_node(&srv, sctx, &bus, 0,
                                                         pkt, pkt_len, 0)))
            goto end;
        if (!TEST_true(node_process_packet(&srv, pkt, pkt_len)))
            goto end;
    }

    /* Gateway handshake MUST fail with missing_extension (109 -> 0x016d) */
    if (!TEST_int_le(SSL_do_handshake(srv.ssl), 0)
            || !TEST_int_eq(srv.alert_sent, 1)
            || !TEST_int_eq(srv.last_alert, SSL_AD_MISSING_EXTENSION))
        goto end;

    while (bus_recv_packet(&bus, 0, 0, pkt, &pkt_len, &slot)) {
        if (!TEST_true(node_process_packet(&cli, pkt, pkt_len)))
            goto end;
    }

    if (!TEST_int_eq(cli.got_conn_close, 1)
            || !TEST_uint64_t_eq(cli.conn_close_err,
                                 (uint64_t)0x0100 + SSL_AD_MISSING_EXTENSION))
        goto end;

    ERR_clear_error();
    testresult = 1;
end:
    SSL_free(cli.ssl);
    SSL_free(srv.ssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    bus_cleanup(&bus);
    return testresult;
}

#else

static int test_skipped(void)
{
    return TEST_skip("TLSv1.3 is not available in this build");
}

#endif /* OSSL_NO_USABLE_TLS1_3 */

int setup_tests(void)
{
    if (!test_skip_common_options()) {
        TEST_error("Error parsing test options\n");
        return 0;
    }

    if (!test_arg_libctx(&libctx, &defctxnull, &thisprov, 0,
                         "provider config certsdir\n"))
        return 0;

    if (!TEST_ptr(certsdir = test_get_argument(2)))
        return 0;

    cert = test_mk_file_path(certsdir, "servercert.pem");
    if (cert == NULL)
        return 0;

    privkey = test_mk_file_path(certsdir, "serverkey.pem");
    if (privkey == NULL) {
        OPENSSL_free(cert);
        cert = NULL;
        return 0;
    }

#ifndef OSSL_NO_USABLE_TLS1_3
    ADD_ALL_TESTS(test_dual_stack_concurrent_gateway, 2);
    ADD_ALL_TESTS(test_h3_29_0rtt_resumption_flow, 2);
    ADD_ALL_TESTS(test_cross_version_mismatch_defense, 2);
#else
    ADD_TEST(test_skipped);
#endif
    return 1;
}

void cleanup_tests(void)
{
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
    OSSL_PROVIDER_unload(thisprov);
    OSSL_PROVIDER_unload(defctxnull);
    OSSL_LIB_CTX_free(libctx);
}
