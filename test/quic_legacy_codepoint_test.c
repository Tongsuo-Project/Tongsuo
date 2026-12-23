/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

#include <string.h>
#include <openssl/opensslconf.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include "helpers/ssltestlib.h"
#include "testutil.h"
#include "internal/nelem.h"
#include "internal/ssl_unwrap.h"
#include "internal/quic_tls.h"
#include "../ssl/ssl_local.h"

#undef OSSL_NO_USABLE_TLS1_3
#if defined(OPENSSL_NO_TLS1_3) \
    || (defined(OPENSSL_NO_EC) && defined(OPENSSL_NO_DH))
# define OSSL_NO_USABLE_TLS1_3
#endif

static char *certsdir = NULL;
static char *cert = NULL;
static char *privkey = NULL;

#ifndef OSSL_NO_USABLE_TLS1_3

# define WIRE_MUTATE_NONE                  0
# define WIRE_MUTATE_STRIP_CH_TP           1
# define WIRE_MUTATE_STRIP_EE_TP           2
# define WIRE_MUTATE_REWRITE_EE_FFA5_TO_39 3

struct wire_endpoint_ctx {
    SSL *peer;
    unsigned char rsecret[OSSL_ENCRYPTION_LEVEL_NUM][64];
    size_t rsecret_len[OSSL_ENCRYPTION_LEVEL_NUM];
    unsigned char wsecret[OSSL_ENCRYPTION_LEVEL_NUM][64];
    size_t wsecret_len[OSSL_ENCRYPTION_LEVEL_NUM];
    int saw_ch;
    int ch_has_0x39;
    int ch_has_0xffa5;
    int saw_ee;
    int ee_has_0x39;
    int ee_has_0xffa5;
    int alert_sent;
    uint8_t last_alert;
    int mutate_mode;
};

struct ossl_dispatch_endpoint_ctx {
    struct ossl_dispatch_endpoint_ctx *peer;
    unsigned char *buf;
    size_t buf_len;
    size_t buf_cap;
    size_t read_off;
    unsigned char peer_params[64];
    size_t peer_params_len;
    int saw_ext_0x39;
    int saw_ext_0xffa5;
    int alert_sent;
    unsigned char last_alert;
};

static const unsigned char alpn_h3_29[] = { 5, 'h', '3', '-', '2', '9' };
static const unsigned char alpn_h3[] = { 2, 'h', '3' };

static int select_alpn_cb(SSL *ssl, const unsigned char **out,
                          unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg)
{
    const unsigned char *expected = (const unsigned char *)arg;
    unsigned int expected_len;

    (void)ssl;
    if (expected == NULL) {
        /* Accept first protocol offered by client */
        if (inlen < 2 || (unsigned int)(1 + in[0]) > inlen)
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        *out = in + 1;
        *outlen = in[0];
        return SSL_TLSEXT_ERR_OK;
    }

    expected_len = expected[0];
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              expected, 1 + expected_len,
                              in, inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;

    return SSL_TLSEXT_ERR_OK;
}

static unsigned int read_u16_be(const uint8_t *p)
{
    return ((unsigned int)p[0] << 8) | (unsigned int)p[1];
}

static size_t read_u24_be(const uint8_t *p)
{
    return ((size_t)p[0] << 16) | ((size_t)p[1] << 8) | (size_t)p[2];
}

/*
 * Inspect raw TLS 1.3 handshake messages (ClientHello / EncryptedExtensions)
 * emitted via QUIC crypto stream to verify exact extension codepoints on wire.
 */
static int inspect_handshake_extensions(const uint8_t *data, size_t len,
                                        struct wire_endpoint_ctx *ctx)
{
    size_t off = 0;
    unsigned int ext_v1 = TLSEXT_TYPE_quic_transport_parameters;
    unsigned int ext_draft = TLSEXT_TYPE_quic_transport_parameters_draft;

    while (off + 4 <= len) {
        uint8_t msg_type = data[off];
        size_t msg_len = read_u24_be(data + off + 1);
        const uint8_t *body;
        size_t p = 0;
        size_t exts_len;

        if (off + 4 + msg_len > len)
            break;

        body = data + off + 4;
        if (msg_type == SSL3_MT_CLIENT_HELLO) {
            size_t sid_len, cs_len, comp_len;

            ctx->saw_ch = 1;
            /* legacy_version (2) + random (32) */
            if (msg_len < 34 + 1)
                return 0;
            p = 34;
            sid_len = body[p++];
            if (p + sid_len + 2 > msg_len)
                return 0;
            p += sid_len;
            cs_len = read_u16_be(body + p);
            p += 2;
            if (p + cs_len + 1 > msg_len)
                return 0;
            p += cs_len;
            comp_len = body[p++];
            if (p + comp_len + 2 > msg_len)
                return 0;
            p += comp_len;
            exts_len = read_u16_be(body + p);
            p += 2;
            if (p + exts_len != msg_len)
                return 0;

            while (p + 4 <= msg_len) {
                unsigned int ext_type = read_u16_be(body + p);
                size_t ext_len = read_u16_be(body + p + 2);

                p += 4;
                if (p + ext_len > msg_len)
                    return 0;
                if (ext_type == ext_v1)
                    ctx->ch_has_0x39 = 1;
                else if (ext_type == ext_draft)
                    ctx->ch_has_0xffa5 = 1;
                p += ext_len;
            }
        } else if (msg_type == SSL3_MT_ENCRYPTED_EXTENSIONS) {
            ctx->saw_ee = 1;
            if (msg_len < 2)
                return 0;
            exts_len = read_u16_be(body);
            p = 2;
            if (p + exts_len != msg_len)
                return 0;

            while (p + 4 <= msg_len) {
                unsigned int ext_type = read_u16_be(body + p);
                size_t ext_len = read_u16_be(body + p + 2);

                p += 4;
                if (p + ext_len > msg_len)
                    return 0;
                if (ext_type == ext_v1)
                    ctx->ee_has_0x39 = 1;
                else if (ext_type == ext_draft)
                    ctx->ee_has_0xffa5 = 1;
                p += ext_len;
            }
        }

        off += 4 + msg_len;
    }

    return 1;
}

/*
 * Mutate a single ClientHello or EncryptedExtensions handshake message to
 * either strip QUIC transport parameters or rewrite 0xffa5 -> 0x0039.
 */
static int mutate_handshake_flight(const uint8_t *in, size_t in_len,
                                   int mutate_mode,
                                   uint8_t **out_buf, size_t *out_len)
{
    uint8_t *buf;
    size_t off = 0;
    unsigned int ext_v1 = TLSEXT_TYPE_quic_transport_parameters;
    unsigned int ext_draft = TLSEXT_TYPE_quic_transport_parameters_draft;

    buf = OPENSSL_memdup(in, in_len);
    if (buf == NULL)
        return 0;

    while (off + 4 <= in_len) {
        uint8_t msg_type = buf[off];
        size_t msg_len = read_u24_be(buf + off + 1);
        size_t exts_hdr_pos = 0;
        int target_msg = 0;

        if (off + 4 + msg_len > in_len)
            break;

        if (msg_type == SSL3_MT_CLIENT_HELLO
                && mutate_mode == WIRE_MUTATE_STRIP_CH_TP) {
            size_t p = off + 4 + 34;
            size_t sid_len, cs_len, comp_len;

            sid_len = buf[p++];
            p += sid_len;
            cs_len = read_u16_be(buf + p);
            p += 2 + cs_len;
            comp_len = buf[p++];
            p += comp_len;
            exts_hdr_pos = p;
            target_msg = 1;
        } else if (msg_type == SSL3_MT_ENCRYPTED_EXTENSIONS
                   && (mutate_mode == WIRE_MUTATE_STRIP_EE_TP
                       || mutate_mode == WIRE_MUTATE_REWRITE_EE_FFA5_TO_39)) {
            exts_hdr_pos = off + 4;
            target_msg = 1;
        }

        if (target_msg) {
            size_t exts_len = read_u16_be(buf + exts_hdr_pos);
            size_t p = exts_hdr_pos + 2;
            size_t exts_end = p + exts_len;

            while (p + 4 <= exts_end) {
                unsigned int ext_type = read_u16_be(buf + p);
                size_t ext_len = read_u16_be(buf + p + 2);
                size_t total_ext = 4 + ext_len;

                if (ext_type == ext_draft || ext_type == ext_v1) {
                    if (mutate_mode == WIRE_MUTATE_REWRITE_EE_FFA5_TO_39) {
                        buf[p] = (uint8_t)((ext_v1 >> 8) & 0xff);
                        buf[p + 1] = (uint8_t)(ext_v1 & 0xff);
                        *out_buf = buf;
                        *out_len = in_len;
                        return 1;
                    } else {
                        size_t new_exts_len = exts_len - total_ext;
                        size_t new_msg_len = msg_len - total_ext;

                        memmove(buf + p, buf + p + total_ext,
                                in_len - (p + total_ext));
                        buf[exts_hdr_pos] =
                            (uint8_t)((new_exts_len >> 8) & 0xff);
                        buf[exts_hdr_pos + 1] = (uint8_t)(new_exts_len & 0xff);
                        buf[off + 1] = (uint8_t)((new_msg_len >> 16) & 0xff);
                        buf[off + 2] = (uint8_t)((new_msg_len >> 8) & 0xff);
                        buf[off + 3] = (uint8_t)(new_msg_len & 0xff);
                        *out_buf = buf;
                        *out_len = in_len - total_ext;
                        return 1;
                    }
                }
                p += total_ext;
            }
        }

        off += 4 + msg_len;
    }

    *out_buf = buf;
    *out_len = in_len;
    return 1;
}

static int unit_set_read_secret(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                const SSL_CIPHER *cipher,
                                const uint8_t *secret, size_t secret_len)
{
    struct wire_endpoint_ctx *ctx =
        (struct wire_endpoint_ctx *)SSL_get_app_data(ssl);

    (void)cipher;
    if (!TEST_ptr(ctx)
            || !TEST_int_lt((int)level, OSSL_ENCRYPTION_LEVEL_NUM)
            || !TEST_size_t_le(secret_len, sizeof(ctx->rsecret[0])))
        return 0;

    memcpy(ctx->rsecret[level], secret, secret_len);
    ctx->rsecret_len[level] = secret_len;
    return 1;
}

static int unit_set_write_secret(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                 const SSL_CIPHER *cipher,
                                 const uint8_t *secret, size_t secret_len)
{
    struct wire_endpoint_ctx *ctx =
        (struct wire_endpoint_ctx *)SSL_get_app_data(ssl);

    (void)cipher;
    if (!TEST_ptr(ctx)
            || !TEST_int_lt((int)level, OSSL_ENCRYPTION_LEVEL_NUM)
            || !TEST_size_t_le(secret_len, sizeof(ctx->wsecret[0])))
        return 0;

    memcpy(ctx->wsecret[level], secret, secret_len);
    ctx->wsecret_len[level] = secret_len;
    return 1;
}

static int unit_add_handshake_data(SSL *ssl, OSSL_ENCRYPTION_LEVEL level,
                                   const uint8_t *data, size_t len)
{
    struct wire_endpoint_ctx *ctx =
        (struct wire_endpoint_ctx *)SSL_get_app_data(ssl);
    uint8_t *mut_buf = NULL;
    size_t mut_len = 0;
    int ok;

    if (!TEST_ptr(ctx) || !TEST_ptr(ctx->peer))
        return 0;

    if (!TEST_true(inspect_handshake_extensions(data, len, ctx)))
        return 0;

    if (ctx->mutate_mode != WIRE_MUTATE_NONE) {
        if (!TEST_true(mutate_handshake_flight(data, len, ctx->mutate_mode,
                                               &mut_buf, &mut_len)))
            return 0;
        ok = SSL_provide_quic_data(ctx->peer, level, mut_buf, mut_len);
        OPENSSL_free(mut_buf);
        return TEST_true(ok);
    }

    return TEST_true(SSL_provide_quic_data(ctx->peer, level, data, len));
}

static int unit_flush_flight(SSL *ssl)
{
    (void)ssl;
    return 1;
}

static int unit_send_alert(SSL *ssl, OSSL_ENCRYPTION_LEVEL level, uint8_t alert)
{
    struct wire_endpoint_ctx *ctx =
        (struct wire_endpoint_ctx *)SSL_get_app_data(ssl);

    (void)level;
    if (ctx != NULL && alert != SSL_AD_CLOSE_NOTIFY) {
        ctx->alert_sent = 1;
        ctx->last_alert = alert;
    }
    return 1;
}

static const SSL_QUIC_METHOD unit_quic_method = {
    unit_set_read_secret,
    unit_set_write_secret,
    unit_add_handshake_data,
    unit_flush_flight,
    unit_send_alert
};

/* Drive non-blocking QUIC TLS handshake between client and server */
static int drive_quic_handshake(SSL *serverssl, SSL *clientssl)
{
    int retc = -1, rets = -1;
    int round;

    for (round = 0; round < 32 && (retc <= 0 || rets <= 0); round++) {
        if (retc <= 0) {
            retc = SSL_connect(clientssl);
            if (retc <= 0
                    && SSL_get_error(clientssl, retc) != SSL_ERROR_WANT_READ)
                return 0;
        }
        if (rets <= 0) {
            rets = SSL_accept(serverssl);
            if (rets <= 0
                    && SSL_get_error(serverssl, rets) != SSL_ERROR_WANT_READ)
                return 0;
        }
    }

    return (retc == 1 && rets == 1);
}

/*
 * Test 1: Macro definitions, NULL safety, internal QUIC_TLS flag transitions,
 * and SSL_clear() behavior.
 */
static int test_macro_and_internal_state(void)
{
    int testresult = 0;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc = NULL;
    const unsigned char params[] = { 0x01, 0x02, 0x04, 0x80 };

    if (!TEST_int_eq(TLSEXT_TYPE_quic_transport_parameters_draft, 0xffa5)
            || !TEST_int_eq(TLSEXT_TYPE_quic_transport_parameters, 57))
        return 0;

    /* NULL safety checks */
    SSL_set_quic_use_legacy_codepoint(NULL, 1);
    ossl_quic_tls_set_use_legacy_codepoint(NULL, 1);
    ossl_quic_tls_clear_peer_transport_params(NULL);
    if (!TEST_int_eq(ossl_quic_tls_is_using_legacy_codepoint(NULL), 0)
            || !TEST_int_eq(ossl_quic_tls_got_peer_transport_params(NULL), 0))
        return 0;

    ctx = SSL_CTX_new(TLS_method());
    if (!TEST_ptr(ctx))
        goto end;

    ssl = SSL_new(ctx);
    if (!TEST_ptr(ssl))
        goto end;

    sc = SSL_CONNECTION_FROM_SSL(ssl);
    if (!TEST_ptr(sc)
            || !TEST_int_eq(sc->quic_use_legacy_codepoint, 0))
        goto end;

    /* Set before SSL_set_quic_method */
    SSL_set_quic_use_legacy_codepoint(ssl, 1);
    if (!TEST_int_eq(sc->quic_use_legacy_codepoint, 1)
            || !TEST_true(SSL_set_quic_transport_params(ssl, params,
                                                        sizeof(params)))
            || !TEST_true(SSL_set_quic_method(ssl, &unit_quic_method))
            || !TEST_ptr(sc->qtls)
            || !TEST_int_eq(ossl_quic_tls_is_using_legacy_codepoint(sc->qtls),
                            1))
        goto end;

    /* Toggle 1 -> 0 -> non-one nonzero value (e.g. 42 -> 1) */
    SSL_set_quic_use_legacy_codepoint(ssl, 0);
    if (!TEST_int_eq(sc->quic_use_legacy_codepoint, 0)
            || !TEST_int_eq(ossl_quic_tls_is_using_legacy_codepoint(sc->qtls),
                            0))
        goto end;

    SSL_set_quic_use_legacy_codepoint(ssl, 42);
    if (!TEST_int_eq(sc->quic_use_legacy_codepoint, 1)
            || !TEST_int_eq(ossl_quic_tls_is_using_legacy_codepoint(sc->qtls),
                            1))
        goto end;

    if (!TEST_true(SSL_clear(ssl))
            || !TEST_int_eq(ossl_quic_tls_got_peer_transport_params(sc->qtls),
                            0))
        goto end;

    testresult = 1;
end:
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return testresult;
}

/* Callbacks for OpenSSL 3.5 OSSL_DISPATCH QUIC-TLS test */
static int disp_crypto_send_cb(SSL *s, const unsigned char *buf, size_t buf_len,
                               size_t *consumed, void *arg)
{
    struct ossl_dispatch_endpoint_ctx *ctx = arg;
    struct ossl_dispatch_endpoint_ctx *peer = ctx->peer;
    struct wire_endpoint_ctx wire_probe;

    (void)s;
    memset(&wire_probe, 0, sizeof(wire_probe));
    if (!inspect_handshake_extensions(buf, buf_len, &wire_probe))
        return 0;
    if (wire_probe.ch_has_0x39 || wire_probe.ee_has_0x39)
        ctx->saw_ext_0x39 = 1;
    if (wire_probe.ch_has_0xffa5 || wire_probe.ee_has_0xffa5)
        ctx->saw_ext_0xffa5 = 1;

    if (peer->buf_len + buf_len > peer->buf_cap) {
        size_t base_cap = peer->buf_cap == 0 ? 4096 : peer->buf_cap * 2;
        size_t new_cap = base_cap + buf_len;
        unsigned char *nb = OPENSSL_realloc(peer->buf, new_cap);

        if (nb == NULL)
            return 0;
        peer->buf = nb;
        peer->buf_cap = new_cap;
    }
    memcpy(peer->buf + peer->buf_len, buf, buf_len);
    peer->buf_len += buf_len;
    *consumed = buf_len;
    return 1;
}

static int disp_crypto_recv_rcd_cb(SSL *s, const unsigned char **buf,
                                   size_t *bytes_read, void *arg)
{
    struct ossl_dispatch_endpoint_ctx *ctx = arg;
    size_t avail;

    (void)s;
    avail = ctx->buf_len - ctx->read_off;
    if (avail >= 4) {
        const unsigned char *p = ctx->buf + ctx->read_off;
        size_t msg_len = 4 + (((size_t)p[1] << 16)
                              | ((size_t)p[2] << 8)
                              | (size_t)p[3]);

        if (avail >= msg_len) {
            *buf = p;
            *bytes_read = msg_len;
            return 1;
        }
    }
    *bytes_read = 0;
    return 1;
}

static int disp_crypto_release_rcd_cb(SSL *s, size_t bytes_read, void *arg)
{
    struct ossl_dispatch_endpoint_ctx *ctx = arg;

    (void)s;
    ctx->read_off += bytes_read;
    if (ctx->read_off >= ctx->buf_len) {
        ctx->read_off = 0;
        ctx->buf_len = 0;
    }
    return 1;
}

static int disp_yield_secret_cb(SSL *s, uint32_t prot_level, int direction,
                                const unsigned char *secret, size_t secret_len,
                                void *arg)
{
    (void)s;
    (void)prot_level;
    (void)direction;
    (void)secret;
    (void)secret_len;
    (void)arg;
    return 1;
}

static int disp_got_tp_cb(SSL *s, const unsigned char *params,
                          size_t params_len, void *arg)
{
    struct ossl_dispatch_endpoint_ctx *ctx = arg;

    (void)s;
    if (params_len > sizeof(ctx->peer_params))
        return 0;
    memcpy(ctx->peer_params, params, params_len);
    ctx->peer_params_len = params_len;
    return 1;
}

static int disp_alert_cb(SSL *s, unsigned char alert_code, void *arg)
{
    struct ossl_dispatch_endpoint_ctx *ctx = arg;

    (void)s;
    ctx->alert_sent = 1;
    ctx->last_alert = alert_code;
    return 1;
}

/*
 * Test 2 (idx 0..5): Call-order independence & wire-level codepoint check.
 *   0: Default (use_legacy not called) -> wire carries 0x0039, not 0xffa5
 *   1: SSL_set_quic_method -> SSL_set_quic_use_legacy_codepoint(1) -> params
 *   2: SSL_set_quic_use_legacy_codepoint(1) -> params -> SSL_set_quic_method
 *   3: SSL_set_quic_method -> params -> SSL_set_quic_use_legacy_codepoint(1)
 *   4: Toggle SSL_set_quic_use_legacy_codepoint(1) then (0) -> wire is 0x0039
 *   5: OpenSSL 3.5 SSL_set_quic_tls_cbs + SSL_set_quic_use_legacy_codepoint(1)
 */
static int test_legacy_codepoint_call_orders(int idx)
{
    int testresult = 0;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    struct wire_endpoint_ctx sctx_wire, cctx_wire;
    struct ossl_dispatch_endpoint_ctx sdisp, cdisp;
    const unsigned char cparams[] = { 0x04, 0x04, 0x80, 0x04, 0x00, 0x00 };
    const unsigned char sparams[] = {
        0x01, 0x02, 0x67, 0x10, 0x04, 0x02, 0x41, 0x00
    };
    const uint8_t *peer_tp = NULL;
    size_t peer_tp_len = 0;
    int expect_legacy = (idx == 1 || idx == 2 || idx == 3 || idx == 5);
    const unsigned char *alpn;
    unsigned int alpn_len;

    memset(&sctx_wire, 0, sizeof(sctx_wire));
    memset(&cctx_wire, 0, sizeof(cctx_wire));
    memset(&sdisp, 0, sizeof(sdisp));
    memset(&cdisp, 0, sizeof(cdisp));

    if (!TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(),
                                       TLS_client_method(), TLS1_3_VERSION, 0,
                                       &sctx, &cctx, cert, privkey)))
        goto end;

    alpn = expect_legacy ? alpn_h3_29 : alpn_h3;
    alpn_len = expect_legacy ? sizeof(alpn_h3_29) : sizeof(alpn_h3);
    SSL_CTX_set_alpn_select_cb(sctx, select_alpn_cb, (void *)alpn);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, NULL)))
        goto end;

    SSL_set_bio(serverssl, NULL, NULL);
    SSL_set_bio(clientssl, NULL, NULL);

    if (SSL_set_alpn_protos(clientssl, alpn, alpn_len) != 0)
        goto end;

    if (idx == 5) {
        const OSSL_DISPATCH qtdis[] = {
            { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND,
              (void (*)(void))disp_crypto_send_cb },
            { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD,
              (void (*)(void))disp_crypto_recv_rcd_cb },
            { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD,
              (void (*)(void))disp_crypto_release_rcd_cb },
            { OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET,
              (void (*)(void))disp_yield_secret_cb },
            { OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS,
              (void (*)(void))disp_got_tp_cb },
            { OSSL_FUNC_SSL_QUIC_TLS_ALERT,
              (void (*)(void))disp_alert_cb },
            { 0, NULL }
        };

        sdisp.peer = &cdisp;
        cdisp.peer = &sdisp;

        /* Client sets legacy before cbs; Server sets legacy after cbs */
        SSL_set_quic_use_legacy_codepoint(clientssl, 1);
        if (!TEST_true(SSL_set_quic_tls_cbs(clientssl, qtdis, &cdisp))
                || !TEST_true(SSL_set_quic_tls_cbs(serverssl, qtdis, &sdisp)))
            goto end;
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);

        if (!TEST_true(SSL_set_quic_tls_transport_params(clientssl, cparams,
                                                         sizeof(cparams)))
            || !TEST_true(SSL_set_quic_tls_transport_params(serverssl, sparams,
                                                            sizeof(sparams)))
            || !TEST_true(drive_quic_handshake(serverssl, clientssl)))
            goto end;

        if (!TEST_int_eq(cdisp.saw_ext_0xffa5, 1)
                || !TEST_int_eq(cdisp.saw_ext_0x39, 0)
                || !TEST_int_eq(sdisp.saw_ext_0xffa5, 1)
                || !TEST_int_eq(sdisp.saw_ext_0x39, 0)
                || !TEST_mem_eq(sdisp.peer_params, sdisp.peer_params_len,
                                cparams, sizeof(cparams))
                || !TEST_mem_eq(cdisp.peer_params, cdisp.peer_params_len,
                                sparams, sizeof(sparams)))
            goto end;

        testresult = 1;
        goto end;
    }

    sctx_wire.peer = clientssl;
    cctx_wire.peer = serverssl;
    if (!TEST_true(SSL_set_app_data(serverssl, &sctx_wire))
            || !TEST_true(SSL_set_app_data(clientssl, &cctx_wire)))
        goto end;

    switch (idx) {
    case 0:
        if (!TEST_true(SSL_set_quic_method(clientssl, &unit_quic_method))
                || !TEST_true(SSL_set_quic_method(serverssl,
                                                  &unit_quic_method))
                || !TEST_true(SSL_set_quic_transport_params(clientssl, cparams,
                                                            sizeof(cparams)))
                || !TEST_true(SSL_set_quic_transport_params(serverssl, sparams,
                                                            sizeof(sparams))))
            goto end;
        break;
    case 1:
        if (!TEST_true(SSL_set_quic_method(clientssl, &unit_quic_method))
                || !TEST_true(SSL_set_quic_method(serverssl,
                                                  &unit_quic_method)))
            goto end;
        SSL_set_quic_use_legacy_codepoint(clientssl, 1);
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);
        if (!TEST_true(SSL_set_quic_transport_params(clientssl, cparams,
                                                     sizeof(cparams)))
                || !TEST_true(SSL_set_quic_transport_params(serverssl, sparams,
                                                            sizeof(sparams))))
            goto end;
        break;
    case 2:
        SSL_set_quic_use_legacy_codepoint(clientssl, 1);
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);
        if (!TEST_true(SSL_set_quic_transport_params(clientssl, cparams,
                                                     sizeof(cparams)))
                || !TEST_true(SSL_set_quic_transport_params(serverssl, sparams,
                                                            sizeof(sparams)))
                || !TEST_true(SSL_set_quic_method(clientssl,
                                                  &unit_quic_method))
                || !TEST_true(SSL_set_quic_method(serverssl,
                                                  &unit_quic_method)))
            goto end;
        break;
    case 3:
        if (!TEST_true(SSL_set_quic_method(clientssl, &unit_quic_method))
                || !TEST_true(SSL_set_quic_method(serverssl,
                                                  &unit_quic_method))
                || !TEST_true(SSL_set_quic_transport_params(clientssl, cparams,
                                                            sizeof(cparams)))
                || !TEST_true(SSL_set_quic_transport_params(serverssl, sparams,
                                                            sizeof(sparams))))
            goto end;
        SSL_set_quic_use_legacy_codepoint(clientssl, 1);
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);
        break;
    case 4:
        if (!TEST_true(SSL_set_quic_method(clientssl, &unit_quic_method))
                || !TEST_true(SSL_set_quic_method(serverssl,
                                                  &unit_quic_method)))
            goto end;
        SSL_set_quic_use_legacy_codepoint(clientssl, 1);
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);
        SSL_set_quic_use_legacy_codepoint(clientssl, 0);
        SSL_set_quic_use_legacy_codepoint(serverssl, 0);
        if (!TEST_true(SSL_set_quic_transport_params(clientssl, cparams,
                                                     sizeof(cparams)))
                || !TEST_true(SSL_set_quic_transport_params(serverssl, sparams,
                                                            sizeof(sparams))))
            goto end;
        break;
    default:
        goto end;
    }

    if (!TEST_true(drive_quic_handshake(serverssl, clientssl)))
        goto end;

    /* Verify wire extension codepoints in ClientHello & EncryptedExtensions */
    if (!TEST_int_eq(cctx_wire.saw_ch, 1)
            || !TEST_int_eq(sctx_wire.saw_ee, 1)
            || !TEST_int_eq(cctx_wire.ch_has_0xffa5, expect_legacy ? 1 : 0)
            || !TEST_int_eq(cctx_wire.ch_has_0x39, expect_legacy ? 0 : 1)
            || !TEST_int_eq(sctx_wire.ee_has_0xffa5, expect_legacy ? 1 : 0)
            || !TEST_int_eq(sctx_wire.ee_has_0x39, expect_legacy ? 0 : 1))
        goto end;

    SSL_get_peer_quic_transport_params(serverssl, &peer_tp, &peer_tp_len);
    if (!TEST_mem_eq(peer_tp, peer_tp_len, cparams, sizeof(cparams)))
        goto end;

    SSL_get_peer_quic_transport_params(clientssl, &peer_tp, &peer_tp_len);
    if (!TEST_mem_eq(peer_tp, peer_tp_len, sparams, sizeof(sparams)))
        goto end;

    testresult = 1;
end:
    OPENSSL_free(sdisp.buf);
    OPENSSL_free(cdisp.buf);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static const unsigned char dyn_sparams[] = { 0x08, 0x01, 0x10 };

static int dynamic_ch_cb(SSL *s, int *al, void *arg)
{
    const unsigned char *ext_data = NULL;
    size_t ext_len = 0;
    unsigned int draft_ext = TLSEXT_TYPE_quic_transport_parameters_draft;

    (void)al;
    (void)arg;
    /* Dynamically detect 0xffa5 in ClientHello and switch to legacy mode */
    if (SSL_client_hello_get0_ext(s, draft_ext, &ext_data, &ext_len) == 1) {
        SSL_set_quic_use_legacy_codepoint(s, 1);
        if (!SSL_set_quic_transport_params(s, dyn_sparams, sizeof(dyn_sparams)))
            return SSL_CLIENT_HELLO_ERROR;
    }
    return SSL_CLIENT_HELLO_SUCCESS;
}

/*
 * Test 3 (idx 0..1):
 *   0: Generic TLS_method() where SSL_set_quic_method & legacy codepoint are
 *      set BEFORE SSL_set_accept_state / SSL_set_connect_state (Tengine/Nginx).
 *   1: Server dynamically enables legacy codepoint inside client_hello_cb.
 */
static int test_generic_tls_method_and_dynamic_cb(int idx)
{
    int testresult = 0;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    struct wire_endpoint_ctx sctx_wire, cctx_wire;
    const unsigned char cparams[] = { 0x04, 0x02, 0x44, 0x00 };
    const unsigned char sparams[] = { 0x04, 0x02, 0x48, 0x00 };
    const uint8_t *peer_tp = NULL;
    size_t peer_tp_len = 0;

    memset(&sctx_wire, 0, sizeof(sctx_wire));
    memset(&cctx_wire, 0, sizeof(cctx_wire));

    sctx = SSL_CTX_new(TLS_method());
    cctx = SSL_CTX_new(TLS_method());
    if (!TEST_ptr(sctx) || !TEST_ptr(cctx))
        goto end;

    if (!TEST_int_eq(SSL_CTX_use_certificate_file(sctx, cert,
                                                  SSL_FILETYPE_PEM), 1)
            || !TEST_int_eq(SSL_CTX_use_PrivateKey_file(sctx, privkey,
                                                        SSL_FILETYPE_PEM), 1)
            || !TEST_int_eq(SSL_CTX_check_private_key(sctx), 1))
        goto end;

    SSL_CTX_set_alpn_select_cb(sctx, select_alpn_cb, (void *)alpn_h3_29);
    if (idx == 1)
        SSL_CTX_set_client_hello_cb(sctx, dynamic_ch_cb, NULL);

    serverssl = SSL_new(sctx);
    clientssl = SSL_new(cctx);
    if (!TEST_ptr(serverssl) || !TEST_ptr(clientssl))
        goto end;

    /* Set QUIC method BEFORE SSL_set_accept_state / SSL_set_connect_state */
    if (!TEST_true(SSL_set_quic_method(serverssl, &unit_quic_method))
            || !TEST_true(SSL_set_quic_method(clientssl, &unit_quic_method)))
        goto end;

    SSL_set_quic_use_legacy_codepoint(clientssl, 1);
    if (idx == 0) {
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);
        if (!TEST_true(SSL_set_quic_transport_params(serverssl, sparams,
                                                     sizeof(sparams))))
            goto end;
    }

    if (!TEST_true(SSL_set_quic_transport_params(clientssl, cparams,
                                                 sizeof(cparams))))
        goto end;

    SSL_set_accept_state(serverssl);
    SSL_set_connect_state(clientssl);

    if (SSL_set_alpn_protos(clientssl, alpn_h3_29, sizeof(alpn_h3_29)) != 0)
        goto end;

    sctx_wire.peer = clientssl;
    cctx_wire.peer = serverssl;
    if (!TEST_true(SSL_set_app_data(serverssl, &sctx_wire))
            || !TEST_true(SSL_set_app_data(clientssl, &cctx_wire)))
        goto end;

    if (!TEST_true(drive_quic_handshake(serverssl, clientssl)))
        goto end;

    if (!TEST_int_eq(cctx_wire.ch_has_0xffa5, 1)
            || !TEST_int_eq(cctx_wire.ch_has_0x39, 0)
            || !TEST_int_eq(sctx_wire.ee_has_0xffa5, 1)
            || !TEST_int_eq(sctx_wire.ee_has_0x39, 0))
        goto end;

    SSL_get_peer_quic_transport_params(clientssl, &peer_tp, &peer_tp_len);
    if (idx == 0) {
        if (!TEST_mem_eq(peer_tp, peer_tp_len, sparams, sizeof(sparams)))
            goto end;
    } else {
        if (!TEST_mem_eq(peer_tp, peer_tp_len, dyn_sparams,
                         sizeof(dyn_sparams)))
            goto end;
    }

    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

/*
 * Test 4 (idx 0..4): Codepoint mismatch & protocol violation negative tests.
 *   0: Client 0xffa5, Server 0x0039 -> Server SSL_AD_MISSING_EXTENSION
 *   1: Client 0x0039, Server 0xffa5 -> Server SSL_AD_MISSING_EXTENSION
 *   2: Client 0xffa5 stripped on wire -> Server SSL_AD_MISSING_EXTENSION
 *   3: Server 0xffa5 stripped from EE -> Client SSL_AD_MISSING_EXTENSION
 *   4: Server 0xffa5 rewritten to 0x39 -> Client TLS1_AD_UNSUPPORTED_EXTENSION
 */
static int test_codepoint_mismatch_and_faults(int idx)
{
    int testresult = 0;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    struct wire_endpoint_ctx sctx_wire, cctx_wire;
    const unsigned char cparams[] = { 0x01, 0x01, 0x1e };
    const unsigned char sparams[] = { 0x01, 0x01, 0x3c };
    const uint8_t *peer_tp = NULL;
    size_t peer_tp_len = 0;

    memset(&sctx_wire, 0, sizeof(sctx_wire));
    memset(&cctx_wire, 0, sizeof(cctx_wire));

    if (!TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(),
                                       TLS_client_method(), TLS1_3_VERSION, 0,
                                       &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_alpn_select_cb(sctx, select_alpn_cb, NULL);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, NULL)))
        goto end;

    SSL_set_bio(serverssl, NULL, NULL);
    SSL_set_bio(clientssl, NULL, NULL);

    if (SSL_set_alpn_protos(clientssl, alpn_h3_29, sizeof(alpn_h3_29)) != 0)
        goto end;

    if (!TEST_true(SSL_set_quic_method(serverssl, &unit_quic_method))
            || !TEST_true(SSL_set_quic_method(clientssl, &unit_quic_method))
            || !TEST_true(SSL_set_quic_transport_params(clientssl, cparams,
                                                        sizeof(cparams)))
            || !TEST_true(SSL_set_quic_transport_params(serverssl, sparams,
                                                        sizeof(sparams))))
        goto end;

    switch (idx) {
    case 0:
        SSL_set_quic_use_legacy_codepoint(clientssl, 1);
        SSL_set_quic_use_legacy_codepoint(serverssl, 0);
        break;
    case 1:
        SSL_set_quic_use_legacy_codepoint(clientssl, 0);
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);
        break;
    case 2:
        SSL_set_quic_use_legacy_codepoint(clientssl, 1);
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);
        cctx_wire.mutate_mode = WIRE_MUTATE_STRIP_CH_TP;
        break;
    case 3:
        SSL_set_quic_use_legacy_codepoint(clientssl, 1);
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);
        sctx_wire.mutate_mode = WIRE_MUTATE_STRIP_EE_TP;
        break;
    case 4:
        SSL_set_quic_use_legacy_codepoint(clientssl, 1);
        SSL_set_quic_use_legacy_codepoint(serverssl, 1);
        sctx_wire.mutate_mode = WIRE_MUTATE_REWRITE_EE_FFA5_TO_39;
        break;
    default:
        goto end;
    }

    sctx_wire.peer = clientssl;
    cctx_wire.peer = serverssl;
    if (!TEST_true(SSL_set_app_data(serverssl, &sctx_wire))
            || !TEST_true(SSL_set_app_data(clientssl, &cctx_wire)))
        goto end;

    /* Handshake MUST fail */
    if (!TEST_false(drive_quic_handshake(serverssl, clientssl)))
        goto end;

    if (idx <= 2) {
        if (!TEST_int_eq(sctx_wire.alert_sent, 1)
                || !TEST_int_eq(sctx_wire.last_alert, SSL_AD_MISSING_EXTENSION))
            goto end;
        SSL_get_peer_quic_transport_params(serverssl, &peer_tp, &peer_tp_len);
        if (!TEST_ptr_null(peer_tp) || !TEST_size_t_eq(peer_tp_len, 0))
            goto end;
    } else if (idx == 3) {
        if (!TEST_int_eq(cctx_wire.alert_sent, 1)
                || !TEST_int_eq(cctx_wire.last_alert, SSL_AD_MISSING_EXTENSION))
            goto end;
        SSL_get_peer_quic_transport_params(clientssl, &peer_tp, &peer_tp_len);
        if (!TEST_ptr_null(peer_tp) || !TEST_size_t_eq(peer_tp_len, 0))
            goto end;
    } else if (idx == 4) {
        if (!TEST_int_eq(cctx_wire.alert_sent, 1)
                || !TEST_int_eq(cctx_wire.last_alert,
                                TLS1_AD_UNSUPPORTED_EXTENSION))
            goto end;
    }

    ERR_clear_error();
    testresult = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return testresult;
}

static int unit_sni_hit = 0;

static int unit_sni_switch_ctx_cb(SSL *s, int *al, void *arg)
{
    SSL_CTX *alt_ctx = (SSL_CTX *)arg;

    (void)al;
    unit_sni_hit++;
    if (SSL_set_SSL_CTX(s, alt_ctx) == NULL)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    return SSL_TLSEXT_ERR_OK;
}

static int check_h3_29_0rtt_resumed_conn(SSL_CTX *sctx, SSL_CTX *cctx,
                                         SSL_SESSION *sess,
                                         const unsigned char *cparams,
                                         size_t cparams_len,
                                         const unsigned char *sparams,
                                         size_t sparams_len,
                                         const unsigned char *early_ctx,
                                         size_t early_ctx_len)
{
    int ok = 0, lvl;
    SSL *serverssl = NULL, *clientssl = NULL;
    struct wire_endpoint_ctx sctx_wire, cctx_wire;

    memset(&sctx_wire, 0, sizeof(sctx_wire));
    memset(&cctx_wire, 0, sizeof(cctx_wire));

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, NULL))
            || !TEST_true(SSL_set_session(clientssl, sess)))
        goto end;

    SSL_set_bio(serverssl, NULL, NULL);
    SSL_set_bio(clientssl, NULL, NULL);
    if (SSL_set_alpn_protos(clientssl, alpn_h3_29, sizeof(alpn_h3_29)) != 0)
        goto end;

    SSL_set_quic_use_legacy_codepoint(serverssl, 1);
    SSL_set_quic_use_legacy_codepoint(clientssl, 1);

    if (!TEST_true(SSL_set_quic_method(serverssl, &unit_quic_method))
            || !TEST_true(SSL_set_quic_method(clientssl, &unit_quic_method))
            || !TEST_true(SSL_set_quic_transport_params(clientssl, cparams,
                                                        cparams_len))
            || !TEST_true(SSL_set_quic_transport_params(serverssl, sparams,
                                                        sparams_len))
            || !TEST_true(SSL_set_quic_early_data_context(serverssl, early_ctx,
                                                          early_ctx_len)))
        goto end;

    SSL_set_quic_early_data_enabled(clientssl, 1);
    SSL_set_quic_early_data_enabled(serverssl, 1);

    sctx_wire.peer = clientssl;
    cctx_wire.peer = serverssl;
    if (!TEST_true(SSL_set_app_data(serverssl, &sctx_wire))
            || !TEST_true(SSL_set_app_data(clientssl, &cctx_wire)))
        goto end;

    if (!TEST_int_eq(SSL_connect(clientssl), -1)
            || !TEST_int_eq(SSL_accept(serverssl), -1)
            || !TEST_int_eq(SSL_get_early_data_status(serverssl),
                            SSL_EARLY_DATA_ACCEPTED)
            || !TEST_int_eq(SSL_quic_write_level(clientssl),
                            ssl_encryption_early_data)
            || !TEST_true(drive_quic_handshake(serverssl, clientssl))
            || !TEST_int_eq(SSL_session_reused(clientssl), 1))
        goto end;

    /* Verify 0-RTT early_data, handshake, and application secrets match */
    lvl = ssl_encryption_early_data;
    if (!TEST_size_t_gt(cctx_wire.wsecret_len[lvl], 0)
            || !TEST_mem_eq(cctx_wire.wsecret[lvl], cctx_wire.wsecret_len[lvl],
                            sctx_wire.rsecret[lvl], sctx_wire.rsecret_len[lvl]))
        goto end;

    for (lvl = ssl_encryption_handshake;
         lvl <= ssl_encryption_application; lvl++) {
        if (!TEST_mem_eq(sctx_wire.wsecret[lvl], sctx_wire.wsecret_len[lvl],
                         cctx_wire.rsecret[lvl], cctx_wire.rsecret_len[lvl])
                || !TEST_mem_eq(cctx_wire.wsecret[lvl],
                                cctx_wire.wsecret_len[lvl],
                                sctx_wire.rsecret[lvl],
                                sctx_wire.rsecret_len[lvl]))
            goto end;
    }

    if (!TEST_int_eq(cctx_wire.ch_has_0xffa5, 1)
            || !TEST_int_eq(cctx_wire.ch_has_0x39, 0)
            || !TEST_int_eq(sctx_wire.ee_has_0xffa5, 1)
            || !TEST_int_eq(sctx_wire.ee_has_0x39, 0))
        goto end;

    ok = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    return ok;
}

/*
 * Test 5 (idx 0..2): Advanced TLS 1.3 handshake flows with 0xffa5:
 *   0: SNI SSL_set_SSL_CTX switch preserving 0xffa5 custom_ext & flags
 *   1: HelloRetryRequest (HRR) sending 0xffa5 in ClientHello1 & ClientHello2
 *   2: Session resumption + 0-RTT early data with 0xffa5
 */
static int test_h3_29_sni_hrr_and_0rtt(int idx)
{
    int testresult = 0;
    SSL_CTX *sctx = NULL, *sctx2 = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    SSL_SESSION *sess = NULL;
    struct wire_endpoint_ctx sctx_wire, cctx_wire;
    const unsigned char cparams[] = { 0x04, 0x04, 0x80, 0x10, 0x00, 0x00 };
    const unsigned char sparams[] = { 0x04, 0x04, 0x80, 0x20, 0x00, 0x00 };
    const unsigned char early_ctx[] = "h3-29-early-ctx";
    const uint8_t *peer_tp = NULL;
    size_t peer_tp_len = 0;

# ifdef OPENSSL_NO_EC
    if (idx == 1)
        return TEST_skip("EC disabled; skipping EC group HRR test");
# endif

    memset(&sctx_wire, 0, sizeof(sctx_wire));
    memset(&cctx_wire, 0, sizeof(cctx_wire));
    unit_sni_hit = 0;

    if (!TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(),
                                       TLS_client_method(), TLS1_3_VERSION, 0,
                                       &sctx, &cctx, cert, privkey)))
        goto end;

    SSL_CTX_set_alpn_select_cb(sctx, select_alpn_cb, (void *)alpn_h3_29);

    if (idx == 0) {
        if (!TEST_true(create_ssl_ctx_pair(NULL, TLS_server_method(), NULL,
                                           TLS1_3_VERSION, 0,
                                           &sctx2, NULL, cert, privkey)))
            goto end;
        SSL_CTX_set_alpn_select_cb(sctx2, select_alpn_cb, (void *)alpn_h3_29);
        SSL_CTX_set_tlsext_servername_callback(sctx, unit_sni_switch_ctx_cb);
        SSL_CTX_set_tlsext_servername_arg(sctx, sctx2);
    } else if (idx == 2) {
        if (!TEST_true(SSL_CTX_set_max_early_data(sctx, 0xffffffffu))
                || !TEST_true(SSL_CTX_set_max_early_data(cctx, 0xffffffffu)))
            goto end;
    }

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, NULL)))
        goto end;

    SSL_set_bio(serverssl, NULL, NULL);
    SSL_set_bio(clientssl, NULL, NULL);

    if (SSL_set_alpn_protos(clientssl, alpn_h3_29, sizeof(alpn_h3_29)) != 0)
        goto end;

    if (idx == 0) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "quic.tongsuo.net")))
            goto end;
    }
# ifndef OPENSSL_NO_EC
    if (idx == 1) {
        /* Force HRR: client offers P-256 key share first, server wants P-384 */
        if (!TEST_true(SSL_set1_groups_list(clientssl, "P-256:P-384"))
                || !TEST_true(SSL_set1_groups_list(serverssl, "P-384")))
            goto end;
    }
# endif

    if (!TEST_true(SSL_set_quic_method(serverssl, &unit_quic_method))
            || !TEST_true(SSL_set_quic_method(clientssl, &unit_quic_method)))
        goto end;

    SSL_set_quic_use_legacy_codepoint(serverssl, 1);
    SSL_set_quic_use_legacy_codepoint(clientssl, 1);

    if (!TEST_true(SSL_set_quic_transport_params(clientssl, cparams,
                                                 sizeof(cparams)))
            || !TEST_true(SSL_set_quic_transport_params(serverssl, sparams,
                                                        sizeof(sparams))))
        goto end;

    if (idx == 2
            && !TEST_true(SSL_set_quic_early_data_context(serverssl, early_ctx,
                                                          sizeof(early_ctx))))
        goto end;

    sctx_wire.peer = clientssl;
    cctx_wire.peer = serverssl;
    if (!TEST_true(SSL_set_app_data(serverssl, &sctx_wire))
            || !TEST_true(SSL_set_app_data(clientssl, &cctx_wire)))
        goto end;

    if (!TEST_true(drive_quic_handshake(serverssl, clientssl)))
        goto end;

    if (idx == 0 && !TEST_int_eq(unit_sni_hit, 1))
        goto end;

    if (!TEST_int_eq(cctx_wire.ch_has_0xffa5, 1)
            || !TEST_int_eq(cctx_wire.ch_has_0x39, 0)
            || !TEST_int_eq(sctx_wire.ee_has_0xffa5, 1)
            || !TEST_int_eq(sctx_wire.ee_has_0x39, 0))
        goto end;

    SSL_get_peer_quic_transport_params(serverssl, &peer_tp, &peer_tp_len);
    if (!TEST_mem_eq(peer_tp, peer_tp_len, cparams, sizeof(cparams)))
        goto end;
    SSL_get_peer_quic_transport_params(clientssl, &peer_tp, &peer_tp_len);
    if (!TEST_mem_eq(peer_tp, peer_tp_len, sparams, sizeof(sparams)))
        goto end;

    if (idx == 2) {
        if (!TEST_true(SSL_process_quic_post_handshake(clientssl)))
            goto end;
        sess = SSL_get1_session(clientssl);
        if (!TEST_ptr(sess))
            goto end;

        SSL_set_quiet_shutdown(serverssl, 1);
        SSL_set_quiet_shutdown(clientssl, 1);
        SSL_shutdown(clientssl);
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
        SSL_free(clientssl);
        serverssl = clientssl = NULL;

        if (!check_h3_29_0rtt_resumed_conn(sctx, cctx, sess,
                                           cparams, sizeof(cparams),
                                           sparams, sizeof(sparams),
                                           early_ctx, sizeof(early_ctx)))
            goto end;
    }

    testresult = 1;
end:
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx2);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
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

    if (!TEST_ptr(certsdir = test_get_argument(0)))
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
    ADD_TEST(test_macro_and_internal_state);
    ADD_ALL_TESTS(test_legacy_codepoint_call_orders, 6);
    ADD_ALL_TESTS(test_generic_tls_method_and_dynamic_cb, 2);
    ADD_ALL_TESTS(test_codepoint_mismatch_and_faults, 5);
    ADD_ALL_TESTS(test_h3_29_sni_hrr_and_0rtt, 3);
#else
    ADD_TEST(test_skipped);
#endif
    return 1;
}

void cleanup_tests(void)
{
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
}
