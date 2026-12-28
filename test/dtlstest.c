/*
 * Copyright 2016-2020 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the OpenSSL license (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include "ssltestlib.h"
#include "testutil.h"

static char *cert = NULL;
static char *privkey = NULL;
static unsigned int timer_cb_count;

#define NUM_TESTS   2


#define DUMMY_CERT_STATUS_LEN  12

static unsigned char certstatus[] = {
    SSL3_RT_HANDSHAKE, /* Content type */
    0xfe, 0xfd, /* Record version */
    0, 1, /* Epoch */
    0, 0, 0, 0, 0, 0x0f, /* Record sequence number */
    0, DTLS1_HM_HEADER_LENGTH + DUMMY_CERT_STATUS_LEN - 2,
    SSL3_MT_CERTIFICATE_STATUS, /* Cert Status handshake message type */
    0, 0, DUMMY_CERT_STATUS_LEN, /* Message len */
    0, 5, /* Message sequence */
    0, 0, 0, /* Fragment offset */
    0, 0, DUMMY_CERT_STATUS_LEN - 2, /* Fragment len */
    0x80, 0x80, 0x80, 0x80, 0x80,
    0x80, 0x80, 0x80, 0x80, 0x80 /* Dummy data */
};

#define RECORD_SEQUENCE 10

static unsigned int timer_cb(SSL *s, unsigned int timer_us)
{
    ++timer_cb_count;

    if (timer_us == 0)
        return 50000;
    else
        return 2 * timer_us;
}

static int test_dtls_unprocessed(int testidx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl1 = NULL, *clientssl1 = NULL;
    BIO *c_to_s_fbio, *c_to_s_mempacket;
    int testresult = 0;

    timer_cb_count = 0;

    if (!TEST_true(create_ssl_ctx_pair(DTLS_server_method(),
                                       DTLS_client_method(),
                                       DTLS1_VERSION, DTLS_MAX_VERSION,
                                       &sctx, &cctx, cert, privkey)))
        return 0;

    if (!TEST_true(SSL_CTX_set_cipher_list(cctx, "AES128-SHA")))
        goto end;

    c_to_s_fbio = BIO_new(bio_f_tls_dump_filter());
    if (!TEST_ptr(c_to_s_fbio))
        goto end;

    /* BIO is freed by create_ssl_connection on error */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl1, &clientssl1,
                                      NULL, c_to_s_fbio)))
        goto end;

    DTLS_set_timer_cb(clientssl1, timer_cb);

    if (testidx == 1)
        certstatus[RECORD_SEQUENCE] = 0xff;

    /*
     * Inject a dummy record from the next epoch. In test 0, this should never
     * get used because the message sequence number is too big. In test 1 we set
     * the record sequence number to be way off in the future.
     */
    c_to_s_mempacket = SSL_get_wbio(clientssl1);
    c_to_s_mempacket = BIO_next(c_to_s_mempacket);
    mempacket_test_inject(c_to_s_mempacket, (char *)certstatus,
                          sizeof(certstatus), 1, INJECT_PACKET_IGNORE_REC_SEQ);

    /*
     * Create the connection. We use "create_bare_ssl_connection" here so that
     * we can force the connection to not do "SSL_read" once partly connected.
     * We don't want to accidentally read the dummy records we injected because
     * they will fail to decrypt.
     */
    if (!TEST_true(create_bare_ssl_connection(serverssl1, clientssl1,
                                              SSL_ERROR_NONE, 0)))
        goto end;

    if (timer_cb_count == 0) {
        printf("timer_callback was not called.\n");
        goto end;
    }

    testresult = 1;
 end:
    SSL_free(serverssl1);
    SSL_free(clientssl1);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#define CLI_TO_SRV_EPOCH_0_RECS 3
#define CLI_TO_SRV_EPOCH_1_RECS 1
#if !defined(OPENSSL_NO_EC) || !defined(OPENSSL_NO_DH)
# define SRV_TO_CLI_EPOCH_0_RECS 10
#else
/*
 * In this case we have no ServerKeyExchange message, because we don't have
 * ECDHE or DHE. When it is present it gets fragmented into 3 records in this
 * test.
 */
# define SRV_TO_CLI_EPOCH_0_RECS 9
#endif
#define SRV_TO_CLI_EPOCH_1_RECS 1
#define TOTAL_FULL_HAND_RECORDS \
            (CLI_TO_SRV_EPOCH_0_RECS + CLI_TO_SRV_EPOCH_1_RECS + \
             SRV_TO_CLI_EPOCH_0_RECS + SRV_TO_CLI_EPOCH_1_RECS)

#define CLI_TO_SRV_RESUME_EPOCH_0_RECS 3
#define CLI_TO_SRV_RESUME_EPOCH_1_RECS 1
#define SRV_TO_CLI_RESUME_EPOCH_0_RECS 2
#define SRV_TO_CLI_RESUME_EPOCH_1_RECS 1
#define TOTAL_RESUME_HAND_RECORDS \
            (CLI_TO_SRV_RESUME_EPOCH_0_RECS + CLI_TO_SRV_RESUME_EPOCH_1_RECS + \
             SRV_TO_CLI_RESUME_EPOCH_0_RECS + SRV_TO_CLI_RESUME_EPOCH_1_RECS)

#define TOTAL_RECORDS (TOTAL_FULL_HAND_RECORDS + TOTAL_RESUME_HAND_RECORDS)

static int test_dtls_drop_records(int idx)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    BIO *c_to_s_fbio, *mempackbio;
    int testresult = 0;
    int epoch = 0;
    SSL_SESSION *sess = NULL;
    int cli_to_srv_epoch0, cli_to_srv_epoch1, srv_to_cli_epoch0;

    if (!TEST_true(create_ssl_ctx_pair(DTLS_server_method(),
                                       DTLS_client_method(),
                                       DTLS1_VERSION, DTLS_MAX_VERSION,
                                       &sctx, &cctx, cert, privkey)))
        return 0;

    if (idx >= TOTAL_FULL_HAND_RECORDS) {
        /* We're going to do a resumption handshake. Get a session first. */
        if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                          NULL, NULL))
                || !TEST_true(create_ssl_connection(serverssl, clientssl,
                              SSL_ERROR_NONE))
                || !TEST_ptr(sess = SSL_get1_session(clientssl)))
            goto end;

        SSL_shutdown(clientssl);
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
        SSL_free(clientssl);
        serverssl = clientssl = NULL;

        cli_to_srv_epoch0 = CLI_TO_SRV_RESUME_EPOCH_0_RECS;
        cli_to_srv_epoch1 = CLI_TO_SRV_RESUME_EPOCH_1_RECS;
        srv_to_cli_epoch0 = SRV_TO_CLI_RESUME_EPOCH_0_RECS;
        idx -= TOTAL_FULL_HAND_RECORDS;
    } else {
        cli_to_srv_epoch0 = CLI_TO_SRV_EPOCH_0_RECS;
        cli_to_srv_epoch1 = CLI_TO_SRV_EPOCH_1_RECS;
        srv_to_cli_epoch0 = SRV_TO_CLI_EPOCH_0_RECS;
    }

    c_to_s_fbio = BIO_new(bio_f_tls_dump_filter());
    if (!TEST_ptr(c_to_s_fbio))
        goto end;

    /* BIO is freed by create_ssl_connection on error */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, c_to_s_fbio)))
        goto end;

    if (sess != NULL) {
        if (!TEST_true(SSL_set_session(clientssl, sess)))
            goto end;
    }

    DTLS_set_timer_cb(clientssl, timer_cb);
    DTLS_set_timer_cb(serverssl, timer_cb);

    /* Work out which record to drop based on the test number */
    if (idx >= cli_to_srv_epoch0 + cli_to_srv_epoch1) {
        mempackbio = SSL_get_wbio(serverssl);
        idx -= cli_to_srv_epoch0 + cli_to_srv_epoch1;
        if (idx >= srv_to_cli_epoch0) {
            epoch = 1;
            idx -= srv_to_cli_epoch0;
        }
    } else {
        mempackbio = SSL_get_wbio(clientssl);
        if (idx >= cli_to_srv_epoch0) {
            epoch = 1;
            idx -= cli_to_srv_epoch0;
        }
         mempackbio = BIO_next(mempackbio);
    }
    BIO_ctrl(mempackbio, MEMPACKET_CTRL_SET_DROP_EPOCH, epoch, NULL);
    BIO_ctrl(mempackbio, MEMPACKET_CTRL_SET_DROP_REC, idx, NULL);

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    if (sess != NULL && !TEST_true(SSL_session_reused(clientssl)))
        goto end;

    /* If the test did what we planned then it should have dropped a record */
    if (!TEST_int_eq((int)BIO_ctrl(mempackbio, MEMPACKET_CTRL_GET_DROP_REC, 0,
                                   NULL), -1))
        goto end;

    testresult = 1;
 end:
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static const char dummy_cookie[] = "0123456";

static int generate_cookie_cb(SSL *ssl, unsigned char *cookie,
                              unsigned int *cookie_len)
{
    memcpy(cookie, dummy_cookie, sizeof(dummy_cookie));
    *cookie_len = sizeof(dummy_cookie);
    return 1;
}

static int verify_cookie_cb(SSL *ssl, const unsigned char *cookie,
                            unsigned int cookie_len)
{
    return TEST_mem_eq(cookie, cookie_len, dummy_cookie, sizeof(dummy_cookie));
}

static int test_cookie(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(DTLS_server_method(),
                                       DTLS_client_method(),
                                       DTLS1_VERSION, DTLS_MAX_VERSION,
                                       &sctx, &cctx, cert, privkey)))
        return 0;

    SSL_CTX_set_options(sctx, SSL_OP_COOKIE_EXCHANGE);
    SSL_CTX_set_cookie_generate_cb(sctx, generate_cookie_cb);
    SSL_CTX_set_cookie_verify_cb(sctx, verify_cookie_cb);

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, NULL))
            || !TEST_true(create_ssl_connection(serverssl, clientssl,
                                                SSL_ERROR_NONE)))
        goto end;

    testresult = 1;
 end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

static int test_dtls_duplicate_records(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;

    if (!TEST_true(create_ssl_ctx_pair(DTLS_server_method(),
                                       DTLS_client_method(),
                                       DTLS1_VERSION, DTLS_MAX_VERSION,
                                       &sctx, &cctx, cert, privkey)))
        return 0;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, NULL)))
        goto end;

    DTLS_set_timer_cb(clientssl, timer_cb);
    DTLS_set_timer_cb(serverssl, timer_cb);

    BIO_ctrl(SSL_get_wbio(clientssl), MEMPACKET_CTRL_SET_DUPLICATE_REC, 1, NULL);
    BIO_ctrl(SSL_get_wbio(serverssl), MEMPACKET_CTRL_SET_DUPLICATE_REC, 1, NULL);

    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE)))
        goto end;

    testresult = 1;
 end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * frag_bio and the two retransmit tests below need DTLS1.2
 */
#ifndef OPENSSL_NO_DTLS1_2

/*
 * Number of times the retransmit timer is fired while a write is parked, in
 * each of the two tests below
 */
# define NUM_RETRANSMITS 3

/*
 * dtls1_get_timeout() treats a timer with less than 15 ms left as expired,
 * so a timer of TIMER_EXPIRED_US has always expired by the time
 * DTLSv1_handle_timeout() looks at it: the tests below fire the retransmit
 * timer without waiting for it. TIMER_LONG_US does not expire while a test
 * runs.
 */
# define TIMER_EXPIRED_US 1
# define TIMER_LONG_US 60000000

static unsigned int retransmit_timer_us;
static unsigned int retransmit_timer_cb_count;

/* Timer callback of the two tests below: the next timeout is set by them */
static unsigned int retransmit_timer_cb(SSL *s, unsigned int timer_us)
{
    ++retransmit_timer_cb_count;

    return retransmit_timer_us;
}

typedef struct {
    BIO *bio;
    /* number of fragment writes to let through before suspending */
    int allowed;
    /* number of times frag_write() has been invoked at all */
    int write_calls;
} frag_bio;

static BIO_METHOD *meth_frag = NULL;

/*
 * Each call to this function corresponds to exactly one DTLS fragment being
 * handed to the BIO by dtls1_do_write(). Once |allowed| fragments have been
 * let through, every further write suspends (WANT_WRITE) until the test
 * bumps |allowed| again.
 */
static int frag_write(BIO *bio, const char *buf, size_t len, size_t *written)
{
    frag_bio *f = BIO_get_data(bio);

    BIO_clear_retry_flags(bio);

    f->write_calls++;

    if (f->allowed <= 0) {
        BIO_set_retry_write(bio);
        *written = 0;
        return 0;
    }
    f->allowed--;

    if (!BIO_write_ex(f->bio, buf, len, written)) {
        fprintf(stderr, "Failed to send data via BIO_write_ex\n");
        return 0;
    }

    return 1;
}

static int frag_read(BIO *bio, char *buf, size_t buf_len, size_t *readbytes)
{
    frag_bio *f = BIO_get_data(bio);

    return BIO_read_ex(f->bio, buf, buf_len, readbytes);
}

static long frag_ctrl(BIO *bio, int cmd, long num, void *ptr)
{
    frag_bio *f = BIO_get_data(bio);

    return BIO_ctrl(f->bio, cmd, num, ptr);
}

static int frag_puts(BIO *bio, const char *str)
{
    size_t written;

    return frag_write(bio, str, strlen(str), &written) ? (int)written : -1;
}

static int frag_create(BIO *bio)
{
    frag_bio *f = OPENSSL_zalloc(sizeof(*f));

    if (f == NULL)
        return 0;
    BIO_set_data(bio, f);
    BIO_set_init(bio, 1);
    return 1;
}

static int frag_destroy(BIO *bio)
{
    frag_bio *f = BIO_get_data(bio);

    if (f == NULL)
        return 1;

    BIO_free(f->bio);
    OPENSSL_free(f);
    BIO_set_data(bio, NULL);
    BIO_set_init(bio, 0);
    return 1;
}

static const BIO_METHOD *frag_method(void)
{
    if (meth_frag == NULL) {
        if (!TEST_ptr(meth_frag = BIO_meth_new(BIO_TYPE_SOURCE_SINK
                                               | BIO_TYPE_FILTER,
                                               "fragment-limited dgram"))
                || !TEST_true(BIO_meth_set_write_ex(meth_frag, frag_write))
                || !TEST_true(BIO_meth_set_read_ex(meth_frag, frag_read))
                || !TEST_true(BIO_meth_set_ctrl(meth_frag, frag_ctrl))
                || !TEST_true(BIO_meth_set_puts(meth_frag, frag_puts))
                || !TEST_true(BIO_meth_set_create(meth_frag, frag_create))
                || !TEST_true(BIO_meth_set_destroy(meth_frag, frag_destroy)))
            return NULL;
    }
    return meth_frag;
}

static BIO *frag_new(BIO *bio, int allowed)
{
    const BIO_METHOD *meth = frag_method();
    BIO *b = meth == NULL ? NULL : BIO_new(meth);
    frag_bio *f;

    if (b == NULL) {
        BIO_free(bio);
        return NULL;
    }
    f = BIO_get_data(b);
    f->bio = bio;
    f->allowed = allowed;
    return b;
}

/*
 * Fire the retransmit timer of |s| (armed with TIMER_EXPIRED_US by
 * retransmit_timer_cb) NUM_RETRANSMITS times while one of its writes is
 * parked, and check that each time the timer really fires but nothing is
 * written to |fb|: retransmitting would rebuild an already sent message in
 * the fields that the parked write still uses.
 */
static int fire_timer_while_parked(SSL *s, frag_bio *fb)
{
    unsigned int cb_count_before;
    int i, write_calls_before;

    /*
     * |fb| would let a retransmission through, if one were attempted:
     * whatever happens below, it is not what stops it.
     */
    fb->allowed = 100;

    for (i = 0; i < NUM_RETRANSMITS; i++) {
        write_calls_before = fb->write_calls;
        cb_count_before = retransmit_timer_cb_count;

        /*
         * The last firing arms a long timer, so that the timer does not
         * fire again when the test resumes the handshake.
         */
        if (i == NUM_RETRANSMITS - 1)
            retransmit_timer_us = TIMER_LONG_US;

        /*
         * DTLSv1_handle_timeout() asks the callback for the next timeout
         * only when the timer has expired: check that it did.
         */
        if (!TEST_int_ge((int)DTLSv1_handle_timeout(s), 0)
                || !TEST_uint_eq(retransmit_timer_cb_count, cb_count_before + 1)
                || !TEST_int_eq(fb->write_calls, write_calls_before))
            return 0;
    }

    return 1;
}

/*
 * DTLS1.2 only. Exercises dtls1_handle_timeout()'s write_state guard (see
 * d1_lib.c): while a write is parked mid-flight (WANT_WRITE, suspended here
 * by a fragment-limiting BIO), a firing retransmit timer must not touch the
 * retransmit queue at all - dtls1_retransmit_buffered_messages() should never
 * be entered, since retransmitting a message concurrently with the live
 * write reusing the very same s->init_off/s->init_num/s->d1->w_msg_hdr fields
 * would corrupt whichever write resumes second.
 *
 * Without the guard, letting that retransmit run ClientHello to completion
 * while its own live write is still parked resets s->init_off/s->init_num
 * out from under that write - so when the app resumes with SSL_connect(),
 * dtls1_do_write() re-enters believing s->init_off == 0 means a brand new
 * message is starting, when s->init_num no longer matches ClientHello's real
 * length the way a fresh message's would - failing an internal assertion.
 *
 * The client never calls SSL_connect() again until the very end, so the
 * server is never driven far enough to respond - there's nothing to
 * retransmit ClientHello against except the timer, driven purely by
 * DTLSv1_handle_timeout().
 */
static int test_dtls_client_retransmit(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    int ret, err;
    static unsigned char alpn[750];
    size_t j, used = 0;
    BIO *c_to_s_bio = NULL;
    BIO *frag_wbio;
    frag_bio *fb;

    if (!TEST_true(create_ssl_ctx_pair(DTLS_server_method(),
                                       DTLS_client_method(),
                                       DTLS1_2_VERSION, DTLS1_2_VERSION,
                                       &sctx, &cctx, cert, privkey)))
        return 0;

    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    /* Pad the ClientHello out via ALPN so it needs multiple fragments. */
    for (j = 0; j < 3; j++) {
        char name[250];
        int n = BIO_snprintf(name, sizeof(name),
                             "proto-%04u-%s", (unsigned int)j,
                             "padpadpadpadpadpadpadpadpadpadpadpadpadpadpad"
                             "padpadpadpadpadpadpadpadpadpadpadpadpadpadpad"
                             "padpadpadpadpadpadpadpadpadpadpadpadpadpadpad"
                             "padpadpadpadpadpadpadpadpadpadpadpadpadpadpad"
                             "padpadpadpadpadpadpadpadpadpadpadpadpadpad");

        if (!TEST_int_ge(n, 0) || !TEST_size_t_lt((size_t)n, sizeof(name)))
            goto end;
        if (!TEST_size_t_le(used + 1 + (size_t)n, sizeof(alpn)))
            goto end;

        alpn[used++] = (unsigned char)n;
        memcpy(alpn + used, name, (size_t)n);
        used += (size_t)n;
    }
    if (!TEST_false(SSL_CTX_set_alpn_protos(cctx, alpn, (unsigned int)used)))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, NULL)))
        goto end;

    /*
     * Pin the MTU so fragmentation of the ClientHello (padded out via ALPN
     * above) is deterministic. SSL_OP_NO_QUERY_MTU stops dtls1_query_mtu()
     * from overriding this with a value queried from the BIO.
     */
    SSL_set_options(clientssl, SSL_OP_NO_QUERY_MTU);
    if (!TEST_true(SSL_set_mtu(clientssl, 256)))
        goto end;

    /*
     * Wrap the client's write BIO in our fragment-limiting filter, initially
     * allowing only the ClientHello's first fragment through. SSL_get_wbio()
     * is a borrowed reference, and SSL_set0_wbio() will free whatever the old
     * wbio pointer was as soon as we install the replacement - so we need our
     * own ref on the underlying bio before frag_new() stores it internally,
     * otherwise the wrapper is left holding a dangling pointer.
     */
    c_to_s_bio = SSL_get_wbio(clientssl);

    if (!TEST_ptr(c_to_s_bio) || !TEST_true(BIO_up_ref(c_to_s_bio)))
        goto end;

    frag_wbio = frag_new(c_to_s_bio, 1);
    if (!TEST_ptr(frag_wbio))
        goto end;
    fb = BIO_get_data(frag_wbio);

    SSL_set0_wbio(clientssl, frag_wbio);

    retransmit_timer_us = TIMER_EXPIRED_US;
    DTLS_set_timer_cb(clientssl, retransmit_timer_cb);

    /*
     * Flight 1: frag_wbio's budget of 1 write buys exactly ClientHello's
     * first fragment - that's all that goes out. The next write (its
     * second fragment) is what actually suspends, leaving write_state
     * parked at WRITE_STATE_SEND, waiting to resume ClientHello.
     */
    ret = SSL_connect(clientssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(clientssl, ret), SSL_ERROR_WANT_WRITE))
        goto end;

    if (!fire_timer_while_parked(clientssl, fb))
        goto end;

    /*
     * Resume the original suspended write. This is the call expected to
     * fail the assertion described above if the guard weren't there.
     */
    ret = SSL_connect(clientssl);
    err = SSL_get_error(clientssl, ret);

    /*
     * If we get here at all (i.e. we didn't just abort()), the resume
     * should look like an ordinary handshake continuation - WANT_READ or
     * WANT_WRITE, not an internal failure.
     */
    if (!TEST_false(err == SSL_ERROR_SSL || err == SSL_ERROR_SYSCALL))
        goto end;

    testresult = 1;
 end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

/*
 * DTLS1.2 only. Server-side counterpart to test_dtls_client_retransmit():
 * same write_state guard, but Certificate suspends mid-write during the
 * server's flight instead of ClientHello. The cipher is pinned to a
 * static-RSA suite so the flight is just ServerHello + Certificate +
 * ServerHelloDone (no ServerKeyExchange); with a 256 byte MTU, ServerHello
 * fits in a single fragment but Certificate does not.
 *
 * The client never calls SSL_connect() again, so the server is driven
 * purely by DTLSv1_handle_timeout().
 */
static int test_dtls_server_retransmit(void)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    int testresult = 0;
    int ret, err;
    BIO *s_to_c_bio = NULL;
    BIO *frag_wbio;
    frag_bio *fb;

    if (!TEST_true(create_ssl_ctx_pair(DTLS_server_method(),
                                       DTLS_client_method(),
                                       DTLS1_2_VERSION, DTLS1_2_VERSION,
                                       &sctx, &cctx, cert, privkey)))
        return 0;

    /* Static RSA cipher: no ServerKeyExchange, keeps the flight simple. */
    if (!TEST_true(SSL_CTX_set_cipher_list(cctx, "AES128-SHA")))
        goto end;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                                      NULL, NULL)))
        goto end;

    /*
     * Pin the server's MTU so its flight fragments deterministically. The
     * client is left alone - its ClientHello is small and unfragmented.
     */
    SSL_set_options(serverssl, SSL_OP_NO_QUERY_MTU);
    if (!TEST_true(SSL_set_mtu(serverssl, 256)))
        goto end;

    /* Wrap only the server's write BIO in our fragment-limiting filter. */
    s_to_c_bio = SSL_get_wbio(serverssl);

    if (!TEST_ptr(s_to_c_bio) || !TEST_true(BIO_up_ref(s_to_c_bio)))
        goto end;

    /* Only let ServerHello and Certificate's first fragment out initially. */
    frag_wbio = frag_new(s_to_c_bio, 2);
    if (!TEST_ptr(frag_wbio))
        goto end;
    fb = BIO_get_data(frag_wbio);

    SSL_set0_wbio(serverssl, frag_wbio);

    retransmit_timer_us = TIMER_EXPIRED_US;
    DTLS_set_timer_cb(serverssl, retransmit_timer_cb);

    /* Flight 1: the client sends its ClientHello without any restriction. */
    if (!TEST_int_le(SSL_connect(clientssl), 0))
        goto end;

    /*
     * Flight 2: frag_wbio's budget of 2 writes buys exactly ServerHello in
     * full plus the first fragment of Certificate - that's all that goes
     * out. The next write (Certificate's second fragment) is what actually
     * suspends, leaving write_state parked at WRITE_STATE_SEND, waiting to
     * resume Certificate specifically.
     */
    ret = SSL_accept(serverssl);
    if (!TEST_int_le(ret, 0)
        || !TEST_int_eq(SSL_get_error(serverssl, ret), SSL_ERROR_WANT_WRITE))
        goto end;

    if (!fire_timer_while_parked(serverssl, fb))
        goto end;

    /*
     * Resume the original suspended write. This is the call expected to
     * fail the assertion described in test_dtls_client_retransmit() if
     * the guard weren't there.
     */
    ret = SSL_accept(serverssl);
    err = SSL_get_error(serverssl, ret);

    /*
     * If we get here at all (i.e. we didn't just abort()), the resume
     * should look like an ordinary handshake continuation - WANT_READ or
     * WANT_WRITE, not an internal failure.
     */
    if (!TEST_false(err == SSL_ERROR_SSL || err == SSL_ERROR_SYSCALL))
        goto end;

    testresult = 1;
 end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    return testresult;
}

#endif

int setup_tests(void)
{
    if (!TEST_ptr(cert = test_get_argument(0))
            || !TEST_ptr(privkey = test_get_argument(1)))
        return 0;

    ADD_ALL_TESTS(test_dtls_unprocessed, NUM_TESTS);
    ADD_ALL_TESTS(test_dtls_drop_records, TOTAL_RECORDS);
    ADD_TEST(test_cookie);
    ADD_TEST(test_dtls_duplicate_records);
#ifndef OPENSSL_NO_DTLS1_2
    ADD_TEST(test_dtls_client_retransmit);
    ADD_TEST(test_dtls_server_retransmit);
#endif

    return 1;
}

void cleanup_tests(void)
{
#ifndef OPENSSL_NO_DTLS1_2
    BIO_meth_free(meth_frag);
#endif
    bio_f_tls_dump_filter_free();
    bio_s_mempacket_test_free();
}
