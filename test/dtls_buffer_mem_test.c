/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

/*
 * During a handshake, a DTLS endpoint keeps the records of the next epoch
 * that it receives until it changes epoch itself.  Send a server forged
 * records of the next epoch and check how much memory it keeps for them:
 * each record may cost its own size and some bookkeeping, not a whole read
 * buffer (CVE-2026-54874), and at most 16 such records are kept.  Then check
 * that the handshake still completes.
 *
 * The memory in use is counted with CRYPTO_set_mem_functions(), which only
 * works before the first allocation, so this test has its own main() instead
 * of the one of the test framework.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

/* Room for the size of each allocation, keeping the user part aligned */
#define HDR_SIZE 16

/* Bytes currently allocated through the OpenSSL memory functions */
static size_t mem_in_use;

static void *count_malloc(size_t num, const char *file, int line)
{
    unsigned char *p = malloc(num + HDR_SIZE);

    if (p == NULL)
        return NULL;
    memcpy(p, &num, sizeof(num));
    mem_in_use += num;
    return p + HDR_SIZE;
}

static void count_free(void *addr, const char *file, int line)
{
    unsigned char *p;
    size_t num;

    if (addr == NULL)
        return;
    p = (unsigned char *)addr - HDR_SIZE;
    memcpy(&num, p, sizeof(num));
    mem_in_use -= num;
    free(p);
}

static void *count_realloc(void *addr, size_t num, const char *file, int line)
{
    unsigned char *p;
    size_t old;

    if (addr == NULL)
        return count_malloc(num, file, line);
    if (num == 0) {
        count_free(addr, file, line);
        return NULL;
    }
    p = (unsigned char *)addr - HDR_SIZE;
    memcpy(&old, p, sizeof(old));
    p = realloc(p, num + HDR_SIZE);
    if (p == NULL)
        return NULL;
    memcpy(p, &num, sizeof(num));
    mem_in_use = mem_in_use - old + num;
    return p + HDR_SIZE;
}

/* The body length of the forged records */
#define FORGED_LEN 48
#define FORGED_RECORD_LEN (DTLS1_RT_HEADER_LENGTH + FORGED_LEN)
/*
 * Generous upper bound on what keeping one record may cost besides its own
 * bytes: the queue entry and its copy of the record state.  A read buffer
 * is about 16.7 KB.
 */
#define MAX_BOOKKEEPING 1024
/* The limit on the number of next-epoch records kept, see record_local.h */
#define MAX_KEPT 16

static SSL *server, *client;
static BIO *s_in, *s_out, *c_in, *c_out; /* server reads s_in, writes s_out */

/* Give |s| a pair of memory BIOs, reading |*in| and writing to |*out| */
static int set_mem_bios(SSL *s, BIO **in, BIO **out)
{
    *in = BIO_new(BIO_s_mem());
    *out = BIO_new(BIO_s_mem());
    if (*in == NULL || *out == NULL) {
        BIO_free(*in);
        BIO_free(*out);
        return 0;
    }
    SSL_set_bio(s, *in, *out);
    return 1;
}

/*
 * Make the retransmission timers long enough that they never fire during
 * the test, whatever the speed of the machine
 */
static unsigned int long_timer_cb(SSL *s, unsigned int timer_us)
{
    return 600 * 1000000U;
}

/* Pass everything one side has written to the other side */
static int transfer(BIO *from, BIO *to)
{
    char buf[1024];
    int n;

    while ((n = BIO_read(from, buf, sizeof(buf))) > 0) {
        if (BIO_write(to, buf, n) != n)
            return 0;
    }
    return 1;
}

static int is_want_read(SSL *s, int ret)
{
    return ret <= 0 && SSL_get_error(s, ret) == SSL_ERROR_WANT_READ;
}

/* Send the server a record of epoch 1, which it is not using yet */
static int send_forged_record(unsigned int seq)
{
    unsigned char rec[FORGED_RECORD_LEN];
    int i;

    memset(rec, 0, sizeof(rec));
    rec[0] = SSL3_RT_HANDSHAKE;
    rec[1] = DTLS1_2_VERSION >> 8;
    rec[2] = DTLS1_2_VERSION & 0xff;
    rec[3] = 0;                 /* epoch */
    rec[4] = 1;
    for (i = 0; i < 6; i++)     /* sequence number */
        rec[10 - i] = (unsigned char)(i < 4 ? seq >> (8 * i) : 0);
    rec[11] = FORGED_LEN >> 8;
    rec[12] = FORGED_LEN & 0xff;
    if (BIO_write(s_in, rec, sizeof(rec)) != (int)sizeof(rec))
        return 0;
    return is_want_read(server, SSL_do_handshake(server));
}

static int run_test(const char *cert, const char *key)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    size_t before, kept, full, readbytes = 0, written = 0;
    unsigned int seq = 1000, i;
    int ret = 0, s_ret = 0, c_ret = 0;
    unsigned char msg = 0xa5, buf = 0;

    if ((sctx = SSL_CTX_new(DTLS_server_method())) == NULL
            || (cctx = SSL_CTX_new(DTLS_client_method())) == NULL
            || !SSL_CTX_set_min_proto_version(sctx, DTLS1_2_VERSION)
            || !SSL_CTX_set_max_proto_version(sctx, DTLS1_2_VERSION)
            || !SSL_CTX_set_min_proto_version(cctx, DTLS1_2_VERSION)
            || !SSL_CTX_set_max_proto_version(cctx, DTLS1_2_VERSION)
            || SSL_CTX_use_certificate_file(sctx, cert, SSL_FILETYPE_PEM) <= 0
            || SSL_CTX_use_PrivateKey_file(sctx, key, SSL_FILETYPE_PEM) <= 0
            || (server = SSL_new(sctx)) == NULL
            || (client = SSL_new(cctx)) == NULL
            || !set_mem_bios(server, &s_in, &s_out)
            || !set_mem_bios(client, &c_in, &c_out)) {
        fprintf(stderr, "Setup failed\n");
        goto end;
    }
    SSL_set_accept_state(server);
    SSL_set_connect_state(client);
    DTLS_set_timer_cb(server, long_timer_cb);
    DTLS_set_timer_cb(client, long_timer_cb);

    /* Stop the server once it waits for the second flight of the client */
    if (!is_want_read(client, SSL_do_handshake(client))
            || !transfer(c_out, s_in)
            || !is_want_read(server, SSL_do_handshake(server))) {
        fprintf(stderr, "Could not start the handshake\n");
        goto end;
    }

    /*
     * The first forged record also grows the input BIO to the size of a
     * forged record; count the memory from the second one.
     */
    if (!send_forged_record(seq++)) {
        fprintf(stderr, "The server failed on a forged record\n");
        goto end;
    }
    before = mem_in_use;
    for (i = 1; i < MAX_KEPT; i++) {
        if (!send_forged_record(seq++)) {
            fprintf(stderr, "The server failed on a forged record\n");
            goto end;
        }
    }
    kept = mem_in_use - before;
    printf("%d forged %d-byte records cost %lu bytes\n", MAX_KEPT - 1,
           FORGED_RECORD_LEN, (unsigned long)kept);
    if (kept < (MAX_KEPT - 1) * (size_t)FORGED_RECORD_LEN) {
        fprintf(stderr, "The server did not keep the records\n");
        goto end;
    }
    if (kept > (MAX_KEPT - 1) * (size_t)(FORGED_RECORD_LEN + MAX_BOOKKEEPING)) {
        fprintf(stderr, "The server keeps too much memory per record\n");
        goto end;
    }

    /* The queue is full now: more records must not cost more memory */
    full = mem_in_use;
    for (i = 0; i < 4; i++) {
        if (!send_forged_record(seq++)) {
            fprintf(stderr, "The server failed on a forged record\n");
            goto end;
        }
    }
    printf("4 more forged records cost %lu bytes\n",
           (unsigned long)(mem_in_use - full));
    if (mem_in_use - full >= FORGED_RECORD_LEN) {
        fprintf(stderr, "The server kept more than %d records\n", MAX_KEPT);
        goto end;
    }

    /*
     * The handshake completes, and the server drops the forged records once
     * it is at epoch 1 and reads again: data from the client gets through.
     */
    for (i = 0; i < 10 && (s_ret != 1 || c_ret != 1); i++) {
        if (!transfer(s_out, c_in))
            goto end;
        c_ret = SSL_do_handshake(client);
        if (c_ret != 1 && !is_want_read(client, c_ret))
            break;
        if (!transfer(c_out, s_in))
            goto end;
        s_ret = SSL_do_handshake(server);
        if (s_ret != 1 && !is_want_read(server, s_ret))
            break;
    }
    if (s_ret != 1 || c_ret != 1) {
        fprintf(stderr, "The handshake failed\n");
        goto end;
    }
    if (!transfer(s_out, c_in)
            || !SSL_write_ex(client, &msg, sizeof(msg), &written)
            || !transfer(c_out, s_in)
            || !SSL_read_ex(server, &buf, sizeof(buf), &readbytes)
            || readbytes != sizeof(msg) || buf != msg) {
        fprintf(stderr, "The server did not receive the client's data\n");
        goto end;
    }

    ret = 1;
 end:
    ERR_print_errors_fp(stderr);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return ret;
}

int main(int argc, char *argv[])
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s certfile keyfile\n", argv[0]);
        return EXIT_FAILURE;
    }
    if (!CRYPTO_set_mem_functions(count_malloc, count_realloc, count_free)) {
        fprintf(stderr, "Cannot replace the memory functions\n");
        return EXIT_FAILURE;
    }
    if (!run_test(argv[1], argv[2]))
        return EXIT_FAILURE;
    printf("PASS\n");
    return EXIT_SUCCESS;
}
