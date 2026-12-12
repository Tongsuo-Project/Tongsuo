/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

#include <string.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include "testutil.h"

/* Several times the default buffer size of BIO_f_linebuffer() (10240) */
#define DATA_LEN 32768
/* The most a short_write BIO takes per write */
#define SHORT_WRITE_MAX 100

typedef struct {
    unsigned char data[DATA_LEN];
    size_t len;
} SINK;

/* A sink BIO that takes at most SHORT_WRITE_MAX bytes per write */
static int short_write(BIO *b, const char *in, int inl)
{
    SINK *sink = BIO_get_data(b);
    size_t n;

    if (inl <= 0)
        return 0;
    n = inl < SHORT_WRITE_MAX ? (size_t)inl : SHORT_WRITE_MAX;
    if (n > sizeof(sink->data) - sink->len)
        n = sizeof(sink->data) - sink->len;
    if (n == 0)
        return 0;
    memcpy(sink->data + sink->len, in, n);
    sink->len += n;
    return (int)n;
}

static long short_write_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

static int short_write_create(BIO *b)
{
    SINK *sink = OPENSSL_zalloc(sizeof(*sink));

    if (sink == NULL)
        return 0;
    BIO_set_data(b, sink);
    BIO_set_init(b, 1);
    return 1;
}

static int short_write_destroy(BIO *b)
{
    OPENSSL_free(BIO_get_data(b));
    BIO_set_data(b, NULL);
    BIO_set_init(b, 0);
    return 1;
}

/*
 * A line of text longer than the buffer of BIO_f_linebuffer(), written
 * through it to a BIO that does short writes, must get to that BIO in full.
 * The part left after the first short write overflowed the buffer before
 * the fix of CVE-2025-68160.
 */
static int test_linebuffer_short_writes(void)
{
    static unsigned char in[DATA_LEN];
    BIO_METHOD *meth = NULL;
    BIO *lbuf = NULL, *next = NULL;
    SINK *sink;
    size_t i;
    int ret = 0;

    /* Letters only: no newline */
    for (i = 0; i < sizeof(in); i++)
        in[i] = (unsigned char)('a' + i % 26);
    if (!TEST_ptr(meth = BIO_meth_new(BIO_get_new_index()
                                      | BIO_TYPE_SOURCE_SINK, "short write"))
            || !TEST_true(BIO_meth_set_write(meth, short_write))
            || !TEST_true(BIO_meth_set_ctrl(meth, short_write_ctrl))
            || !TEST_true(BIO_meth_set_create(meth, short_write_create))
            || !TEST_true(BIO_meth_set_destroy(meth, short_write_destroy))
            || !TEST_ptr(lbuf = BIO_new(BIO_f_linebuffer()))
            || !TEST_ptr(next = BIO_new(meth)))
        goto err;
    BIO_push(lbuf, next);
    sink = BIO_get_data(next);

    if (!TEST_int_eq(BIO_write(lbuf, in, sizeof(in)), (int)sizeof(in))
            || !TEST_int_eq(BIO_flush(lbuf), 1)
            || !TEST_mem_eq(sink->data, sink->len, in, sizeof(in)))
        goto err;

    ret = 1;
 err:
    if (lbuf != NULL)
        BIO_free_all(lbuf);
    else
        BIO_free(next);
    BIO_meth_free(meth);
    return ret;
}

int setup_tests(void)
{
    ADD_TEST(test_linebuffer_short_writes);
    return 1;
}
