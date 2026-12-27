/*
 * Copyright 2015-2018 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the OpenSSL license (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <openssl/crypto.h>
#include <openssl/bio.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include "internal/nelem.h"
#include "testutil.h"
#include <string.h>

static const char *roots_f;
static const char *untrusted_f;
static const char *bad_f;
static const char *req_f;
static const char *certs_dir;

static STACK_OF(X509) *load_certs_from_file(const char *filename)
{
    STACK_OF(X509) *certs;
    BIO *bio;
    X509 *x;

    bio = BIO_new_file(filename, "r");

    if (bio == NULL) {
        return NULL;
    }

    certs = sk_X509_new_null();
    if (certs == NULL) {
        BIO_free(bio);
        return NULL;
    }

    ERR_set_mark();
    do {
        x = PEM_read_bio_X509(bio, NULL, 0, NULL);
        if (x != NULL && !sk_X509_push(certs, x)) {
            sk_X509_pop_free(certs, X509_free);
            BIO_free(bio);
            return NULL;
        } else if (x == NULL) {
            /*
             * We probably just ran out of certs, so ignore any errors
             * generated
             */
            ERR_pop_to_mark();
        }
    } while (x != NULL);

    BIO_free(bio);

    return certs;
}

/*
 * Test for CVE-2015-1793 (Alternate Chains Certificate Forgery)
 *
 * Chain is as follows:
 *
 * rootCA (self-signed)
 *   |
 * interCA
 *   |
 * subinterCA       subinterCA (self-signed)
 *   |                   |
 * leaf ------------------
 *   |
 * bad
 *
 * rootCA, interCA, subinterCA, subinterCA (ss) all have CA=TRUE
 * leaf and bad have CA=FALSE
 *
 * subinterCA and subinterCA (ss) have the same subject name and keys
 *
 * interCA (but not rootCA) and subinterCA (ss) are in the trusted store
 * (roots.pem)
 * leaf and subinterCA are in the untrusted list (untrusted.pem)
 * bad is the certificate being verified (bad.pem)
 *
 * Versions vulnerable to CVE-2015-1793 will fail to detect that leaf has
 * CA=FALSE, and will therefore incorrectly verify bad
 *
 */
static int test_alt_chains_cert_forgery(void)
{
    int ret = 0;
    int i;
    X509 *x = NULL;
    STACK_OF(X509) *untrusted = NULL;
    BIO *bio = NULL;
    X509_STORE_CTX *sctx = NULL;
    X509_STORE *store = NULL;
    X509_LOOKUP *lookup = NULL;

    store = X509_STORE_new();
    if (store == NULL)
        goto err;

    lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
    if (lookup == NULL)
        goto err;
    if (!X509_LOOKUP_load_file(lookup, roots_f, X509_FILETYPE_PEM))
        goto err;

    untrusted = load_certs_from_file(untrusted_f);

    if ((bio = BIO_new_file(bad_f, "r")) == NULL)
        goto err;

    if ((x = PEM_read_bio_X509(bio, NULL, 0, NULL)) == NULL)
        goto err;

    sctx = X509_STORE_CTX_new();
    if (sctx == NULL)
        goto err;

    if (!X509_STORE_CTX_init(sctx, store, x, untrusted))
        goto err;

    i = X509_verify_cert(sctx);

    if (i != 0 || X509_STORE_CTX_get_error(sctx) != X509_V_ERR_INVALID_CA)
        goto err;

    /* repeat with X509_V_FLAG_X509_STRICT */
    X509_STORE_CTX_cleanup(sctx);
    X509_STORE_set_flags(store, X509_V_FLAG_X509_STRICT);

    if (!X509_STORE_CTX_init(sctx, store, x, untrusted))
        goto err;

    i = X509_verify_cert(sctx);

    if (i == 0 && X509_STORE_CTX_get_error(sctx) == X509_V_ERR_INVALID_CA)
        /* This is the result we were expecting: Test passed */
        ret = 1;

 err:
    X509_STORE_CTX_free(sctx);
    X509_free(x);
    BIO_free(bio);
    sk_X509_pop_free(untrusted, X509_free);
    X509_STORE_free(store);
    return ret;
}

static int test_store_ctx(void)
{
    X509_STORE_CTX *sctx = NULL;
    X509 *x = NULL;
    BIO *bio = NULL;
    int testresult = 0, ret;

    bio = BIO_new_file(bad_f, "r");
    if (bio == NULL)
        goto err;

    x = PEM_read_bio_X509(bio, NULL, 0, NULL);
    if (x == NULL)
        goto err;

    sctx = X509_STORE_CTX_new();
    if (sctx == NULL)
        goto err;

    if (!X509_STORE_CTX_init(sctx, NULL, x, NULL))
        goto err;

    /* Verifying a cert where we have no trusted certs should fail */
    ret = X509_verify_cert(sctx);

    if (ret == 0) {
        /* This is the result we were expecting: Test passed */
        testresult = 1;
    }

 err:
    X509_STORE_CTX_free(sctx);
    X509_free(x);
    BIO_free(bio);
    return testresult;
}

#ifndef OPENSSL_NO_SM2
static int test_req_sm2_id(void)
{
    /* we only need an X509_REQ structure, no matter if it's a real SM2 cert */
    X509_REQ *x = NULL;
    BIO *bio = NULL;
    int ret = 0;
    ASN1_OCTET_STRING *v = NULL, *v2 = NULL;
    char *sm2id = "this is an ID";

    bio = BIO_new_file(req_f, "r");
    if (bio == NULL)
        goto err;

    x = PEM_read_bio_X509_REQ(bio, NULL, 0, NULL);
    if (x == NULL)
        goto err;

    v = ASN1_OCTET_STRING_new();
    if (v == NULL)
        goto err;

    if (!ASN1_OCTET_STRING_set(v, (unsigned char *)sm2id, (int)strlen(sm2id))) {
        ASN1_OCTET_STRING_free(v);
        goto err;
    }

    X509_REQ_set0_sm2_id(x, v);

    v2 = X509_REQ_get0_sm2_id(x);
    if (!TEST_ptr(v2)
            || !TEST_int_eq(ASN1_OCTET_STRING_cmp(v, v2), 0))
        goto err;

    ret = 1;
 err:
    X509_REQ_free(x);
    BIO_free(bio);
    return ret;
}
#endif

static X509 *load_cert_from_file(const char *file)
{
    BIO *bio = BIO_new_file(file, "r");
    X509 *x = NULL;

    if (TEST_ptr(bio))
        x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return x;
}

static X509_CRL *load_crl_from_file(const char *file)
{
    BIO *bio = BIO_new_file(file, "r");
    X509_CRL *crl = NULL;

    if (TEST_ptr(bio))
        crl = PEM_read_bio_X509_CRL(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return crl;
}

static X509_CRL *get_crl_result = NULL;

static int get_crl_fn(X509_STORE_CTX *ctx, X509_CRL **crl, X509 *x)
{
    if (!X509_CRL_up_ref(get_crl_result))
        return 0;
    *crl = get_crl_result;
    return 1;
}

/*
 * X509_verify_cert() matches the CRL that a get_crl callback returns against
 * the relative CRL distribution points of the certificate, as it does for the
 * CRLs that it looks up itself, and rejects a certificate with more than 16
 * of them in the same way. The files are those of the relative-crldp cases of
 * 25-test_verify.t: the last distribution point of both certificates is in
 * the scope of the CRL, which revokes them.
 */
static const struct {
    const char *cert;
    int error;
} get_crl_relative_dp_tests[] = {
    { "relative-crldp-ee16.pem", X509_V_ERR_CERT_REVOKED },
    { "relative-crldp-ee17.pem", X509_V_ERR_UNSPECIFIED },
};

static int test_get_crl_relative_dps(int idx)
{
    char *root_file = NULL, *ca_file = NULL, *ee_file = NULL, *crl_file = NULL;
    X509 *root = NULL, *ca = NULL, *ee = NULL;
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    int error = get_crl_relative_dp_tests[idx].error;
    unsigned long err;
    const char *errstr = NULL;
    int testresult = 0;

    if (!TEST_ptr(store)
            || !TEST_ptr(ctx)
            || !TEST_ptr(untrusted)
            || !TEST_ptr(root_file = test_mk_file_path(certs_dir,
                                                       "root-cert.pem"))
            || !TEST_ptr(ca_file = test_mk_file_path(certs_dir,
                                                     "ca-cert.pem"))
            || !TEST_ptr(ee_file = test_mk_file_path(certs_dir,
                             get_crl_relative_dp_tests[idx].cert))
            || !TEST_ptr(crl_file = test_mk_file_path(certs_dir,
                             "relative-crldp-crl1.pem"))
            || !TEST_ptr(root = load_cert_from_file(root_file))
            || !TEST_ptr(ca = load_cert_from_file(ca_file))
            || !TEST_ptr(ee = load_cert_from_file(ee_file))
            || !TEST_ptr(get_crl_result = load_crl_from_file(crl_file)))
        goto err;

    if (!TEST_true(X509_STORE_add_cert(store, root))
            || !TEST_true(sk_X509_push(untrusted, ca)))
        goto err;
    ca = NULL;

    X509_STORE_set_get_crl(store, get_crl_fn);
    if (!TEST_true(X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK))
            || !TEST_true(X509_STORE_CTX_init(ctx, store, ee, untrusted)))
        goto err;
    /* The -attime of 25-test_verify.t */
    X509_VERIFY_PARAM_set_time(X509_STORE_CTX_get0_param(ctx), 1800000000);

    ERR_clear_error();
    if (!TEST_int_eq(X509_verify_cert(ctx), 0)
            || !TEST_int_eq(X509_STORE_CTX_get_error(ctx), error))
        goto err;

    if (error == X509_V_ERR_UNSPECIFIED) {
        err = ERR_peek_error_line_data(NULL, NULL, &errstr, NULL);
        if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_X509)
                || !TEST_int_eq(ERR_GET_REASON(err), X509_R_INVALID_DISTPOINT)
                || !TEST_str_eq(errstr,
                                "Too many relative dist points in certificate"))
            goto err;
    }

    testresult = 1;
 err:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_pop_free(untrusted, X509_free);
    X509_free(root);
    X509_free(ca);
    X509_free(ee);
    X509_CRL_free(get_crl_result);
    get_crl_result = NULL;
    OPENSSL_free(root_file);
    OPENSSL_free(ca_file);
    OPENSSL_free(ee_file);
    OPENSSL_free(crl_file);
    return testresult;
}

int setup_tests(void)
{
    if (!TEST_ptr(roots_f = test_get_argument(0))
            || !TEST_ptr(untrusted_f = test_get_argument(1))
            || !TEST_ptr(bad_f = test_get_argument(2))
            || !TEST_ptr(req_f = test_get_argument(3))
            || !TEST_ptr(certs_dir = test_get_argument(4))) {
        TEST_error("usage: verify_extra_test roots.pem untrusted.pem bad.pem"
                   " sm2-csr.pem certs-dir\n");
        return 0;
    }

    ADD_TEST(test_alt_chains_cert_forgery);
    ADD_TEST(test_store_ctx);
#ifndef OPENSSL_NO_SM2
    ADD_TEST(test_req_sm2_id);
#endif
    ADD_ALL_TESTS(test_get_crl_relative_dps,
                  OSSL_NELEM(get_crl_relative_dp_tests));
    return 1;
}
