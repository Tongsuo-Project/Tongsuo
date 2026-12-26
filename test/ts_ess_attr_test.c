/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

/*
 * Verification of a time stamp response whose ESS signing certificate
 * attribute is malformed.  The response is made with the API, changed, then
 * encoded and decoded, so that it is exactly what d2i_TS_RESP() gives for
 * such a response.
 */

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ess.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/sha.h>
#include <openssl/ts.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include "testutil.h"

static const char *cakeyfile = NULL;
static const char *tsakeyfile = NULL;

#ifndef OPENSSL_NO_TS
static EVP_PKEY *load_key(const char *file)
{
    BIO *bio = BIO_new_file(file, "r");
    EVP_PKEY *pkey = NULL;

    if (bio != NULL)
        pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return pkey;
}

/*
 * A certificate for |key| valid from an hour ago to a day from now: a
 * self-signed CA certificate if |ca| is NULL, else a time stamping
 * certificate issued by |ca| with |cakey|.
 */
static X509 *make_ts_cert(EVP_PKEY *key, EVP_PKEY *cakey, X509 *ca,
                          const char *cn)
{
    X509 *x = X509_new();
    X509_NAME *name = X509_NAME_new();
    X509_EXTENSION *ext = NULL;
    X509V3_CTX v3ctx;
    int ok = 0;

    if (x == NULL || name == NULL
        || !X509_set_version(x, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(x), ca == NULL ? 1 : 2)
        || X509_gmtime_adj(X509_getm_notBefore(x), -3600) == NULL
        || X509_gmtime_adj(X509_getm_notAfter(x), 24 * 3600) == NULL
        || !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                       (const unsigned char *)cn, -1, -1, 0)
        || !X509_set_subject_name(x, name)
        || !X509_set_issuer_name(x, ca == NULL ? name
                                                : X509_get_subject_name(ca))
        || !X509_set_pubkey(x, key))
        goto end;
    X509V3_set_ctx(&v3ctx, ca == NULL ? x : ca, x, NULL, NULL, 0);
    if (ca == NULL)
        ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_basic_constraints,
                                  "critical,CA:TRUE");
    else
        ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_ext_key_usage,
                                  "critical,timeStamping");
    if (ext == NULL || !X509_add_ext(x, ext, -1)
        || !X509_sign(x, cakey, EVP_sha256()))
        goto end;
    ok = 1;
 end:
    X509_EXTENSION_free(ext);
    X509_NAME_free(name);
    if (!ok) {
        X509_free(x);
        x = NULL;
    }
    return x;
}

/* A time stamp request for a SHA-256 digest, asking for the TSA certificate */
static BIO *make_ts_request(void)
{
    static const unsigned char data[] = "data to time stamp";
    unsigned char md[SHA256_DIGEST_LENGTH];
    TS_REQ *req = TS_REQ_new();
    TS_MSG_IMPRINT *imprint = TS_MSG_IMPRINT_new();
    X509_ALGOR *algo = X509_ALGOR_new();
    BIO *bio = BIO_new(BIO_s_mem());
    int ok = 0;

    if (req == NULL || imprint == NULL || algo == NULL || bio == NULL
        || SHA256(data, sizeof(data), md) == NULL)
        goto end;
    X509_ALGOR_set_md(algo, EVP_sha256());
    if (!TS_MSG_IMPRINT_set_algo(imprint, algo)
        || !TS_MSG_IMPRINT_set_msg(imprint, md, sizeof(md))
        || !TS_REQ_set_version(req, 1)
        || !TS_REQ_set_msg_imprint(req, imprint)
        || !TS_REQ_set_cert_req(req, 1)
        || !i2d_TS_REQ_bio(bio, req))
        goto end;
    ok = 1;
 end:
    TS_REQ_free(req);
    TS_MSG_IMPRINT_free(imprint);
    X509_ALGOR_free(algo);
    if (!ok) {
        BIO_free(bio);
        bio = NULL;
    }
    return bio;
}

/* Verify the signature of |resp| with |cacert| as the only trust anchor */
static int verify_ts_response(TS_RESP *resp, X509 *cacert)
{
    TS_VERIFY_CTX *vctx = TS_VERIFY_CTX_new();
    X509_STORE *store = X509_STORE_new();
    int ret = 0;

    if (vctx == NULL || store == NULL
        || !X509_STORE_add_cert(store, cacert)) {
        X509_STORE_free(store);
        TS_VERIFY_CTX_free(vctx);
        return -1;
    }
    if (!TS_VERIFY_CTX_set0_store(vctx, store)) {
        X509_STORE_free(store);
        TS_VERIFY_CTX_free(vctx);
        return -1;
    }
    TS_VERIFY_CTX_set_flags(vctx, TS_VFY_SIGNATURE);
    ret = TS_RESP_verify_response(vctx, resp);
    TS_VERIFY_CTX_free(vctx);
    return ret;
}

/*
 * A time stamp response whose signer info has a signingCertificate (test 0)
 * or signingCertificateV2 (test 1) attribute that is a BOOLEAN instead of a
 * SEQUENCE.  TS_RESP_verify_response() reads that attribute once the TSA
 * certificate chain is verified, before it checks the signature, so the
 * response does not need to be signed again: it must be rejected as one
 * without the attribute (CVE-2025-69420).  The response as the TSA made it
 * must verify.
 */
static int test_ts_signing_cert_type(int idx)
{
    static int true_value = 1;
    int nid = idx == 0 ? NID_id_smime_aa_signingCertificate
                       : NID_id_smime_aa_signingCertificateV2;
    EVP_PKEY *cakey = NULL, *tsakey = NULL;
    X509 *cacert = NULL, *tsacert = NULL;
    TS_RESP_CTX *rctx = NULL;
    ASN1_OBJECT *policy = NULL;
    BIO *reqbio = NULL;
    TS_RESP *resp = NULL, *resp2 = NULL;
    PKCS7_SIGNER_INFO *si;
    unsigned char *der = NULL;
    const unsigned char *p;
    unsigned long err;
    int derlen, ret = 0;

    if (!TEST_ptr(cakey = load_key(cakeyfile))
        || !TEST_ptr(tsakey = load_key(tsakeyfile))
        || !TEST_ptr(cacert = make_ts_cert(cakey, cakey, NULL, "TS CA"))
        || !TEST_ptr(tsacert = make_ts_cert(tsakey, cakey, cacert, "TSA"))
        || !TEST_ptr(reqbio = make_ts_request())
        || !TEST_ptr(rctx = TS_RESP_CTX_new())
        || !TEST_ptr(policy = OBJ_txt2obj("1.3.6.1.4.1.311.1.1", 1))
        || !TEST_true(TS_RESP_CTX_set_signer_cert(rctx, tsacert))
        || !TEST_true(TS_RESP_CTX_set_signer_key(rctx, tsakey))
        || !TEST_true(TS_RESP_CTX_set_def_policy(rctx, policy))
        || !TEST_true(TS_RESP_CTX_add_md(rctx, EVP_sha256()))
        || !TEST_true(TS_RESP_CTX_set_signer_digest(rctx, EVP_sha256()))
        || (idx == 1
            && !TEST_true(TS_RESP_CTX_set_ess_cert_id_digest(rctx,
                                                             EVP_sha256())))
        || !TEST_ptr(resp = TS_RESP_create_response(rctx, reqbio))
        || !TEST_long_eq(ASN1_INTEGER_get(TS_STATUS_INFO_get0_status(
                             TS_RESP_get_status_info(resp))),
                         TS_STATUS_GRANTED)
        || !TEST_int_eq(verify_ts_response(resp, cacert), 1))
        goto err;

    /* Replace the attribute with a BOOLEAN TRUE */
    if (!TEST_ptr(si = sk_PKCS7_SIGNER_INFO_value(
                      PKCS7_get_signer_info(TS_RESP_get_token(resp)), 0))
        || !TEST_ptr(PKCS7_get_signed_attribute(si, nid))
        || !TEST_true(PKCS7_add_signed_attribute(si, nid, V_ASN1_BOOLEAN,
                                                 (void *)&true_value))
        || !TEST_int_gt(derlen = i2d_TS_RESP(resp, &der), 0))
        goto err;
    p = der;
    if (!TEST_ptr(resp2 = d2i_TS_RESP(NULL, &p, derlen))
        || !TEST_int_eq(ASN1_TYPE_get(PKCS7_get_signed_attribute(
                            sk_PKCS7_SIGNER_INFO_value(PKCS7_get_signer_info(
                                TS_RESP_get_token(resp2)), 0), nid)),
                        V_ASN1_BOOLEAN))
        goto err;

    ERR_clear_error();
    if (!TEST_int_eq(verify_ts_response(resp2, cacert), 0))
        goto err;
    err = ERR_peek_error();
    if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_ESS)
        || !TEST_int_eq(ERR_GET_REASON(err),
                        ESS_R_MISSING_SIGNING_CERTIFICATE_ATTRIBUTE))
        goto err;

    ret = 1;
 err:
    ERR_clear_error();
    OPENSSL_free(der);
    TS_RESP_free(resp);
    TS_RESP_free(resp2);
    BIO_free(reqbio);
    ASN1_OBJECT_free(policy);
    TS_RESP_CTX_free(rctx);
    X509_free(cacert);
    X509_free(tsacert);
    EVP_PKEY_free(cakey);
    EVP_PKEY_free(tsakey);
    return ret;
}
#endif

int setup_tests(void)
{
    if (!TEST_ptr(cakeyfile = test_get_argument(0))
        || !TEST_ptr(tsakeyfile = test_get_argument(1)))
        return 0;

#ifndef OPENSSL_NO_TS
    ADD_ALL_TESTS(test_ts_signing_cert_type, 2);
#endif
    return 1;
}
