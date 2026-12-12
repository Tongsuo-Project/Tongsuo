/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

/*
 * PKCS#7 and PKCS#12 functions given malformed input.  The malformed
 * PKCS#12 structures are built with the API, then encoded and decoded, so
 * that they are exactly what d2i_PKCS12() gives for such a file.
 */

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include "testutil.h"

static const char *certfile = NULL;

/*
 * A messageDigest attribute whose value is a BOOLEAN TRUE instead of an
 * OCTET STRING: SEQUENCE { OID pkcs9-messageDigest, SET { BOOLEAN TRUE } }
 */
static const unsigned char md_attr_boolean[] = {
    0x30, 0x10,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04,
    0x31, 0x03,
    0x01, 0x01, 0xff
};

/* CVE-2026-22796 */
static int test_pkcs7_digest_from_attributes_type(void)
{
    STACK_OF(X509_ATTRIBUTE) *attrs = NULL;
    X509_ATTRIBUTE *attr = NULL;
    const unsigned char *p = md_attr_boolean;
    int ret = 0;

    if (!TEST_ptr(attr = d2i_X509_ATTRIBUTE(NULL, &p, sizeof(md_attr_boolean)))
            || !TEST_ptr(attrs = sk_X509_ATTRIBUTE_new_null())
            || !TEST_true(sk_X509_ATTRIBUTE_push(attrs, attr)))
        goto err;
    attr = NULL;

    if (!TEST_ptr_null(PKCS7_digest_from_attributes(attrs)))
        goto err;

    ret = 1;
 err:
    X509_ATTRIBUTE_free(attr);
    sk_X509_ATTRIBUTE_pop_free(attrs, X509_ATTRIBUTE_free);
    return ret;
}

/*
 * A PKCS#12 structure with the SafeContents |p7| and a MAC with the empty
 * password, encoded and decoded.
 */
static PKCS12 *make_p12(PKCS7 *p7)
{
    STACK_OF(PKCS7) *safes = NULL;
    PKCS12 *p12 = NULL, *ret = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    int derlen;

    if (!TEST_ptr(safes = sk_PKCS7_new_null())
            || !TEST_true(sk_PKCS7_push(safes, p7))) {
        PKCS7_free(p7);
        goto err;
    }
    if (TEST_ptr(p12 = PKCS12_add_safes(safes, 0))
            && TEST_true(PKCS12_set_mac(p12, "", -1, NULL, 0, 1, NULL))
            && TEST_int_gt(derlen = i2d_PKCS12(p12, &der), 0)) {
        p = der;
        ret = d2i_PKCS12(NULL, &p, derlen);
    }
 err:
    OPENSSL_free(der);
    PKCS12_free(p12);
    sk_PKCS7_pop_free(safes, PKCS7_free);
    return ret;
}

/*
 * CVE-2026-22795: PKCS12_parse() with a certificate bag whose friendlyName
 * (test 0) or localKeyID (test 1) is a BOOLEAN TRUE.  Before the fix, the
 * value 0xff was used as the pointer to the string.
 */
static int test_pkcs12_parse_attr_type(int idx)
{
    static const int nids[] = { NID_friendlyName, NID_localKeyID };
    BIO *bio = NULL;
    X509 *x509 = NULL, *cert = NULL;
    EVP_PKEY *pkey = NULL;
    PKCS12_SAFEBAG *bag = NULL;
    STACK_OF(PKCS12_SAFEBAG) *bags = NULL;
    PKCS7 *p7 = NULL;
    PKCS12 *p12 = NULL;
    ASN1_TYPE *attr;
    unsigned char keyid[] = { 0x01, 0x02, 0x03, 0x04 };
    int ret = 0;

    if (!TEST_ptr(bio = BIO_new_file(certfile, "r"))
            || !TEST_ptr(x509 = PEM_read_bio_X509(bio, NULL, NULL, NULL))
            || !TEST_ptr(bag = PKCS12_SAFEBAG_create_cert(x509))
            || !TEST_true(PKCS12_add_friendlyname_asc(bag, "test", -1))
            || !TEST_true(PKCS12_add_localkeyid(bag, keyid, sizeof(keyid)))
            || !TEST_ptr(bags = sk_PKCS12_SAFEBAG_new_null())
            || !TEST_true(sk_PKCS12_SAFEBAG_push(bags, bag)))
        goto err;
    /* There is no API to add an attribute of another type to a bag */
    attr = (ASN1_TYPE *)PKCS12_SAFEBAG_get0_attr(bag, nids[idx]);
    bag = NULL;
    if (!TEST_ptr(attr))
        goto err;
    ASN1_TYPE_set(attr, V_ASN1_BOOLEAN, (void *)1);

    if (!TEST_ptr(p7 = PKCS12_pack_p7data(bags))
            || !TEST_ptr(p12 = make_p12(p7)))
        goto err;

    if (!TEST_false(PKCS12_parse(p12, "", &pkey, &cert, NULL))
            || !TEST_ptr_null(pkey)
            || !TEST_ptr_null(cert))
        goto err;

    ret = 1;
 err:
    BIO_free(bio);
    X509_free(x509);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    PKCS12_SAFEBAG_free(bag);
    sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    PKCS12_free(p12);
    return ret;
}

/*
 * CVE-2025-69421: PKCS12_parse() with an EncryptedData SafeContents that has
 * no encryptedContent, which is OPTIONAL.
 */
static int test_pkcs12_parse_no_encrypted_content(void)
{
    PKCS7 *p7 = NULL;
    PKCS12 *p12 = NULL;
    X509 *cert = NULL;
    EVP_PKEY *pkey = NULL;
    ASN1_OBJECT *pbe = OBJ_nid2obj(NID_pbe_WithSHA1And3_Key_TripleDES_CBC);
    int ret = 0;

    if (!TEST_ptr(p7 = PKCS7_new())
            || !TEST_true(PKCS7_set_type(p7, NID_pkcs7_encrypted))
            || !TEST_true(X509_ALGOR_set0(p7->d.encrypted->enc_data->algorithm,
                                          pbe, V_ASN1_UNDEF, NULL))
            || !TEST_ptr_null(p7->d.encrypted->enc_data->enc_data)) {
        PKCS7_free(p7);
        goto err;
    }
    if (!TEST_ptr(p12 = make_p12(p7)))
        goto err;

    if (!TEST_false(PKCS12_parse(p12, "", &pkey, &cert, NULL))
            || !TEST_ptr_null(pkey)
            || !TEST_ptr_null(cert))
        goto err;

    ret = 1;
 err:
    X509_free(cert);
    EVP_PKEY_free(pkey);
    PKCS12_free(p12);
    return ret;
}

int setup_tests(void)
{
    if (!TEST_ptr(certfile = test_get_argument(0)))
        return 0;

    ADD_TEST(test_pkcs7_digest_from_attributes_type);
    ADD_ALL_TESTS(test_pkcs12_parse_attr_type, 2);
    ADD_TEST(test_pkcs12_parse_no_encrypted_content);
    return 1;
}
