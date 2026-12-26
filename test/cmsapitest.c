#include <string.h>

#include <openssl/cms.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include "testutil.h"

static X509 *cert = NULL;
static EVP_PKEY *privkey = NULL;
static char *ec_recip_in = NULL;
static char *pwri_kek_oob_der_in = NULL;

static int test_encrypt_decrypt(void)
{
    int testresult = 0;
    STACK_OF(X509) *certstack = sk_X509_new_null();
    const char *msg = "Hello world";
    BIO *msgbio = BIO_new_mem_buf(msg, strlen(msg));
    BIO *outmsgbio = BIO_new(BIO_s_mem());
    CMS_ContentInfo* content = NULL;
    char buf[80];

    if (!TEST_ptr(certstack) || !TEST_ptr(msgbio) || !TEST_ptr(outmsgbio))
        goto end;

    if (!TEST_int_gt(sk_X509_push(certstack, cert), 0))
        goto end;

    content = CMS_encrypt(certstack, msgbio, EVP_aes_128_cbc(), CMS_TEXT);
    if (!TEST_ptr(content))
        goto end;

    if (!TEST_true(CMS_decrypt(content, privkey, cert, NULL, outmsgbio,
                               CMS_TEXT)))
        goto end;

    /* Check we got the message we first started with */
    if (!TEST_int_eq(BIO_gets(outmsgbio, buf, sizeof(buf)), strlen(msg))
            || !TEST_int_eq(strcmp(buf, msg), 0))
        goto end;

    testresult = 1;
 end:
    sk_X509_free(certstack);
    BIO_free(msgbio);
    BIO_free(outmsgbio);
    CMS_ContentInfo_free(content);

    return testresult;
}

/*
 * The RSAES-OAEP parameters of a KeyTransRecipientInfo may give the default,
 * empty label explicitly, as a pSpecified pSourceFunc with an empty OCTET
 * STRING. Such a message must decrypt like one that leaves it out.
 */
static int test_oaep_explicit_empty_label(void)
{
    int testresult = 0;
    const char *msg = "Hello world";
    BIO *msgbio = BIO_new_mem_buf(msg, strlen(msg));
    BIO *outmsgbio = BIO_new(BIO_s_mem());
    CMS_ContentInfo *content = NULL;
    CMS_RecipientInfo *ri;
    EVP_PKEY_CTX *pctx;
    X509_ALGOR *alg = NULL;
    RSA_OAEP_PARAMS *oaep = NULL;
    ASN1_OCTET_STRING *label = NULL;
    char buf[80];

    if (!TEST_ptr(msgbio) || !TEST_ptr(outmsgbio))
        goto end;

    /* Encrypt to the RSA key with RSAES-OAEP and the default parameters */
    if (!TEST_ptr(content = CMS_encrypt(NULL, NULL, EVP_aes_128_cbc(),
                                        CMS_PARTIAL))
            || !TEST_ptr(ri = CMS_add1_recipient_cert(content, cert,
                                                      CMS_KEY_PARAM))
            || !TEST_ptr(pctx = CMS_RecipientInfo_get0_pkey_ctx(ri))
            || !TEST_int_gt(EVP_PKEY_CTX_set_rsa_padding(pctx,
                                                       RSA_PKCS1_OAEP_PADDING),
                            0)
            || !TEST_true(CMS_final(content, msgbio, NULL, 0)))
        goto end;

    /* Add the empty label to the OAEP parameters, which leave it out */
    if (!TEST_int_gt(CMS_RecipientInfo_ktri_get0_algs(ri, NULL, NULL, &alg),
                     0)
            || !TEST_int_eq(OBJ_obj2nid(alg->algorithm), NID_rsaesOaep)
            || !TEST_ptr(oaep = ASN1_TYPE_unpack_sequence(
                             ASN1_ITEM_rptr(RSA_OAEP_PARAMS), alg->parameter))
            || !TEST_ptr_null(oaep->pSourceFunc)
            || !TEST_ptr(oaep->pSourceFunc = X509_ALGOR_new())
            || !TEST_ptr(label = ASN1_OCTET_STRING_new())
            || !TEST_true(X509_ALGOR_set0(oaep->pSourceFunc,
                                          OBJ_nid2obj(NID_pSpecified),
                                          V_ASN1_OCTET_STRING, label)))
        goto end;
    label = NULL;
    if (!TEST_ptr(ASN1_TYPE_pack_sequence(ASN1_ITEM_rptr(RSA_OAEP_PARAMS),
                                          oaep, &alg->parameter)))
        goto end;

    if (!TEST_true(CMS_decrypt(content, privkey, cert, NULL, outmsgbio, 0)))
        goto end;

    /* Check we got the message we first started with */
    if (!TEST_int_eq(BIO_gets(outmsgbio, buf, sizeof(buf)), strlen(msg))
            || !TEST_int_eq(strcmp(buf, msg), 0))
        goto end;

    testresult = 1;
 end:
    ASN1_OCTET_STRING_free(label);
    RSA_OAEP_PARAMS_free(oaep);
    BIO_free(msgbio);
    BIO_free(outmsgbio);
    CMS_ContentInfo_free(content);

    return testresult;
}

/*
 * CMS EnvelopedData with a single PasswordRecipientInfo using
 * id-alg-PWRI-KEK and an AES-128-CFB key encryption cipher
 * (1-byte effective block size).  The encryptedKey OCTET STRING is
 * only two bytes long, so the wrapped key buffer is shorter than
 * the seven octets read by the check-byte test in kek_unwrap_key().
 * Prior to CVE-2026-9076 this triggered an out-of-bounds heap read;
 * CMS_decrypt() must now fail cleanly.
 */
static int test_pwri_kek_unwrap_short_encrypted_key(void)
{
    BIO *in = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned long err = 0;
    int ret = 0;

    if (!TEST_ptr(in = BIO_new_file(pwri_kek_oob_der_in, "rb"))
        || !TEST_ptr(cms = d2i_CMS_bio(in, NULL)))
        goto end;

    /*
     * The unwrap is attempted eagerly inside CMS_decrypt_set1_password().
     * It must fail cleanly (no OOB read) and report CMS_R_UNWRAP_FAILURE.
     * CMS_decrypt_set1_password() then adds CMS_R_NO_MATCHING_RECIPIENT,
     * so check the first error.
     */
    if (!TEST_false(CMS_decrypt_set1_password(cms,
            (unsigned char *)"password", -1)))
        goto end;

    err = ERR_peek_error();
    if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_CMS)
        || !TEST_int_eq(ERR_GET_REASON(err), CMS_R_UNWRAP_FAILURE))
        goto end;

    ERR_clear_error();
    ret = 1;
 end:
    CMS_ContentInfo_free(cms);
    BIO_free(in);
    return ret;
}

/*
 * A PasswordRecipientInfo whose key encryption cipher is unknown must fail
 * with CMS_R_UNKNOWN_CIPHER, and must not leak the decoded cipher algorithm
 * identifier (which LeakSanitizer and the crypto-mdebug leak check report).
 *
 * The message is encrypted with AES-256-CBC and a password, with AES-128-CBC
 * as the key encryption cipher; then the OID of AES-128-CBC, which is only
 * in the PasswordRecipientInfo, is changed to an unassigned one.
 */
static int test_pwri_unknown_kek_cipher(void)
{
    /* DER encoding of the id-aes128-CBC OID (2.16.840.1.101.3.4.1.2) */
    static const unsigned char aes128_cbc_oid[] = {
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02
    };
    const char *msg = "secret content for pwri";
    BIO *msgbio = NULL;
    CMS_ContentInfo *cms = NULL, *cms2 = NULL;
    unsigned char *pass = NULL, *der = NULL;
    const unsigned char *p;
    unsigned long err;
    int derlen, i, patched = 0, ret = 0;

    if (!TEST_ptr(msgbio = BIO_new_mem_buf(msg, strlen(msg)))
        || !TEST_ptr(cms = CMS_encrypt(NULL, NULL, EVP_aes_256_cbc(),
                                       CMS_PARTIAL))
        || !TEST_ptr(pass = (unsigned char *)OPENSSL_strdup("password")))
        goto end;
    /* The recipient info takes the password */
    if (!TEST_ptr(CMS_add0_recipient_password(cms, -1, NID_undef, NID_undef,
                                              pass, -1, EVP_aes_128_cbc()))) {
        OPENSSL_free(pass);
        goto end;
    }
    if (!TEST_true(CMS_final(cms, msgbio, NULL, 0))
        || !TEST_int_gt(derlen = i2d_CMS_ContentInfo(cms, &der), 0))
        goto end;

    for (i = 0; i + (int)sizeof(aes128_cbc_oid) <= derlen; i++) {
        if (memcmp(der + i, aes128_cbc_oid, sizeof(aes128_cbc_oid)) == 0) {
            der[i + sizeof(aes128_cbc_oid) - 1] = 0x7f;
            patched++;
        }
    }
    p = der;
    if (!TEST_int_eq(patched, 1)
        || !TEST_ptr(cms2 = d2i_CMS_ContentInfo(NULL, &p, derlen)))
        goto end;

    ERR_clear_error();
    if (!TEST_false(CMS_decrypt_set1_password(cms2,
                                              (unsigned char *)"password",
                                              -1)))
        goto end;
    err = ERR_peek_error();
    if (!TEST_int_eq(ERR_GET_LIB(err), ERR_LIB_CMS)
        || !TEST_int_eq(ERR_GET_REASON(err), CMS_R_UNKNOWN_CIPHER))
        goto end;

    ret = 1;
 end:
    ERR_clear_error();
    OPENSSL_free(der);
    CMS_ContentInfo_free(cms);
    CMS_ContentInfo_free(cms2);
    BIO_free(msgbio);
    return ret;
}

#ifndef OPENSSL_NO_EC

/*
 * Regression test for CVE-2026-63072: an 8-byte out-of-bounds heap write
 * reachable through CMS_decrypt() when a KeyAgreeRecipientInfo names an
 * id-aesNNN-wrap-pad key-wrap OID. CMS sizes the unwrap output buffer from
 * the cipher's length query (inlen - 8), but AES-WRAP-PAD unwrap cleanses
 * inlen bytes of it on every RFC 5649 integrity-failure path.
 *
 * We build a valid ECDH KARI message (which uses non-padded id-aes256-wrap),
 * flip the single OID byte an attacker would flip on the wire to turn it into
 * id-aes256-wrap-pad (key length unchanged), and decrypt with the matching
 * private key. The unwrap must fail its integrity check without writing past
 * the CMS-allocated buffer; CMS_decrypt() must fail cleanly.  Under a
 * memory-checking build (e.g. valgrind) the overflow is flagged directly.
 */
static int test_kari_wrap_pad_unwrap_overflow(void)
{
    /* DER encoding of the id-aes256-wrap OID (2.16.840.1.101.3.4.1.45). */
    static const unsigned char aes256_wrap_oid[] = {
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d
    };
    int ret = 0;
    X509 *eccert = NULL;
    EVP_PKEY *eckey = NULL;
    BIO *certbio = NULL, *keybio = NULL, *msgbio = NULL, *outbio = NULL;
    STACK_OF(X509) *recips = NULL;
    CMS_ContentInfo *cms = NULL, *cms2 = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    int derlen, i, patched = 0;
    const char *msg = "secret content for kari";

    if ((certbio = BIO_new_file(ec_recip_in, "r")) == NULL
        || PEM_read_bio_X509(certbio, &eccert, NULL, NULL) == NULL
        || (keybio = BIO_new_file(ec_recip_in, "r")) == NULL
        || PEM_read_bio_PrivateKey(keybio, &eckey, NULL, NULL) == NULL) {
        goto end;
    }

    if (!TEST_ptr(recips = sk_X509_new_null())
        || !TEST_int_gt(sk_X509_push(recips, eccert), 0))
        goto end;

    /* Build a normal ECDH KARI message; it uses non-padded id-aes256-wrap. */
    if (!TEST_ptr(msgbio = BIO_new_mem_buf(msg, (int)strlen(msg)))
        || !TEST_ptr(cms = CMS_encrypt(recips, msgbio, EVP_aes_256_cbc(),
                                       CMS_BINARY)))
        goto end;

    if (!TEST_int_gt(derlen = i2d_CMS_ContentInfo(cms, &der), 0))
        goto end;

    /* Swap id-aes256-wrap -> id-aes256-wrap-pad (0x2d -> 0x30). */
    for (i = 0; i + (int)sizeof(aes256_wrap_oid) <= derlen; i++) {
        if (memcmp(der + i, aes256_wrap_oid, sizeof(aes256_wrap_oid)) == 0) {
            der[i + sizeof(aes256_wrap_oid) - 1] = 0x30;
            patched = 1;
            break;
        }
    }
    if (!TEST_true(patched))
        goto end;

    p = der;
    if (!TEST_ptr(cms2 = d2i_CMS_ContentInfo(NULL, &p, derlen)))
        goto end;

    /*
     * The wrap-pad unwrap fails the AIV check; with the fix it does so without
     * writing past the CMS-allocated buffer.  CMS_decrypt() must fail cleanly.
     */
    if (!TEST_ptr(outbio = BIO_new(BIO_s_mem()))
        || !TEST_false(CMS_decrypt(cms2, eckey, eccert, NULL, outbio, 0)))
        goto end;

    ret = 1;
 end:
    ERR_clear_error();
    OPENSSL_free(der);
    sk_X509_free(recips);
    CMS_ContentInfo_free(cms);
    CMS_ContentInfo_free(cms2);
    BIO_free(certbio);
    BIO_free(keybio);
    BIO_free(msgbio);
    BIO_free(outbio);
    X509_free(eccert);
    EVP_PKEY_free(eckey);
    return ret;
}
#endif

int setup_tests(void)
{
    char *certin = NULL, *privkeyin = NULL;
    BIO *certbio = NULL, *privkeybio = NULL;

    if (!TEST_ptr(certin = test_get_argument(0))
            || !TEST_ptr(privkeyin = test_get_argument(1))
            || !TEST_ptr(ec_recip_in = test_get_argument(2))
            || !TEST_ptr(pwri_kek_oob_der_in = test_get_argument(3)))
        return 0;

    certbio = BIO_new_file(certin, "r");
    if (!TEST_ptr(certbio))
        return 0;
    if (!TEST_true(PEM_read_bio_X509(certbio, &cert, NULL, NULL))) {
        BIO_free(certbio);
        return 0;
    }
    BIO_free(certbio);

    privkeybio = BIO_new_file(privkeyin, "r");
    if (!TEST_ptr(privkeybio)) {
        X509_free(cert);
        cert = NULL;
        return 0;
    }
    if (!TEST_true(PEM_read_bio_PrivateKey(privkeybio, &privkey, NULL, NULL))) {
        BIO_free(privkeybio);
        X509_free(cert);
        cert = NULL;
        return 0;
    }
    BIO_free(privkeybio);

    ADD_TEST(test_encrypt_decrypt);
    ADD_TEST(test_oaep_explicit_empty_label);
    ADD_TEST(test_pwri_kek_unwrap_short_encrypted_key);
    ADD_TEST(test_pwri_unknown_kek_cipher);
#ifndef OPENSSL_NO_EC
    ADD_TEST(test_kari_wrap_pad_unwrap_overflow);
#endif

    return 1;
}

void cleanup_tests(void)
{
    X509_free(cert);
    EVP_PKEY_free(privkey);
}
