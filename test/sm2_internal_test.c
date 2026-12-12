/*
 * Copyright 2017-2020 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the OpenSSL license (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include "internal/nelem.h"
#include "testutil.h"

#ifndef OPENSSL_NO_SM2

# include "crypto/sm2.h"

static RAND_METHOD fake_rand;
static const RAND_METHOD *saved_rand;

static uint8_t *fake_rand_bytes = NULL;
static size_t fake_rand_bytes_offset = 0;
static size_t fake_rand_size = 0;

static int get_faked_bytes(unsigned char *buf, int num)
{
    if (fake_rand_bytes == NULL)
        return saved_rand->bytes(buf, num);

    if (!TEST_size_t_gt(fake_rand_size, 0))
        return 0;

    while (num-- > 0) {
        if (fake_rand_bytes_offset >= fake_rand_size)
            fake_rand_bytes_offset = 0;
        *buf++ = fake_rand_bytes[fake_rand_bytes_offset++];
    }

    return 1;
}

static int start_fake_rand(const char *hex_bytes)
{
    /* save old rand method */
    if (!TEST_ptr(saved_rand = RAND_get_rand_method()))
        return 0;

    fake_rand = *saved_rand;
    /* use own random function */
    fake_rand.bytes = get_faked_bytes;

    fake_rand_bytes = OPENSSL_hexstr2buf(hex_bytes, NULL);
    fake_rand_bytes_offset = 0;
    fake_rand_size = strlen(hex_bytes) / 2;

    /* set new RAND_METHOD */
    if (!TEST_true(RAND_set_rand_method(&fake_rand)))
        return 0;
    return 1;
}

static int restore_rand(void)
{
    OPENSSL_free(fake_rand_bytes);
    fake_rand_bytes = NULL;
    fake_rand_bytes_offset = 0;
    if (!TEST_true(RAND_set_rand_method(saved_rand)))
        return 0;
    return 1;
}

static EC_GROUP *create_EC_group(const char *p_hex, const char *a_hex,
                                 const char *b_hex, const char *x_hex,
                                 const char *y_hex, const char *order_hex,
                                 const char *cof_hex)
{
    BIGNUM *p = NULL;
    BIGNUM *a = NULL;
    BIGNUM *b = NULL;
    BIGNUM *g_x = NULL;
    BIGNUM *g_y = NULL;
    BIGNUM *order = NULL;
    BIGNUM *cof = NULL;
    EC_POINT *generator = NULL;
    EC_GROUP *group = NULL;
    int ok = 0;

    if (!TEST_true(BN_hex2bn(&p, p_hex))
            || !TEST_true(BN_hex2bn(&a, a_hex))
            || !TEST_true(BN_hex2bn(&b, b_hex)))
        goto done;

    group = EC_GROUP_new_curve_GFp(p, a, b, NULL);
    if (!TEST_ptr(group))
        goto done;

    generator = EC_POINT_new(group);
    if (!TEST_ptr(generator))
        goto done;

    if (!TEST_true(BN_hex2bn(&g_x, x_hex))
            || !TEST_true(BN_hex2bn(&g_y, y_hex))
            || !TEST_true(EC_POINT_set_affine_coordinates(group, generator, g_x,
                                                          g_y, NULL)))
        goto done;

    if (!TEST_true(BN_hex2bn(&order, order_hex))
            || !TEST_true(BN_hex2bn(&cof, cof_hex))
            || !TEST_true(EC_GROUP_set_generator(group, generator, order, cof)))
        goto done;

    ok = 1;
done:
    BN_free(p);
    BN_free(a);
    BN_free(b);
    BN_free(g_x);
    BN_free(g_y);
    EC_POINT_free(generator);
    BN_free(order);
    BN_free(cof);
    if (!ok) {
        EC_GROUP_free(group);
        group = NULL;
    }

    return group;
}

static int test_sm2_crypt(const EC_GROUP *group,
                          const EVP_MD *digest,
                          const char *privkey_hex,
                          const char *message,
                          const char *k_hex, const char *ctext_hex)
{
    const size_t msg_len = strlen(message);
    BIGNUM *priv = NULL;
    EC_KEY *key = NULL;
    EC_POINT *pt = NULL;
    unsigned char *expected = OPENSSL_hexstr2buf(ctext_hex, NULL);
    size_t ctext_len = 0;
    size_t ptext_len = 0;
    uint8_t *ctext = NULL;
    uint8_t *recovered = NULL;
    size_t recovered_len = msg_len;
    int rc = 0;

    if (!TEST_ptr(expected)
            || !TEST_true(BN_hex2bn(&priv, privkey_hex)))
        goto done;

    key = EC_KEY_new();
    if (!TEST_ptr(key)
            || !TEST_true(EC_KEY_set_group(key, group))
            || !TEST_true(EC_KEY_set_private_key(key, priv)))
        goto done;

    pt = EC_POINT_new(group);
    if (!TEST_ptr(pt)
            || !TEST_true(EC_POINT_mul(group, pt, priv, NULL, NULL, NULL))
            || !TEST_true(EC_KEY_set_public_key(key, pt))
            || !TEST_true(sm2_ciphertext_size(key, digest, msg_len, &ctext_len)))
        goto done;

    ctext = OPENSSL_zalloc(ctext_len);
    if (!TEST_ptr(ctext))
        goto done;

    start_fake_rand(k_hex);
    if (!TEST_true(sm2_encrypt(key, digest, (const uint8_t *)message, msg_len,
                               ctext, &ctext_len))) {
        restore_rand();
        goto done;
    }
    restore_rand();

    if (!TEST_mem_eq(ctext, ctext_len, expected, ctext_len))
        goto done;

    if (!TEST_true(sm2_plaintext_size(ctext, ctext_len, &ptext_len))
            || !TEST_int_eq(ptext_len, msg_len))
        goto done;

    recovered = OPENSSL_zalloc(ptext_len);
    if (!TEST_ptr(recovered)
            || !TEST_true(sm2_decrypt(key, digest, ctext, ctext_len, recovered, &recovered_len))
            || !TEST_int_eq(recovered_len, msg_len)
            || !TEST_mem_eq(recovered, recovered_len, message, msg_len))
        goto done;

    rc = 1;
 done:
    BN_free(priv);
    EC_POINT_free(pt);
    OPENSSL_free(ctext);
    OPENSSL_free(recovered);
    OPENSSL_free(expected);
    EC_KEY_free(key);
    return rc;
}

static int sm2_crypt_test(void)
{
    int testresult = 0;
    EC_GROUP *test_group =
        create_EC_group
        ("8542D69E4C044F18E8B92435BF6FF7DE457283915C45517D722EDB8B08F1DFC3",
         "787968B4FA32C3FD2417842E73BBFEFF2F3C848B6831D7E0EC65228B3937E498",
         "63E4C6D3B23B0C849CF84241484BFE48F61D59A5B16BA06E6E12D1DA27C5249A",
         "421DEBD61B62EAB6746434EBC3CC315E32220B3BADD50BDC4C4E6C147FEDD43D",
         "0680512BCBB42C07D47349D2153B70C4E5D7FDFCBFA36EA1A85841B9E46E09A2",
         "8542D69E4C044F18E8B92435BF6FF7DD297720630485628D5AE74EE7C32E79B7",
         "1");

    if (!TEST_ptr(test_group))
        goto done;

    if (!test_sm2_crypt(
            test_group,
            EVP_sm3(),
            "1649AB77A00637BD5E2EFE283FBF353534AA7F7CB89463F208DDBC2920BB0DA0",
            "encryption standard",
            "004C62EEFD6ECFC2B95B92FD6C3D9575148AFA17425546D49018E5388D49DD7B4F"
            "0092e8ff62146873c258557548500ab2df2a365e0609ab67640a1f6d57d7b17820"
            "008349312695a3e1d2f46905f39a766487f2432e95d6be0cb009fe8c69fd8825a7",
            "307B0220245C26FB68B1DDDDB12C4B6BF9F2B6D5FE60A383B0D18D1C4144ABF1"
            "7F6252E7022076CB9264C2A7E88E52B19903FDC47378F605E36811F5C07423A2"
            "4B84400F01B804209C3D7360C30156FAB7C80A0276712DA9D8094A634B766D3A"
            "285E07480653426D0413650053A89B41C418B0C3AAD00D886C00286467"))
        goto done;

    /* Same test as above except using SHA-256 instead of SM3 */
    if (!test_sm2_crypt(
            test_group,
            EVP_sha256(),
            "1649AB77A00637BD5E2EFE283FBF353534AA7F7CB89463F208DDBC2920BB0DA0",
            "encryption standard",
            "004C62EEFD6ECFC2B95B92FD6C3D9575148AFA17425546D49018E5388D49DD7B4F"
            "003da18008784352192d70f22c26c243174a447ba272fec64163dd4742bae8bc98"
            "00df17605cf304e9dd1dfeb90c015e93b393a6f046792f790a6fa4228af67d9588",
            "307B0220245C26FB68B1DDDDB12C4B6BF9F2B6D5FE60A383B0D18D1C4144ABF17F"
            "6252E7022076CB9264C2A7E88E52B19903FDC47378F605E36811F5C07423A24B84"
            "400F01B80420BE89139D07853100EFA763F60CBE30099EA3DF7F8F364F9D10A5E9"
            "88E3C5AAFC0413229E6C9AEE2BB92CAD649FE2C035689785DA33"))
        goto done;

    testresult = 1;
 done:
    EC_GROUP_free(test_group);

    return testresult;
}

static int test_sm2_sign(const EC_GROUP *group,
                         const char *userid,
                         const char *privkey_hex,
                         const char *message,
                         const char *k_hex,
                         const char *r_hex,
                         const char *s_hex)
{
    const size_t msg_len = strlen(message);
    int ok = 0;
    BIGNUM *priv = NULL;
    EC_POINT *pt = NULL;
    EC_KEY *key = NULL;
    ECDSA_SIG *sig = NULL;
    const BIGNUM *sig_r = NULL;
    const BIGNUM *sig_s = NULL;
    BIGNUM *r = NULL;
    BIGNUM *s = NULL;

    if (!TEST_true(BN_hex2bn(&priv, privkey_hex)))
        goto done;

    key = EC_KEY_new();
    if (!TEST_ptr(key)
            || !TEST_true(EC_KEY_set_group(key, group))
            || !TEST_true(EC_KEY_set_private_key(key, priv)))
        goto done;

    pt = EC_POINT_new(group);
    if (!TEST_ptr(pt)
            || !TEST_true(EC_POINT_mul(group, pt, priv, NULL, NULL, NULL))
            || !TEST_true(EC_KEY_set_public_key(key, pt)))
        goto done;

    start_fake_rand(k_hex);
    sig = sm2_do_sign(key, EVP_sm3(), (const uint8_t *)userid, strlen(userid),
                      (const uint8_t *)message, msg_len);
    if (!TEST_ptr(sig)) {
        restore_rand();
        goto done;
    }
    restore_rand();

    ECDSA_SIG_get0(sig, &sig_r, &sig_s);

    if (!TEST_true(BN_hex2bn(&r, r_hex))
            || !TEST_true(BN_hex2bn(&s, s_hex))
            || !TEST_BN_eq(r, sig_r)
            || !TEST_BN_eq(s, sig_s))
        goto done;

    ok = sm2_do_verify(key, EVP_sm3(), sig, (const uint8_t *)userid,
                       strlen(userid), (const uint8_t *)message, msg_len);

    /* We goto done whether this passes or fails */
    TEST_true(ok);

 done:
    ECDSA_SIG_free(sig);
    EC_POINT_free(pt);
    EC_KEY_free(key);
    BN_free(priv);
    BN_free(r);
    BN_free(s);

    return ok;
}

static int sm2_sig_test(void)
{
    int testresult = 0;
    /* From draft-shen-sm2-ecdsa-02 */
    EC_GROUP *test_group =
        create_EC_group
        ("8542D69E4C044F18E8B92435BF6FF7DE457283915C45517D722EDB8B08F1DFC3",
         "787968B4FA32C3FD2417842E73BBFEFF2F3C848B6831D7E0EC65228B3937E498",
         "63E4C6D3B23B0C849CF84241484BFE48F61D59A5B16BA06E6E12D1DA27C5249A",
         "421DEBD61B62EAB6746434EBC3CC315E32220B3BADD50BDC4C4E6C147FEDD43D",
         "0680512BCBB42C07D47349D2153B70C4E5D7FDFCBFA36EA1A85841B9E46E09A2",
         "8542D69E4C044F18E8B92435BF6FF7DD297720630485628D5AE74EE7C32E79B7",
         "1");

    if (!TEST_ptr(test_group))
        goto done;

    if (!TEST_true(test_sm2_sign(
                        test_group,
                        "ALICE123@YAHOO.COM",
                        "128B2FA8BD433C6C068C8D803DFF79792A519A55171B1B650C23661D15897263",
                        "message digest",
                        "006CB28D99385C175C94F94E934817663FC176D925DD72B727260DBAAE1FB2F96F"
                        "007c47811054c6f99613a578eb8453706ccb96384fe7df5c171671e760bfa8be3a",
                        "40F1EC59F793D9F49E09DCEF49130D4194F79FB1EED2CAA55BACDB49C4E755D1",
                        "6FC6DAC32C5D5CF10C77DFB20F7C2EB667A457872FB09EC56327A67EC7DEEBE7")))
        goto done;

    testresult = 1;

 done:
    EC_GROUP_free(test_group);

    return testresult;
}

/*
 * Known answers for SM2 signing on the SM2 curve, with the nonce supplied
 * through the fake RAND method and the digest |e| passed directly to
 * sm2_sign().  They pin the values that sm2_sig_gen() computes with the
 * fixed-width nonce and the Montgomery arithmetic, for a private key and
 * a nonce a word shorter than the group order, both outcomes of the
 * modular subtraction k - r * dA, and a first nonce for which r + k == n,
 * which must be replaced by the next one.  The expected values were
 * computed with a separate implementation of the GB/T 32918.2 signing
 * steps, checked against the example of sm2_sig_test().
 */
static const struct {
    const char *priv;
    const char *e;
    const char *rejected_k;     /* nonce drawn first, with r + k == n */
    const char *k;              /* nonce of the signature */
    const char *r;
    const char *s;
} sm2_sign_kats[] = {
    /* full-width dA and k, k - r * dA does not wrap */
    {
        "421391C3D1E6E8B26D4B773C2FB29581AAFEE1A47B18A2CC44817749D412264A",
        "C4370B13A474F6B3B6AC8FF7EA00B7D97951B7EEA38EC52C93C00D993D18928C",
        NULL,
        "91F83AA9E69768EA8189F929FA8B3E521A22E015E6E27E3B9E066C5C7FE56C6B",
        "72D3FA9847B450DB1A3E427E7B647559775E9B0699D166C293E5716DF306DEF7",
        "797DA9D9612ED620C7E823CF9EFBB21F6E445C5995C17048A0B757148C5B792D"
    },
    /* dA < 2^192, k - r * dA does not wrap */
    {
        "00000000000000000011111B9A020D5554141D9413DAD60CDA350349269856DE",
        "17E99D1D1BBD56D7AFFBDBC6C55058CFBF60FE79E9B777FB03D30B8A7AE72C86",
        NULL,
        "42A62027CA1E8E6C16731ABCF09F22E0C11F202C1B93C516B9468F18C146CBD6",
        "5FA20C050120106BF314C9592757E644ECCAB9A8ED70FBBC01C2420EF032011C",
        "9E736A4A6B8A518DCA2DC1DC802B1914D674E4DBC07E8F33E33EBD501A4F0483"
    },
    /* k < 2^192, k - r * dA wraps */
    {
        "F8AFBC646B4CBA08684517ECAA82A402C778693CCAAC534C67E709625A6EFB70",
        "F4448882735E47B63B6E49F86C824CDBEF930222FA6E4CB71909E2FE8D964646",
        NULL,
        "0000000000000000B83E07F2640B9E01F5D087D8649603FF256C2D8F01BC1C6C",
        "3BBF0031FB9A161C2E1543AEEDA97E3A0FF29F7CF55B8ECF9A53C444FC80333E",
        "53FBE3A30314937A0FD21B191A65C108C189640FE142EFAB8F1AD6C038140000"
    },
    /* r + k == n for the first nonce, k - r * dA does not wrap */
    {
        "A10B702AA08E55A499F343BD207B67E5E37BDD2999057CB12C93DD483B4163E9",
        "5B329981CD0C36B4A84C7AEFBA8239CB40E4D0916A312FC0F4701F0197F947E3",
        "D2834386C0476C36F9C4E06C74CA104C6509D4EE4FE23EC299A1E63F06FEED2E",
        "7EF6CA814901781C8655F74F4E02D9532563DC451ACA9052D0B635F624C45B7C",
        "EAAA759C0CB2F331EA54A0C96179CD5415215E62BD85C9CF594881813BBE7B97",
        "9E65E6440021736E9F3D7254A2828316E5E18C0B39B8F61DDA6BB71B9C8512F4"
    },
};

/*
 * The point multiplication also draws its blinding values from the fake
 * RAND output, so after the rejected nonce the output repeats the nonce of
 * the signature: every draw after the first one returns it.
 */
# define SM2_KAT_NONCE_COPIES 7

static int sm2_sign_kat_test(int idx)
{
    const char *rejected_k = sm2_sign_kats[idx].rejected_k;
    const char *k = sm2_sign_kats[idx].k;
    char nonces[64 * (1 + SM2_KAT_NONCE_COPIES) + 1];
    int ok = 0, i, signed_ok;
    unsigned int sig_len = 0;
    long e_len = 0;
    EC_GROUP *group = NULL;
    EC_KEY *key = NULL;
    EC_POINT *pub = NULL;
    BIGNUM *priv = NULL, *r = NULL, *s = NULL;
    unsigned char *e = NULL, *sig = NULL;
    const unsigned char *der;
    ECDSA_SIG *esig = NULL;
    const BIGNUM *sig_r = NULL, *sig_s = NULL;

    if (!TEST_size_t_eq(strlen(k), 64)
            || (rejected_k != NULL
                && !TEST_size_t_eq(strlen(rejected_k), 64)))
        return 0;
    nonces[0] = '\0';
    if (rejected_k != NULL)
        strcat(nonces, rejected_k);
    for (i = 0; i < SM2_KAT_NONCE_COPIES; i++)
        strcat(nonces, k);

    if (!TEST_ptr(group = EC_GROUP_new_by_curve_name(NID_sm2))
            || !TEST_true(BN_hex2bn(&priv, sm2_sign_kats[idx].priv))
            || !TEST_ptr(key = EC_KEY_new())
            || !TEST_true(EC_KEY_set_group(key, group))
            || !TEST_true(EC_KEY_set_private_key(key, priv))
            || !TEST_ptr(pub = EC_POINT_new(group))
            || !TEST_true(EC_POINT_mul(group, pub, priv, NULL, NULL, NULL))
            || !TEST_true(EC_KEY_set_public_key(key, pub))
            || !TEST_ptr(e = OPENSSL_hexstr2buf(sm2_sign_kats[idx].e, &e_len))
            || !TEST_ptr(sig = OPENSSL_malloc(ECDSA_size(key))))
        goto done;

    if (!TEST_true(start_fake_rand(nonces)))
        goto done;
    signed_ok = sm2_sign(e, (int)e_len, sig, &sig_len, key);
    restore_rand();
    if (!TEST_int_eq(signed_ok, 1))
        goto done;

    der = sig;
    if (!TEST_ptr(esig = d2i_ECDSA_SIG(NULL, &der, sig_len)))
        goto done;
    ECDSA_SIG_get0(esig, &sig_r, &sig_s);

    if (!TEST_true(BN_hex2bn(&r, sm2_sign_kats[idx].r))
            || !TEST_true(BN_hex2bn(&s, sm2_sign_kats[idx].s))
            || !TEST_BN_eq(r, sig_r)
            || !TEST_BN_eq(s, sig_s)
            || !TEST_int_eq(sm2_verify(e, (int)e_len, sig, (int)sig_len, key),
                            1))
        goto done;

    ok = 1;
 done:
    ECDSA_SIG_free(esig);
    OPENSSL_free(sig);
    OPENSSL_free(e);
    BN_free(r);
    BN_free(s);
    BN_free(priv);
    EC_POINT_free(pub);
    EC_KEY_free(key);
    EC_GROUP_free(group);
    return ok;
}

#endif

int setup_tests(void)
{
#ifdef OPENSSL_NO_SM2
    TEST_note("SM2 is disabled.");
#else
    ADD_TEST(sm2_crypt_test);
    ADD_TEST(sm2_sig_test);
    ADD_ALL_TESTS(sm2_sign_kat_test, OSSL_NELEM(sm2_sign_kats));
#endif
    return 1;
}
