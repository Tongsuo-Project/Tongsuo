/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

/*
 * ASN.1 string functions given lengths that do not fit their int arithmetic.
 * The inputs of over a gigabyte are mapped, not allocated: pages of zeros
 * that are never written cost no memory, only address space.
 */

#include <string.h>
#include <openssl/asn1.h>
#include <openssl/err.h>
#include "testutil.h"

/*
 * The large inputs need a 64-bit address space, and a size_t and long of 64
 * bits for their lengths: LP64 Unix systems.
 */
#if (defined(__unix__) || defined(__APPLE__)) && !defined(OPENSSL_SYS_VMS) \
    && defined(__LP64__)
# include <sys/mman.h>
# ifndef MAP_ANONYMOUS
#  define MAP_ANONYMOUS MAP_ANON
# endif
# ifndef MAP_NORESERVE
#  define MAP_NORESERVE 0
# endif
# define HAVE_MMAP
#endif

#ifdef HAVE_MMAP
/* |len| bytes of zeros at a fresh address, or NULL */
static unsigned char *map_zeros(size_t len)
{
    void *p;

    p = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

/*
 * The DER encoding of an OCTET STRING of 2^32 + 16 bytes of zeros.  Its
 * length does not fit in an int: before the fix for CVE-2026-34180, it was
 * truncated to 16 on its way to ASN1_STRING_set(), and the decoding gave a
 * string of the first 16 bytes.
 */
static int test_d2i_octet_string_over_4g(void)
{
    static const unsigned char hdr[] = {
        0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x10
    };
    const size_t total = sizeof(hdr) + ((size_t)1 << 32) + 16;
    unsigned char *der = map_zeros(total);
    const unsigned char *p = der;
    ASN1_OCTET_STRING *os = NULL;
    int ret = 0;

    if (der == NULL) {
        TEST_note("Skipping: cannot map %lu bytes", (unsigned long)total);
        return 1;
    }
    memcpy(der, hdr, sizeof(hdr));

    ERR_clear_error();
    os = d2i_ASN1_OCTET_STRING(NULL, &p, (long)total);
    if (!TEST_ptr_null(os)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()), ASN1_R_TOO_LONG))
        goto end;
    ret = 1;
 end:
    ERR_clear_error();
    ASN1_OCTET_STRING_free(os);
    munmap(der, total);
    return ret;
}

/*
 * 2^30 + 1 ASCII characters (zeros) to a UniversalString: the output takes
 * four bytes per character, more than an int can count.  Before the fix for
 * CVE-2026-7383, the size wrapped to 4, and the copy wrote 4 GB past a
 * 5-byte buffer.
 */
static int test_mbstring_universal_too_long(void)
{
    const size_t len = ((size_t)1 << 30) + 1;
    unsigned char *in = map_zeros(len);
    ASN1_STRING *out = NULL;
    int ret = 0;

    if (in == NULL) {
        TEST_note("Skipping: cannot map %lu bytes", (unsigned long)len);
        return 1;
    }

    ERR_clear_error();
    if (!TEST_int_eq(ASN1_mbstring_ncopy(&out, in, (int)len, MBSTRING_ASC,
                                         B_ASN1_UNIVERSALSTRING, 0, 0), -1)
        || !TEST_ptr_null(out)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()),
                        ASN1_R_STRING_TOO_LONG))
        goto end;
    ret = 1;
 end:
    ERR_clear_error();
    ASN1_STRING_free(out);
    munmap(in, len);
    return ret;
}
#endif

/*
 * A length of -1 asks ASN1_mbstring_ncopy() to measure a NUL-terminated
 * input; other negative lengths are invalid.  Before the follow-up fix for
 * CVE-2026-7383, a length of -2 made it read past the end of the input.
 */
static int test_mbstring_negative_length(void)
{
    static const unsigned char in[] = "abc";
    ASN1_STRING *out = NULL;
    int ret = 0;

    ERR_clear_error();
    if (!TEST_int_eq(ASN1_mbstring_ncopy(&out, in, -2, MBSTRING_ASC,
                                         B_ASN1_UTF8STRING, 0, 0), -1)
        || !TEST_ptr_null(out)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_error()),
                        ERR_R_PASSED_INVALID_ARGUMENT))
        goto end;

    /* -1 is still the length of a NUL-terminated input */
    if (!TEST_int_eq(ASN1_mbstring_ncopy(&out, in, -1, MBSTRING_ASC,
                                         B_ASN1_UTF8STRING, 0, 0),
                     V_ASN1_UTF8STRING)
        || !TEST_mem_eq(ASN1_STRING_get0_data(out), ASN1_STRING_length(out),
                        in, sizeof(in) - 1))
        goto end;
    ret = 1;
 end:
    ERR_clear_error();
    ASN1_STRING_free(out);
    return ret;
}

int setup_tests(void)
{
#ifdef HAVE_MMAP
    ADD_TEST(test_d2i_octet_string_over_4g);
    ADD_TEST(test_mbstring_universal_too_long);
#endif
    ADD_TEST(test_mbstring_negative_length);
    return 1;
}
