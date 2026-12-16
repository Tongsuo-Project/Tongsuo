#!/usr/bin/env python3
#
# This script generates pwri-bad-keylen.der - a password-encrypted CMS
# message whose wrapped content-encryption key unwraps to a key length
# byte 4 larger than the unwrapped data minus its 4-byte header, which is
# used in the "PWRI unwrapped key length check" test.
#
# Usage: python3 make_pwri_bad_keylen_der.py OPENSSL PASSWORD valid.der out.der
#
# OPENSSL is the openssl command, used for AES-256-CBC.  valid.der must be
# made with "openssl cms -encrypt -aes256 -pwri_password PASSWORD
# -outform DER": one PasswordRecipientInfo with PBKDF2 (HMAC-SHA1) and an
# AES-256-CBC key encryption cipher.  The wrapped key is replaced by one
# of the same length, so no DER length changes.

import hashlib
import subprocess
import sys

OID_PBKDF2 = bytes.fromhex("06092a864886f70d01050c")
OID_PWRI_KEK = bytes.fromhex("060b2a864886f70d0109100309")
OID_AES256_CBC = bytes.fromhex("060960864801650304012a")


def content(data, off, tag):
    """Return (offset, length) of the content of the TLV at off."""
    if data[off] != tag:
        raise ValueError(f"expected tag 0x{tag:02x} at {off}, found 0x{data[off]:02x}")
    first = data[off + 1]
    if first < 0x80:
        return off + 2, first
    n = first & 0x7F
    return off + 2 + n, int.from_bytes(data[off + 2:off + 2 + n], "big")


def aes256_cbc(openssl, key, iv, data):
    return subprocess.run([openssl, "enc", "-aes-256-cbc", "-nopad",
                           "-K", key.hex(), "-iv", iv.hex()],
                          input=data, stdout=subprocess.PIPE,
                          check=True).stdout


def main():
    openssl, password, src, dst = sys.argv[1:5]
    data = bytearray(open(src, "rb").read())

    # PBKDF2-params ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER, ... }
    off = data.index(OID_PBKDF2) + len(OID_PBKDF2)
    off, _ = content(data, off, 0x30)
    salt_off, salt_len = content(data, off, 0x04)
    salt = bytes(data[salt_off:salt_off + salt_len])
    iter_off, iter_len = content(data, salt_off + salt_len, 0x02)
    iterations = int.from_bytes(data[iter_off:iter_off + iter_len], "big")

    # keyEncryptionAlgorithm ::= SEQUENCE { id-alg-PWRI-KEK,
    #     SEQUENCE { aes-256-cbc, iv OCTET STRING } }, followed by encryptedKey
    off = data.index(OID_PWRI_KEK) + len(OID_PWRI_KEK)
    alg_off, alg_len = content(data, off, 0x30)
    if bytes(data[alg_off:alg_off + len(OID_AES256_CBC)]) != OID_AES256_CBC:
        raise ValueError("the key encryption cipher is not AES-256-CBC")
    iv_off, iv_len = content(data, alg_off + len(OID_AES256_CBC), 0x04)
    iv = bytes(data[iv_off:iv_off + iv_len])
    ek_off, ek_len = content(data, alg_off + alg_len, 0x04)
    if ek_len % 16 != 0 or ek_len < 32:
        raise ValueError("unexpected encryptedKey length")

    kek = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, iterations, 32)

    # RFC 3211 key wrap of a key block with valid check bytes and a length
    # byte of ek_len + 4, the largest one the old check accepted.
    key = bytes(range(ek_len - 4))
    block = bytes([ek_len + 4, key[0] ^ 0xFF, key[1] ^ 0xFF, key[2] ^ 0xFF]) + key
    first = aes256_cbc(openssl, kek, iv, block)
    wrapped = aes256_cbc(openssl, kek, first[-16:], first)

    data[ek_off:ek_off + ek_len] = wrapped
    open(dst, "wb").write(data)
    print(f"wrapped key of {ek_len} bytes with length byte {ek_len + 4}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
