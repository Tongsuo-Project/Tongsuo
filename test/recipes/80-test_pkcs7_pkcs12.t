#! /usr/bin/env perl
# Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt

use strict;
use warnings;

use OpenSSL::Test qw/:DEFAULT srctop_file/;

setup("test_pkcs7_pkcs12");

plan tests => 1;

ok(run(test(["pkcs7_pkcs12_test",
             srctop_file("test", "certs", "ee-cert.pem"),
             srctop_file("test", "certs", "root-key.pem"),
             srctop_file("test", "certs", "ee-key.pem")])),
   "running pkcs7_pkcs12_test");
