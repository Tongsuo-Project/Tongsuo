#! /usr/bin/env perl
# Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt

use OpenSSL::Test::Utils;
use OpenSSL::Test qw/:DEFAULT srctop_file/;

setup("test_dtls_buffer_mem");

plan skip_all => "DTLS 1.2 is not supported by this OpenSSL build"
    if disabled("dtls1_2");

plan tests => 1;

ok(run(test(["dtls_buffer_mem_test", srctop_file("apps", "server.pem"),
             srctop_file("apps", "server.pem")])),
   "memory kept for DTLS records of the next epoch");
