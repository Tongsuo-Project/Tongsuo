#! /usr/bin/env perl
# Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt

use strict;
use warnings;
use OpenSSL::Test::Utils;
use OpenSSL::Test qw/:DEFAULT srctop_dir/;

setup("test_quic_legacy_codepoint");

plan skip_all => "TLSv1.3 is not supported by this build"
    if disabled("tls1_3") || (disabled("ec") && disabled("dh"));

plan tests => 1;

ok(run(test(["quic_legacy_codepoint_test", srctop_dir("test", "certs")])),
   "running quic_legacy_codepoint_test (0xffa5 / 0x39 unit tests)");
