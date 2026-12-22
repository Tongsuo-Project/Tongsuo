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
use OpenSSL::Test qw/:DEFAULT srctop_file srctop_dir bldtop_dir/;

BEGIN {
    setup("test_quic_h3_29_integration");
}

use lib srctop_dir('Configurations');
use lib bldtop_dir('.');

my $no_fips = disabled('fips') || ($ENV{NO_FIPS} // 0);

plan skip_all => "TLSv1.3 is not supported by this build"
    if disabled("tls1_3") || (disabled("ec") && disabled("dh"));

plan tests => ($no_fips ? 0 : 1) + 1;

ok(run(test(["quic_h3_29_integration_test", "default",
             srctop_file("test", "default.cnf"),
             srctop_dir("test", "certs")])),
   "running quic_h3_29_integration_test with default provider");

unless ($no_fips) {
    ok(run(test(["quic_h3_29_integration_test", "fips",
                 srctop_file("test", "fips-and-base.cnf"),
                 srctop_dir("test", "certs")])),
       "running quic_h3_29_integration_test with fips provider");
}
