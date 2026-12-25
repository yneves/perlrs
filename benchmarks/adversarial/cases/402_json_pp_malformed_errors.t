#!/usr/bin/env perl
# META: module=stdlib class=parity title=JSON::PP strict rejection of malformed JSON payloads via eval
use strict;
use warnings;

use JSON::PP qw(decode_json);

print "1..6\n";
my @bad = (
    '{"a": 1,}',          # trailing comma
    '[1, 2, 3',           # unclosed array
    '{a: 1}',             # unquoted key
    '"unterminated',      # unclosed string
    'undefined',          # bareword
    '{"a": }',            # missing value
);
for my $i (0 .. $#bad) {
    my $ok = eval { decode_json($bad[$i]); 1 };
    my $n = $i + 1;
    print((!$ok && $@) ? "ok $n - rejected malformed JSON #$n\n" : "not ok $n - accepted: $bad[$i]\n");
}
