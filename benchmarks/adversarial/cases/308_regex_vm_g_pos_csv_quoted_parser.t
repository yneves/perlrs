#!/usr/bin/env perl
# META: module=regex_vm class=parity title=\G + /gc RFC-4180 CSV parser with quoted commas and escaped quotes
use strict;
use warnings;

print "1..4\n";

sub parse_csv_line {
    my ($line) = @_;
    my @fields;
    pos($line) = 0;
    while (1) {
        if ($line =~ /\G"((?:""|[^"])*)"/gc) {
            my $val = $1;
            $val =~ s/""/"/g;
            push @fields, $val;
        } elsif ($line =~ /\G([^,]*)/gc) {
            push @fields, $1;
        }
        last unless $line =~ /\G,/gc;
    }
    return @fields;
}

my @r1 = parse_csv_line('alice,"smith, jr.",42,"say ""hi""",,end');
print +(scalar(@r1) == 6 ? "ok 1" : "not ok 1"), " - parsed all 6 CSV fields including empty column\n";
print +($r1[1] eq "smith, jr." ? "ok 2" : "not ok 2"), " - preserved embedded comma inside quoted field\n";
print +($r1[3] eq 'say "hi"' ? "ok 3" : "not ok 3"), " - unescaped doubled quotes inside quoted field\n";
print +($r1[4] eq "" && $r1[5] eq "end" ? "ok 4" : "not ok 4"), " - empty field and trailing field exact\n";
