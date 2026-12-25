#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Multi-pass s///ge Markdown-to-HTML mini-compiler
use strict;
use warnings;

print "1..4\n";

sub md_to_html {
    my ($md) = @_;
    $md =~ s/`([^`]+)`/<code>$1<\/code>/g;
    $md =~ s/\*\*([^*]+)\*\*/<strong>$1<\/strong>/g;
    $md =~ s/\*([^*]+)\*/<em>$1<\/em>/g;
    $md =~ s/\[([^\]]+)\]\(([^)]+)\)/sprintf('<a href="%s">%s<\/a>', $2, $1)/ge;
    return $md;
}

my $in  = 'Use **perlrs** for *fast* `regex` at [home](https://perl.rs)!';
my $out = md_to_html($in);

print +($out =~ m{<strong>perlrs</strong>} ? "ok 1" : "not ok 1"), " - bold converted to <strong>\n";
print +($out =~ m{<em>fast</em>} ? "ok 2" : "not ok 2"), " - emphasis converted to <em>\n";
print +($out =~ m{<code>regex</code>} ? "ok 3" : "not ok 3"), " - inline code converted to <code>\n";
print +($out eq 'Use <strong>perlrs</strong> for <em>fast</em> <code>regex</code> at <a href="https://perl.rs">home</a>!' ? "ok 4" : "not ok 4"), " - full rendered HTML exact\n";
