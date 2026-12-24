use strict;
use warnings;

# 1. Multiple heredocs in a single statement (single, double, indented)
my $name = "perlrs";
my $combo = <<'ONE' . "|" . <<"TWO" . "|" . <<~'THREE';
    raw $name \n
ONE
    interp $name @{[ join("-", 1 .. 4) ]}
TWO
        indented line 1
          indented line 2
THREE
$combo =~ s/\n/\\n/g;
print "combo=$combo\n";

# 2. Nested @{[ ... ]} and ${\...} inside qq{} and ""
my @nums = (2, 3, 5, 7);
sub double_it { return $_[0] * 2 }
my $nested = qq{sum=@{[ do { my $s = 0; $s += double_it($_) for @nums; $s } ]} ptr=${\(10 + 32)}};
print "nested=$nested\n";

# 3. Alternate quotelike delimiters (including # inside m#...# with no space!)
my $path = "/usr/local/bin/perl";
my $m1 = ($path =~ m#/([^/]+)$#) ? $1 : "miss";
my $m2 = ($path =~ m{/bin/(\w+)}) ? $1 : "miss";
my $s1 = "foo-bar-baz";
$s1 =~ s[-][:]g;
my $t1 = "abc123";
$t1 =~ tr!a-z!A-Z!;
my @w = qw<one two three>;
print "delims=$m1|$m2|$s1|$t1|" . join(",", @w) . "\n";

# 4. Magic string auto-increment
my @mseq;
for my $start ("a8", "az", "AZ9", "zz") {
    my $x = $start;
    my @step = ($x);
    for (1 .. 3) {
        $x++;
        push @step, $x;
    }
    push @mseq, join("->", @step);
}
print "magic_inc=", join(" | ", @mseq), "\n";

# 5. Defined-or //= with "0", "", undef
my ($u, $z, $e) = (undef, "0", "");
$u //= "def_u";
$z //= "def_z";
$e //= "def_e";
print "dor=$u|$z|<$e>\n";

# 6. List vs scalar repetition `x`
my $srep = "ab" x 4;
my @lrep = ("x", "y") x 3;
print "rep=$srep|" . join(",", @lrep) . "\n";
