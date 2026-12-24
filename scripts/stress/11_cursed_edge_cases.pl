use strict;
use warnings;
no warnings 'uninitialized';

use constant MAGIC_NUM => 42;
use constant PAIR_LIST => (10, 20, 30);

# 1. Truthiness and numeric coercion quirks
my @vals = (undef, "", "0", "0.0", "0E0", " ", 0, 1, "42abc");
my @truth = map { $_ ? 1 : 0 } @vals;
print "truth=", join(",", @truth), "\n";
{
    no warnings 'numeric';
    print "coerce=", (0 + "0E0"), "|", (0 + "42abc"), "|", (undef() + 5), "|<" . undef() . ">\n";
}

# 2. Numeric literal formats
print "lits=", (0xff + 0), "|", (0b1010_0101 + 0), "|", (0755 + 0), "|", (1_000_000 + 0), "\n";

# 3. Negative and out-of-bounds array indexing
my @arr = qw(a b c d);
print "idx=", $arr[-1], "|", $arr[-2], "|", (defined $arr[99] ? 1 : 0), "|", $#arr, "\n";

# 4. Typeglob aliasing and symbolic refs
our $orig = "hello";
our $alias;
*alias = *orig;
$alias = "mutated";
print "glob=$orig|$alias\n";

{
    no strict 'refs';
    my $varname = "main::dyn_var";
    ${$varname} = 987;
    print "symref=$main::dyn_var\n";
}

# 5. caller(), __LINE__, __PACKAGE__, use constant
sub inner_caller {
    my ($pkg, $file, $line) = caller(0);
    my ($p1) = caller(1);
    return "$pkg:$line:" . (defined $p1 ? $p1 : "top");
}
sub outer_caller {
    return inner_caller();
}
print "caller=", outer_caller(), " pkg=", __PACKAGE__, " const=", MAGIC_NUM, ":", join(",", PAIR_LIST), "\n";

# 6. Tie scalar
{
    package UpperScalar;
    sub TIESCALAR {
        my ($cls, $init) = @_;
        my $v = uc($init // "");
        bless \$v, $cls;
    }
    sub FETCH { return ${$_[0]} }
    sub STORE { ${$_[0]} = uc($_[1]) }
}
tie my $ts, 'UpperScalar', 'hello';
my $t1 = $ts;
$ts = 'world';
print "tie=$t1|$ts\n";

# 7. __DATA__ section
my @data = map { s/\r?\n$//r } <DATA>;
print "data=", join("|", @data), "\n";

__DATA__
row_one
row_two
row_three
