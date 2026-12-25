#!/usr/bin/env perl
# META: module=stdlib class=parity title=Exporter @EXPORT, @EXPORT_OK, %EXPORT_TAGS, and custom module import
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir;
BEGIN {
    $dir = tempdir(CLEANUP => 1);
    open my $fh, ">", "$dir/MyExp.pm" or die $!;
    print $fh <<'PM';
package MyExp;
use strict;
use warnings;
use Exporter 'import';
our @EXPORT      = qw(exp_default);
our @EXPORT_OK   = qw(exp_opt1 exp_opt2);
our %EXPORT_TAGS = (extras => [qw(exp_opt1 exp_opt2)]);
sub exp_default { "DEF" }
sub exp_opt1    { "OPT1" }
sub exp_opt2    { "OPT2" }
sub private_fn  { "PRIV" }
1;
PM
    close $fh;
    unshift @INC, $dir;
}

print "1..5\n";
{
    package UseDef;
    use MyExp;
    main::print_ok(1, exp_default() eq "DEF", "default \@EXPORT imported");
}
{
    package UseTag;
    use MyExp qw(:extras);
    main::print_ok(2, exp_opt1() eq "OPT1" && exp_opt2() eq "OPT2", ":extras tag imported both symbols");
}
{
    package UseOne;
    use MyExp qw(exp_opt1);
    main::print_ok(3, exp_opt1() eq "OPT1", "explicit \@EXPORT_OK symbol imported");
    main::print_ok(4, !defined(&UseOne::exp_opt2), "unrequested symbol not imported");
}
print(MyExp::private_fn() eq "PRIV" ? "ok 5 - fully qualified private sub accessible\n" : "not ok 5\n");

sub print_ok {
    my ($n, $cond, $msg) = @_;
    print($cond ? "ok $n - $msg\n" : "not ok $n - $msg\n");
}
