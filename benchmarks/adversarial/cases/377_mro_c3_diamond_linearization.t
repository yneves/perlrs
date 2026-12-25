#!/usr/bin/env perl
# META: module=stdlib class=parity title=mro C3 diamond linearization, next::method, and maybe::next::method
use strict;
use warnings;

use mro;
{
    package Base;
    use mro 'c3';
    sub trace { "Base" }
}
{
    package Left;
    use mro 'c3';
    our @ISA = qw(Base);
    sub trace { my $s = shift; "Left->" . $s->next::method() }
}
{
    package Right;
    use mro 'c3';
    our @ISA = qw(Base);
    sub trace { my $s = shift; "Right->" . $s->next::method() }
}
{
    package Diamond;
    use mro 'c3';
    our @ISA = qw(Left Right);
    sub trace { my $s = shift; "Diamond->" . $s->next::method() }
    sub lone  { my $s = shift; my $r = $s->maybe::next::method(); defined($r) ? $r : "END" }
}

print "1..5\n";
my $lin = mro::get_linear_isa("Diamond");
print(join(",", @$lin) eq "Diamond,Left,Right,Base" ? "ok 1 - C3 diamond linearization order\n" : "not ok 1 - @$lin\n");
print(mro::get_mro("Diamond") eq "c3" ? "ok 2 - get_mro returns c3\n" : "not ok 2\n");
my $obj = bless {}, "Diamond";
print($obj->trace() eq "Diamond->Left->Right->Base" ? "ok 3 - next::method visits Base once at end\n" : "not ok 3\n");
print($obj->lone() eq "END" ? "ok 4 - maybe::next::method returns undef cleanly\n" : "not ok 4\n");
my $lin_dfs = mro::get_linear_isa("Diamond", "dfs");
print(join(",", @$lin_dfs) eq "Diamond,Left,Base,Right" ? "ok 5 - explicit dfs linearization differs from c3\n" : "not ok 5 - @$lin_dfs\n");
