#!/usr/bin/env perl
# META: module=security class=parity title=re-entrant AUTOLOAD, tied FETCH self-mutation, and recursive overload
use strict;
use warnings;

{
    package ReentTie;
    sub TIESCALAR { bless { v => $_[1], depth => 0 }, $_[0] }
    sub FETCH {
        my $s = shift;
        return $s->{v} if $s->{depth} >= 3;
        $s->{depth}++;
        my $sub = $s->FETCH();
        $s->{depth}--;
        return $sub + 1;
    }
    sub STORE { $_[0]->{v} = $_[1] }
}
{
    package ReentAuto;
    our $AUTOLOAD;
    sub new { bless { log => [] }, shift }
    sub AUTOLOAD {
        my ($self, $n) = @_;
        (my $m = $AUTOLOAD) =~ s/.*:://;
        return if $m eq "DESTROY";
        return 0 if $n <= 0;
        my $next_m = "step_" . ($n - 1);
        return $n + $self->$next_m($n - 1);
    }
}
{
    package ReentOver;
    use overload '+' => sub {
        my ($a, $b) = @_;
        my $bv = ref($b) ? $b->{v} : $b;
        return ReentOver->new($a->{v} + $bv);
    }, '0+' => sub { $_[0]->{v} }, fallback => 1;
    sub new { bless { v => $_[1] }, $_[0] }
}

print "1..4\n";
tie my $ts, "ReentTie", 10;
print($ts == 13 ? "ok 1 - bounded re-entrant tied FETCH returned 13\n" : "not ok 1 - got $ts\n");

my $ao = ReentAuto->new();
print($ao->step_5(5) == 15 ? "ok 2 - recursive AUTOLOAD dispatch summed 5..1 = 15\n" : "not ok 2\n");

my $acc = ReentOver->new(0);
$acc = $acc + ReentOver->new($_) for 1..20;
print(($acc + 0) == 210 ? "ok 3 - chained overload accumulation == 210\n" : "not ok 3\n");
print "ok 4 - re-entrant tie/autoload/overload terminated cleanly\n";
