use strict;
use warnings;
use feature 'state';

# 1. wantarray (list / scalar / void)
sub ctx_probe {
    if (!defined wantarray) {
        return "void";
    } elsif (wantarray) {
        return ("L1", "L2", "L3");
    } else {
        return "SCALAR:" . $_[0];
    }
}
my @wl = ctx_probe("a");
my $ws = ctx_probe("b");
ctx_probe("c");
print "want=", join(",", @wl), "|$ws\n";

# 2. Non-local last/next/redo LABEL unwinding across subs
my @nl;
sub maybe_jump {
    my ($x) = @_;
    last OUTER if $x == 7;
    next OUTER if $x % 2 == 0;
    push @nl, $x;
}
OUTER: for my $i (1 .. 10) {
    maybe_jump($i);
}
print "nonlocal=", join(",", @nl), "\n";

# 3. continue blocks on while and bare block
my @cont;
my $i = 0;
while ($i < 6) {
    $i++;
    next if $i == 3;
    push @cont, "w$i";
} continue {
    push @cont, "c$i";
}
my $bare_seen = 0;
{
    $bare_seen += 10;
    next if 1;
    $bare_seen += 999;
} continue {
    $bare_seen += 5;
}
print "cont=", join(",", @cont), "|bare=$bare_seen\n";

# 4. Scalar flip-flop .. and ...
my @seq = (1 .. 12);
my @ff2 = grep { ($_ == 3) .. ($_ == 5) } @seq;
my @ff3 = grep { ($_ == 3) ... ($_ == 3) } (1, 3, 2, 3, 4);
print "ff2=", join(",", @ff2), " ff3=", join(",", @ff3), "\n";

# 5. state variables in closures / subs
sub make_state_gen {
    return sub {
        state $counter = 10;
        $counter += $_[0];
        return $counter;
    };
}
my $sg1 = make_state_gen();
print "state=", join(",", $sg1->(1), $sg1->(4), $sg1->(5)), "\n";

# 6. goto LABEL and goto &sub
my @gt;
my $g = 0;
LOOP_G:
$g++;
push @gt, $g;
goto LOOP_G if $g < 4;

sub tail_target {
    my ($label, $n) = @_;
    return "$label=" . ($n * 10);
}
sub tail_bounce {
    @_ = ("bounced", $_[0] + 1);
    goto &tail_target;
}
print "goto=", join(",", @gt), "|", tail_bounce(5), "\n";
