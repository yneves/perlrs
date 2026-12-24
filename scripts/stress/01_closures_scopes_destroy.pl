use strict;
use warnings;

our $G = "root";
our %GH = (a => 10, b => 20);
our @GA = (100, 200, 300);
my @log;

{
    package ScopedGuard;
    sub new {
        my ($cls, $name) = @_;
        push @log, "new:$name";
        bless { name => $name }, $cls;
    }
    sub DESTROY {
        my ($self) = @_;
        push @log, "drop:$self->{name}";
    }
}

# 1. Per-iteration vs shared lexical closure captures
my @adders;
for my $i (1 .. 6) {
    my $step = $i * 2;
    push @adders, sub {
        my ($base) = @_;
        return sub { $base += $step; return $base; };
    };
}
my @closures = map { $_->(10) } @adders;
my @res;
for my $round (1 .. 3) {
    for my $c (@closures) {
        push @res, $c->();
    }
}
print "closures=", join(",", @res), "\n";

# 2. Shared mutable lexical across sibling closures
sub make_counter_pair {
    my $n = shift;
    my $inc = sub { $n += ($_[0] // 1); $n };
    my $dec = sub { $n -= ($_[0] // 1); $n };
    my $get = sub { $n };
    return ($inc, $dec, $get);
}
my ($inc, $dec, $get) = make_counter_pair(100);
print "pair=", join(",", $inc->(5), $dec->(12), $inc->(), $get->()), "\n";

# 3. Dynamic `local` on globals, hash elements, array elements across eval/die
sub show_globals {
    return "$G|$GH{a}:$GH{b}|" . join(":", @GA);
}
print "g0=", show_globals(), "\n";
eval {
    local $G = "outer";
    local $GH{a} = 99;
    local $GA[1] = 222;
    my $g_outer = ScopedGuard->new("outer");
    push @log, "mid:" . show_globals();
    eval {
        local $G = "inner";
        local $GH{b} = 77;
        local $GA[2] = 333;
        my $g_inner = ScopedGuard->new("inner");
        push @log, "in:" . show_globals();
        die "boom\n";
    };
    push @log, "after_die:" . ($@ =~ s/\n//gr) . ":" . show_globals();
    my $g_late = ScopedGuard->new("late");
};
print "g1=", show_globals(), "\n";

# 4. LIFO destruction inside nested bare blocks
{
    my $a = ScopedGuard->new("L1-a");
    my $b = ScopedGuard->new("L1-b");
    {
        my $c = ScopedGuard->new("L2-c");
        my $d = ScopedGuard->new("L2-d");
        push @log, "body";
    }
    push @log, "after_L2";
}
print "log=", join(";", @log), "\n";

# 5. Higher-order fold / compose / memoize
sub compose {
    my ($f, $g) = @_;
    return sub { $f->($g->(@_)) };
}
my $pipeline = compose(
    sub { $_[0] * 3 },
    compose(sub { $_[0] + 7 }, sub { $_[0] * $_[0] })
);
print "compose=", join(",", map { $pipeline->($_) } 0 .. 5), "\n";
