use strict;
use warnings;
use Scalar::Util qw(weaken isweak unweaken);

# 1. Deeply nested lexical closures + shared mutable cells
sub make_deep_cell {
    my ($seed) = @_;
    my $outer = $seed;
    my $mid_fn = sub {
        my ($step) = @_;
        my $mid = $step;
        my $inc_both = sub {
            my ($d) = @_;
            $outer += $d;
            $mid += $d * 2;
            return sub { "$outer:$mid" };
        };
        my $read_outer = sub { $outer };
        return ($inc_both, $read_outer);
    };
    return $mid_fn;
}
my $factory = make_deep_cell(10);
my ($ib1, $ro1) = $factory->(5);
my ($ib2, $ro2) = $factory->(100);
my $snap1 = $ib1->(3);
my $snap2 = $ib2->(4);
print "deep_clos=", $snap1->(), "|", $snap2->(), "|", $ro1->(), "|", $ro2->(), "\n";

# 2. for my $x (...) fresh pad per iteration + aliasing
my @src_vals = (1, 2, 3, 4);
my @iter_closures;
for my $x (@src_vals) {
    $x *= 10;    # aliases @src_vals elements
    my $captured = $x;
    push @iter_closures, sub { $captured + $_[0] };
}
print "for_pad=", join(",", @src_vals), "|",
    join(",", map { $iter_closures[$_]->($_) } 0 .. $#iter_closures), "\n";

# 3. Scalar::Util::weaken / isweak / unweaken breaking reference cycles
my @cyc_log;
{
    package CycNode;
    sub new {
        my ($cls, $name) = @_;
        bless { name => $name, peer => undef }, $cls;
    }
    sub DESTROY {
        my ($self) = @_;
        push @cyc_log, "drop:$self->{name}";
    }
}
my $weak_probe;
{
    my $a = CycNode->new("A");
    my $b = CycNode->new("B");
    $a->{peer} = $b;
    $b->{peer} = $a;
    weaken($b->{peer});
    $weak_probe = $a;
    weaken($weak_probe);
    my $w1 = isweak($b->{peer}) ? 1 : 0;
    my $w2 = isweak($a->{peer}) ? 1 : 0;
    my $uw_target = $b;
    my $uw_ref = $uw_target;
    weaken($uw_ref);
    my $w3 = isweak($uw_ref) ? 1 : 0;
    unweaken($uw_ref);
    my $w4 = isweak($uw_ref) ? 1 : 0;
    undef $uw_target;
    my $alive_after_unweaken = defined($uw_ref) ? 1 : 0;
    print "weak_flags=$w1$w2$w3$w4:$alive_after_unweaken\n";
}
my $probe_undef = defined($weak_probe) ? 0 : 1;
print "weak_cyc=undef:$probe_undef|" . join(",", @cyc_log) . "\n";

# 4. DESTROY re-entrancy & exceptions
my @dtor_events;
{
    package ReentGuard;
    sub new {
        my ($cls, $id, $nest, $throw_msg) = @_;
        bless { id => $id, nest => $nest, throw => $throw_msg }, $cls;
    }
    sub DESTROY {
        my ($self) = @_;
        push @dtor_events, "enter:$self->{id}";
        if ($self->{nest}) {
            my $inner = ReentGuard->new($self->{id} . "_inner", 0, undef);
            push @dtor_events, "made_inner:$self->{id}";
        }
        if (defined $self->{throw}) {
            die "$self->{throw}\n";
        }
        push @dtor_events, "leave:$self->{id}";
    }
}
{
    my $rg1 = ReentGuard->new("R1", 1, undef);
    my $rg2 = ReentGuard->new("R2", 0, "dtor_boom");
}
print "dtor_reent=", join(",", @dtor_events), "\n";

# 5. Blessed exception objects unwinding nested eval + local + DESTROY in strict LIFO order
our $UNWIND_G = "root";
my @unwind_log;
{
    package UnwindGuard;
    sub new { my ($c, $tag) = @_; push @unwind_log, "new:$tag"; bless { tag => $tag }, $c }
    sub DESTROY { my ($s) = @_; push @unwind_log, "drop:$s->{tag}:$UNWIND_G" }

    package MyErr;
    sub new { my ($c, $code, $msg) = @_; bless { code => $code, msg => $msg }, $c }
}
eval {
    local $UNWIND_G = "L1";
    my $g1 = UnwindGuard->new("g1");
    eval {
        local $UNWIND_G = "L2";
        my $g2 = UnwindGuard->new("g2");
        my $g3 = UnwindGuard->new("g3");
        die MyErr->new(503, "boom_obj");
    };
    my $err = $@;
    push @unwind_log, "caught:" . ref($err) . ":$err->{code}:$err->{msg}:G=$UNWIND_G";
    die $err;
};
my $outer_err = $@;
push @unwind_log, "outer:" . ref($outer_err) . ":$outer_err->{code}:G=$UNWIND_G";
print "unwind=", join("|", @unwind_log), "\n";

# 6. wantarray and caller(0..N) across eval / AUTOLOAD / goto &sub
{
    package CallerTest;
    our $AUTOLOAD;
    sub collect_frames {
        my @frames;
        my $lvl = 0;
        while (my ($pkg, $file, $line, $sub, $hasargs, $want) = caller($lvl)) {
            my $w = !defined($want) ? "V" : ($want ? "L" : "S");
            push @frames, "$pkg:$sub:$w";
            $lvl++;
        }
        my $self_w = !defined(wantarray) ? "V" : (wantarray ? "L" : "S");
        return ($self_w, @frames);
    }
    sub target_sub {
        return collect_frames();
    }
    sub bounce_sub {
        goto &target_sub;
    }
    sub AUTOLOAD {
        our $AUTOLOAD;
        return eval { bounce_sub() };
    }
    sub scalar_or_void_probe {
        my $self_w = !defined(wantarray) ? "V" : (wantarray ? "L" : "S");
        return $self_w . ":" . join(",", map { my @c = caller($_); @c ? "$c[3]:" . ($c[5] ? "L" : defined($c[5]) ? "S" : "V") : () } 0 .. 2);
    }
}
my @c_list = CallerTest->virt_call();
my $c_scal = eval { CallerTest::scalar_or_void_probe() };
our $void_seen_val = "";
{
    package CallerTest;
    sub void_wrapper {
        my $w = !defined(wantarray) ? "V" : (wantarray ? "L" : "S");
        $main::void_seen_val = $w;
    }
}
CallerTest::void_wrapper();
print "caller_list=", join(" -> ", @c_list), "|scal_eval=$c_scal|void=$void_seen_val\n";
