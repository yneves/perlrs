use strict;
use warnings;

# 1. eval STRING capturing & mutating outer lexicals ($, @, %, closure)
{
    my $sc = 10;
    my @ar = (1, 2);
    my %hs = (a => 5);
    my $fn = sub { return $_[0] * 3 };
    my $res = eval '$sc += 5; push @ar, 9; $hs{b} = $fn->(4); "$sc:" . join(",", @ar) . ":$hs{a},$hs{b}"';
    die "unexpected eval err: $@" if $@;
    print "eval_lex=$res|outer=$sc:", join(",", @ar), ":$hs{b}\n";
}

# 2. eval STRING compile errors setting $@
{
    my $bad = eval 'my $broken = (1 + ;';
    my $err = $@;
    $err =~ s/\s+/ /g;
    my $has_err = (defined($bad) ? 0 : 1) && ($err ne "" ? 1 : 0);
    print "eval_compile_err=undef_and_msg:$has_err\n";
}

# 3. eval STRING runtime die (string & blessed object)
{
    my $r1 = eval 'die "str_boom\n"';
    my $e1 = $@;
    $e1 =~ s/\s+$//;
    my $r2 = eval 'die bless { code => 42, tag => "ERR" }, "MyEx"';
    my $e2 = $@;
    print "eval_die=", (defined $r1 ? 1 : 0), ":$e1|", ref($e2), ":$e2->{code}:$e2->{tag}\n";
}

# 4. Nested eval + local $@ preservation
{
    eval { die "outer_err\n" };
    my $outer_at = $@;
    {
        local $@;
        eval { die "inner_err\n" };
        my $inner = $@;
        $inner =~ s/\n//g;
        print "nested_local=inner:$inner";
    }
    my $after = $@;
    $after =~ s/\n//g;
    print "|outer_restored:$after\n";
}

# 5. die with no args propagating $@ (...propagated)
{
    eval {
        eval { die "origin_fail\n" };
        die;
    };
    my $prop = $@;
    my $has_origin = ($prop =~ /origin_fail/) ? 1 : 0;
    my $has_prop   = ($prop =~ /\t\.\.\.propagated/) ? 1 : 0;
    print "prop=$has_origin:$has_prop\n";
}

# 6. caller(0..N) tuple fields across nested subs and eval {} / eval "..."
sub probe_caller {
    my @frames;
    my $lvl = 0;
    while (my @c = caller($lvl)) {
        my ($pkg, $file, $line, $sub, $hasargs, $want, $evaltext, $is_req) = @c;
        my $w_str = defined($want) ? ($want ? "L" : "S") : "V";
        my $e_str = defined($evaltext) ? "E" : "-";
        my $r_str = defined($is_req) ? $is_req : "-";
        push @frames, "$lvl:$pkg:$sub:ha=" . ($hasargs ? 1 : 0) . ":w=$w_str:ev=$e_str:rq=$r_str";
        $lvl++;
    }
    return join("|", @frames);
}

sub mid_caller {
    my $s = eval { probe_caller() };
    return $s;
}

sub top_caller {
    my @out = eval 'mid_caller()';
    return @out;
}

my @c_frames = top_caller();
print "caller=", join(",", @c_frames), "\n";

# 7. wantarray across list / scalar / void including return from eval{} / do{} / sub
my @ctx_log;
sub check_ctx {
    my $w = wantarray;
    my $tag = defined($w) ? ($w ? "LIST" : "SCALAR") : "VOID";
    push @ctx_log, $tag;
    return $tag;
}

sub wrap_sub {
    return check_ctx();
}

sub wrap_eval {
    return eval { check_ctx() };
}

sub wrap_do {
    return do { check_ctx() };
}

my @l1 = wrap_sub();
my $s1 = wrap_sub();
wrap_sub();

my @l2 = wrap_eval();
my $s2 = wrap_eval();
wrap_eval();

my @l3 = wrap_do();
my $s3 = wrap_do();
wrap_do();

print "wantarray=sub:$l1[0]|$s1|eval:$l2[0]|$s2|do:$l3[0]|$s3|log:", join(",", @ctx_log), "\n";
