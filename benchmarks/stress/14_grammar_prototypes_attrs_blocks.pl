use strict;
use warnings;
use feature 'state';

# 1. BEGIN / CHECK / INIT / END ordering
my @phases;
BEGIN { push @phases, "BEGIN1"; }
BEGIN { push @phases, "BEGIN2"; }
CHECK { push @phases, "CHECK1"; }
CHECK { push @phases, "CHECK2"; }
INIT  { push @phases, "INIT1"; }
INIT  { push @phases, "INIT2"; }
END   { print "phases=", join(",", @phases), "\n"; }
END   { push @phases, "END2"; }
END   { push @phases, "END1"; }
push @phases, "MAIN";

# 2. Block vs expression map / grep / sort
my @nums = (5, 1, 4, 2, 3);
my @m_blk = map { $_ * 10 } @nums;
my @m_exp = map $_ * 10, @nums;
my @g_blk = grep { $_ % 2 == 1 } @nums;
my @g_exp = grep $_ % 2 == 1, @nums;
sub desc_cmp { $b <=> $a }
my @s_blk = sort { $b <=> $a } @nums;
my @s_sub = sort desc_cmp @nums;
my @s_def = sort @nums;
print "mgs=", join(",", @m_blk), "|", join(",", @m_exp), "|",
    join(",", @g_blk), "|", join(",", @g_exp), "|",
    join(",", @s_blk), "|", join(",", @s_sub), "|", join(",", @s_def), "\n";

# 3. use constant & sub f () { 42 } folding + prototypes
use constant CONST_A => 42;
use constant CONST_LIST => (7, 8, 9);
sub fold_sub () { 99 }
sub proto_sc_list ($;@) {
    my ($cnt, @rest) = @_;
    return "$cnt:" . join(",", @rest);
}
sub proto_blk (&@) {
    my ($cb, @items) = @_;
    my @out;
    for (@items) {
        push @out, $cb->($_);
    }
    return @out;
}
sub no_proto { return scalar(@_) }

my @src_arr = (10, 20, 30);
my $psl = proto_sc_list(@src_arr, 1, 2);      # @src_arr evaluated in scalar context -> 3
my @pbl = proto_blk { $_ * 3 } 2, 4, 6;       # block-first syntax without comma
my %kw_hash = (fold_sub => 123, CONST_A => 456);
my $p_none = defined(prototype(\&no_proto)) ? prototype(\&no_proto) : "undef";
print "proto=", CONST_A, "|", join(",", CONST_LIST), "|", fold_sub + 1,
    "|$kw_hash{fold_sub}:$kw_hash{CONST_A}|$psl|", join(",", @pbl),
    "|", prototype(\&fold_sub), "|", prototype(\&proto_sc_list),
    "|", prototype(\&proto_blk), "|$p_none\n";

# 4. our / state / my / local interactions
our $shared_v = "init";
sub state_acc {
    my ($add) = @_;
    state $acc = 100;
    $acc += $add;
    return $acc;
}
my $scope_log;
{
    local $shared_v = "localized";
    my $shadow = "my_inner";
    $scope_log = "$shared_v:$shadow";
    {
        my $shared_v = "lex_shadow";
        $scope_log .= ":$shared_v";
    }
    $scope_log .= ":$shared_v";
}
{
    package AltScope;
    our $alt_v = "alt";
}
$scope_log .= ":$shared_v:$AltScope::alt_v";
print "vars=$scope_log|st=", join(",", state_acc(5), state_acc(10), state_acc(1)), "\n";

# 5. do { ... } while/until + next/last targeting enclosing labeled loop
my $dw_runs = 0;
do {
    $dw_runs++;
} while (0);

my $du_runs = 0;
do {
    $du_runs++;
} until (1);

my @dl_trace;
OUTER: for my $i (1 .. 5) {
    my $k = 0;
    do {
        $k++;
        next OUTER if $i == 2;
        last OUTER if $i == 4;
        push @dl_trace, "$i.$k";
    } while ($k < 2);
}
print "dowhile=$dw_runs|$du_runs|" . join(",", @dl_trace) . "\n";

# 6. Statement modifiers (if / unless / while / until / for)
my @mod_arr = (1, 2, 3, 4);
$_ *= 2 for @mod_arr;
my $m_if = 0;
$m_if += 10 if @mod_arr == 4;
$m_if += 99 unless @mod_arr == 4;
my $mw = 0;
$mw++ while $mw < 3;
my $mu = 5;
$mu-- until $mu == 2;
print "mods=", join(",", @mod_arr), "|$m_if|$mw|$mu\n";

# 7. ... (yadayada) operator
sub stub_todo { ... }
eval { stub_todo() };
my $yada_err = ($@ =~ /Unimplemented/) ? 1 : 0;
print "yada=$yada_err\n";

# 8. <<\EOF, <<"", and stacked heredocs
my $hv = "VAL";
my $hd_combo = <<\RAW . "|" . <<"" . "|" . <<"END_A";
raw $hv \t line
RAW
blank-term $hv

two $hv
END_A
$hd_combo =~ s/\n/\\n/g;
print "heredoc=$hd_combo\n";

# 9. v-strings
my $vs1 = v65.66.67;
my $vs2 = 5.34.1;
print "vstr=$vs1|" . sprintf("%vd", $vs2) . "\n";

# 10. q / qq / qw / qx / qr edge delimiters (including balanced pairs)
my $q1 = q(a(b)c);
my $qq1 = qq{x{y=$hv}z};
my @qw1 = qw[alpha beta gamma];
my $qx1 = qx(printf "qx_ok");
my $qr1 = qr#foo/\d+#;
my $qr_hit = ("foo/42" =~ $qr1) ? 1 : 0;
print "quotes=$q1|$qq1|" . join(",", @qw1) . "|$qx1|$qr_hit\n";
