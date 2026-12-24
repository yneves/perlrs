use strict;
use warnings;

# 1. Precedence & associativity: **, unary -, =~, x, ., <<, >>
my $p1 = 2 ** 3 ** 2;            # right-assoc: 2 ** 9 = 512
my $p2 = -2 ** 4;                # -(2 ** 4) = -16
my $p3 = (-2) ** 4;              # 16
my $p4 = 2 ** -2;                # 0.25
my $p5 = 1 . 2 + 3;              # (1 . 2) + 3 = 15 (WAIT: . and + same prec, left-assoc!)
my $p6 = 1 + 2 . 3;              # (1 + 2) . 3 = "33"
my $p7 = 1 + 2 << 2;             # (1 + 2) << 2 = 12
my $p8 = 16 >> 1 + 1;            # 16 >> (1 + 1) = 4
my $p9 = "ab" x 2 . "!";         # ("ab" x 2) . "!" = "abab!"
my $s_bind = "foo_bar";
my $p10 = ($s_bind =~ s/_/:/r) . "|end";
my $p11 = $s_bind =~ /bar/ ? "hit" : "miss";
print "prec=$p1|$p2|$p3|$p4|$p5|$p6|$p7|$p8|$p9|$p10|$p11\n";

# 2. Numeric vs stringwise bitwise operators (& | ^ ~)
my $num_and = 0b1100 & 0b1010;   # 8
my $num_or  = 0b1100 | 0b1010;   # 14
my $num_xor = 0b1100 ^ 0b1010;   # 6
my $num_not = (~0) & 0xFF;       # 255
my $str_and = "12" & "10";       # stringwise: '1'&'1'='1', '2'&'0'='0' => "10"
my $str_or  = "abc" | "   ";     # "abc" (lowercase bit 0x20 already set)
my $str_xor = "ABC" ^ "   ";     # "abc"
my $str_not = (~"A") & "\xFF";   # 0xFF ^ 0x41 = 0xBE (190)
print "bit=", join(",", $num_and, $num_or, $num_xor, $num_not, $str_and, $str_or, $str_xor, ord($str_not)), "\n";

# 3. Ternary ?: associativity & lvalue assignment
sub pick_chain {
    my ($a, $b) = @_;
    return $a ? "A" : $b ? "B" : "C";
}
my ($lv_x, $lv_y, $lv_z) = (10, 20, 30);
my $cond1 = 1;
my $cond2 = 0;
($cond1 ? $lv_x : $lv_y) = 42;
($cond2 ? $lv_x : $lv_y) += 5;
(($cond2 ? $lv_x : ($cond1 ? $lv_z : $lv_y))) = 99;
print "tern=", pick_chain(1, 1), pick_chain(0, 1), pick_chain(0, 0), "|$lv_x,$lv_y,$lv_z\n";

# 4. .. and ... in list and scalar (flip-flop) contexts
my @r_num = (1 .. 5);
my @r_str = ('x' .. 'ab');
my @r_empty = (5 .. 1);
my @r_z_a = ('z' .. 'a');
my @ff_two = grep { ($_ == 2) .. ($_ == 2) } (1, 2, 3, 2, 4);     # turns off same eval -> 2, 2
my @ff_thr = grep { ($_ == 2) ... ($_ == 2) } (1, 2, 3, 2, 4);    # stays on across 3, off on second 2 -> 2, 3, 2
print "range=", join(",", @r_num), "|", join(",", @r_str), "|", scalar(@r_empty), "|", join(",", @r_z_a),
    "|ff2=", join(",", @ff_two), "|ff3=", join(",", @ff_thr), "\n";

# 5. Low-precedence logical (and/or/xor/not) vs high-precedence (&&/||/!) & //
my ($low_or, $low_and, $low_decl);
{
    no warnings qw(syntax void);
    $low_or = 0 or 55;           # ($low_or = 0) or 55 => $low_or is 0
    $low_and = 1 and 0;          # ($low_and = 1) and 0 => $low_and is 1
    my $tmp = 0 or 99;           # (my $tmp = 0) or 99 => $tmp is 0
    $low_decl = $tmp;
}
my $hi_or  = 0 || 55;            # $hi_or = (0 || 55) => 55
my $hi_and  = 1 && 0;            # 0
my $not_res = not 0 && 1;        # not (0 && 1) => 1
my $xor_t = join("", map {
    my ($a, $b) = @$_;
    ($a xor $b) ? 1 : 0;
} ([0,0], [0,1], [1,0], [1,1]));

my @sc_log;
sub trace_val { my ($tag, $v) = @_; push @sc_log, $tag; return $v; }
my $sc1 = trace_val("a1", 0) && trace_val("a2", 1);
my $sc2 = trace_val("o1", 1) || trace_val("o2", 0);
my $sc3 = trace_val("d1", 0) // trace_val("d2", 99);
my $sc4 = trace_val("d3", undef) // trace_val("d4", 77);
my $sc5 = 1 ? trace_val("t1", 10) : trace_val("t2", 20);
print "logic=$low_or|$low_decl|$hi_or|$low_and|$hi_and|" . ($not_res ? 1 : 0) . "|$xor_t|sc=" .
    join(",", $sc1, $sc2, $sc3, $sc4, $sc5) . ":" . join(";", @sc_log) . "\n";

# 6. <=> and cmp
my @cmps = (
    (10 <=> 2), (2 <=> 10), (5 <=> 5),
    ("10" cmp "2"), ("2" cmp "10"), ("abc" cmp "abc")
);
print "cmp=", join(",", @cmps), "\n";

# 7. String auto-increment ++ edge cases
my @incs;
{
    no warnings 'numeric';
    for my $init ("a9", "z", "AZ9", "zz", "a09", "99", "09", "!a") {
        my $v = $init;
        $v++;
        push @incs, "$init->$v";
    }
}
print "inc=", join("|", @incs), "\n";

# 8. Comma operator in scalar vs list context
my $cnt = 0;
sub bump { $cnt++; return $cnt * 10; }
my $comma_s = (bump(), bump(), bump() + 5);
my @comma_l = (bump(), bump(), bump() + 5);
print "comma=$comma_s|" . join(",", @comma_l) . "|cnt=$cnt\n";
