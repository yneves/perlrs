package SysMon::TextMath;
use strict;
use warnings;
use feature 'switch', 'fc', 'say', 'current_sub';
no warnings 'experimental::smartmatch';

# Signal math, string/byte analytics, slices, regex & control-flow exerciser

sub _pair_list { return ('p1', 'p2', 'p3'); }

sub run_analytics {
    # Math builtins & operators: abs, sin, cos, atan2, exp, sqrt, srand, oct, **, ~, <<, xor
    srand(42);
    my $r1 = rand(10);
    my $a  = abs(-7.5);
    my $s  = sin(0.0) + cos(0.0);
    my $at = atan2(1, 1);
    my $ex = exp(0.0);
    my $sq = sqrt(49);
    my $oc = oct('0755');
    my $pw = 2 ** 10;
    my $bn = (~0) & 0xFF;
    my $sl = 3 << 4;
    my $xr = (1 xor 0) ? 1 : 0;
    my $up = +$sl;
    my $cref = \(42);

    # String case modes (\u \l \U \L \E) & string builtins (lcfirst, ucfirst, fc, rindex, reverse, chomp)
    my ($w1, $w2, $w3, $w4) = ('alpha', 'BETA', 'gamma', 'DELTA');
    my $cased = "\u$w1-\l$w2-\U$w3\E-\L$w4\E";
    my $lcf = lcfirst('SysMon');
    my $ucf = ucfirst('sysMon');
    my $fcf = fc('SysMon');
    my $ri  = rindex('a/b/c/d', '/');
    my $rev = reverse('1234');
    my $ln  = "line\n";
    chomp($ln);

    # String ordering ops: lt, le, gt, ge
    my $ord_ok = (('a' lt 'b') && ('a' le 'a') && ('z' gt 'a') && ('z' ge 'z')) ? 1 : 0;

    # Lexical `use bytes;` -> ConcatBytes & StrEqBytes
    my $bytes_ok = 0;
    {
        use bytes;
        my $bx = 'hi';
        my $by = '!';
        my $bz = $bx . $by;
        $bytes_ok = ($bz eq 'hi!') ? 1 : 0;
    }

    # Dynamic qr//, dynamic match, dynamic s///ge, pos() lvalue & rvalue
    my $pat = 'err';
    my $rx  = qr/$pat/i;
    my $hit = ('ERR:42' =~ $rx) ? 1 : 0;
    my $buf = 'foo bar foo';
    my $sp  = 'foo';
    $buf =~ s/$sp/uc($&)/ge;
    my $scan = 'abc123def';
    pos($scan) = 3;
    my $p_cur = pos($scan);

    # Slices, KV slices, SliceAssign, SliceDelete, HashToList, NewHashFromList, ListBufTailToArray, PopListTo
    my %h = (a => 1, b => 2, c => 3, d => 4);
    my @ks = ('a', 'b');
    @h{@ks} = (10, 20);
    my @kv = %h{@ks};
    my $last_sl = @h{@ks};
    my @dl = delete @h{'c', 'd'};
    my %h2 = (%h);
    my $href = { %h2 };
    my @flat = (%h2);
    my ($head, @tail) = _pair_list();
    my ($p1, $p2) = _pair_list();
    my $sr = \$head;

    # HashIncConcat2 & HashIncConcatConst
    my %cnt;
    my ($k1, $k2) = ('web', '200');
    $cnt{"$k1:$k2"}++;
    $cnt{"p:$k1"}++;

    # SplitLitToArray & SplitSpaceToArray
    my @sp1 = split(/,/, 'x,y,z');
    my @sp2 = split(' ', '  one   two  three ');

    # Splice, each, exists, delete, defined, scalar (including CallBuiltin paths)
    my @arr = (1, 2, 3, 4);
    my @sp_rm = splice(@arr, 1, 2, 99);
    my ($ek, $ev) = each(%h2);
    my $ex_h = exists($h2{a}) ? 1 : 0;
    my $del_h = delete($h2{b});
    my $def_ok = defined() ? 1 : 0; # 0-arg defined($_) -> CallBuiltin::Defined
    my $sc_h = scalar(%h2);         # hash scalar -> CallBuiltin::Scalar

    # given / when / default / break / continue + arrayref smartmatch (Op::SmartMatch)
    my $cls = '';
    {
        no warnings 'numeric';
        for my $item (10, 'err_disk', 'misc') {
            given ($item) {
                when ([10, 20])   { $cls .= 'N'; continue; }
                when (10)         { $cls .= '+'; }
                when (/^err_/)    { $cls .= 'E'; }
                default           { $cls .= 'O'; break; }
            }
        }
    }

    # printf / say / warn to in-memory or suppressed handle
    my $mem = '';
    open(my $mfh, '>', \$mem);
    printf $mfh "v=%d ", $pw;
    say $mfh "ok";
    close($mfh);
    {
        local $SIG{__WARN__} = sub {};
        warn "sysmon diagnostic check\n";
    }

    # __SUB__ self-recursive anonymous subroutine (emits Op::LoadCurrentSub)
    my $fact = sub {
        my ($n) = @_;
        return $n <= 1 ? 1 : $n * __SUB__->($n - 1);
    };
    my $f5 = $fact->(5);

    return {
        ok => ($a == 7.5 && $s == 1.0 && $at > 0.7 && $ex == 1.0 && $sq == 7 && $oc == 493
               && $pw == 1024 && $bn == 255 && $sl == 48 && $xr == 1 && $f5 == 120
               && $cased eq 'Alpha-bETA-GAMMA-delta' && $lcf eq 'sysMon' && $ucf eq 'SysMon'
               && $fcf eq 'sysmon' && $ri == 5 && $rev eq '4321' && $ln eq 'line'
               && $ord_ok && $bytes_ok && $hit && $buf eq 'FOO bar FOO' && $p_cur == 3
               && scalar(@kv) == 4 && $last_sl == 20 && $$cref == 42 && $up == 48 && scalar(@dl) == 2 && ref($href) eq 'HASH' && scalar(@flat) == 4
               && $$sr eq 'p1' && scalar(@tail) == 2 && $p2 eq 'p2'
               && $cnt{'web:200'} == 1 && $cnt{'p:web'} == 1
               && scalar(@sp1) == 3 && scalar(@sp2) == 3 && scalar(@sp_rm) == 2
               && defined($ek) && $ex_h && $del_h == 20 && $cls eq 'N+EO'
               && $mem eq "v=1024 ok\n") ? 1 : 0,
        cased  => $cased,
        cls    => $cls,
        r1     => sprintf('%.2f', $r1),
        sc_h   => $sc_h ? 1 : 0,
        def_ok => $def_ok,
    };
}

1;
