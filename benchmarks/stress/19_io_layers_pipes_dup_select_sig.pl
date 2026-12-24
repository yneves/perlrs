use strict;
use warnings;
use Fcntl qw(O_RDWR O_CREAT O_TRUNC SEEK_SET SEEK_END);

my $parent_pid = $$;
my $base = "/tmp/perlrs_stress19_$$";
my @cleanup = (
    "$base.txt", "$base.rw", "$base.utf8", "$base.raw",
    "$base.sys", "$base.dup", "$base.pout"
);
END {
    if ($$ == $parent_pid) {
        unlink $_ for @cleanup;
    }
}

# 1. open 2-arg & 3-arg (<, >, >>, +<, +>), seek/tell/eof/getc/read/readline
open(my $f2w, ">$base.txt") or die "2arg write: $!";
print $f2w "alpha\n";
close $f2w;

open(my $f3a, ">>", "$base.txt") or die "3arg append: $!";
print $f3a "beta\ngamma\n";
close $f3a;

open(my $f2r, "<$base.txt") or die "2arg read: $!";
my $c1 = getc($f2r);
my $chunk = "";
my $nrd = read($f2r, $chunk, 4);
my $pos_after_read = tell($f2r);
seek($f2r, 6, 0);
my $l2 = readline($f2r);
chomp $l2;
my $eof_mid = eof($f2r) ? 1 : 0;
my $l3 = <$f2r>;
chomp $l3;
my $eof_end = eof($f2r) ? 1 : 0;
close $f2r;
print "io_basic=$c1:$nrd:$chunk:$pos_after_read:$l2:$eof_mid:$l3:$eof_end\n";

open(my $f_pw, "+>", "$base.rw") or die "+> failed: $!";
print $f_pw "123456";
seek($f_pw, 2, 0);
print $f_pw "XY";
seek($f_pw, 0, 0);
my $rw1 = <$f_pw>;
close $f_pw;

open(my $f_pr, "+<", "$base.rw") or die "+< failed: $!";
seek($f_pr, 4, 0);
print $f_pr "ZW";
seek($f_pr, 0, 0);
my $rw2 = <$f_pr>;
close $f_pr;
print "io_rw=$rw1|$rw2\n";

# 2. binmode :utf8 and :raw
open(my $uw, ">", "$base.utf8") or die $!;
binmode($uw, ":utf8");
print $uw "caf\x{e9}\n";
close $uw;

open(my $ur_u, "<", "$base.utf8") or die $!;
binmode($ur_u, ":utf8");
my $line_u = <$ur_u>;
chomp $line_u;
close $ur_u;

open(my $ur_r, "<", "$base.utf8") or die $!;
binmode($ur_r, ":raw");
my $line_r = <$ur_r>;
chomp $line_r;
close $ur_r;

open(my $rw_bin, ">", "$base.raw") or die $!;
binmode($rw_bin, ":raw");
print $rw_bin "\xFF\x00\x80";
close $rw_bin;

open(my $rr_bin, "<", "$base.raw") or die $!;
binmode($rr_bin, ":raw");
my $bin_in = "";
read($rr_bin, $bin_in, 10);
close $rr_bin;
print "layers=ulen:" . length($line_u) . ":rlen:" . length($line_r)
    . ":bin:" . unpack("H*", $bin_in) . "\n";

# 3. sysopen / sysread / syswrite / sysseek / fileno
sysopen(my $sfh, "$base.sys", O_RDWR | O_CREAT | O_TRUNC, 0600) or die "sysopen: $!";
my $fno_ok = (defined(fileno($sfh)) && fileno($sfh) > 2) ? 1 : 0;
my $sw_n = syswrite($sfh, "ABCDEFGH", 8);
my $sk1 = sysseek($sfh, 2, SEEK_SET);
my $sbuf = "";
my $sr_n = sysread($sfh, $sbuf, 4);
my $sk2 = sysseek($sfh, 0, SEEK_END);
close $sfh;
print "sysio=$fno_ok:$sw_n:$sk1:$sr_n:$sbuf:$sk2\n";

# 4. dup (>& and <& handle/fd dup)
open(my $d_orig, ">", "$base.dup") or die $!;
{
    open(my $d_dup, ">&", $d_orig) or die "dup > failed: $!";
    select((select($d_orig), $| = 1)[0]);
    select((select($d_dup),  $| = 1)[0]);
    print $d_orig "from_orig|";
    print $d_dup  "from_dup\n";
    close $d_dup;
}
close $d_orig;

open(my $dr_orig, "<", "$base.dup") or die $!;
open(my $dr_dup_h, "<&", $dr_orig) or die "dup <& handle failed: $!";
my $dup_line1 = <$dr_dup_h>;
chomp $dup_line1;
close $dr_dup_h;

seek($dr_orig, 0, 0);
my $fd_num = fileno($dr_orig);
open(my $dr_dup, "<&=$fd_num") or die "dup <& fd failed: $!";
my $dup_line2 = <$dr_dup>;
chomp $dup_line2;
close $dr_dup;
print "dup=$dup_line1|$dup_line2\n";

# 5. pipe(), 1-arg select($fh), and 4-arg select($rout, $wout, $eout, $timeout) with vec
pipe(my $pr, my $pw) or die "pipe: $!";
my $old_fh = select($pw);
$| = 1;
print "via_select\n";
select($old_fh);

my $rin = "";
vec($rin, fileno($pr), 1) = 1;
my $rout = $rin;
my $n_ready = select($rout, undef, undef, 0.05);
my $ready_bit = vec($rout, fileno($pr), 1);
my $p_line = <$pr>;
chomp $p_line;

my $rout2 = $rin;
my $n_empty = select($rout2, undef, undef, 0.01);
close $pr;
close $pw;
print "pipe_sel=$n_ready:$ready_bit:$p_line:$n_empty\n";

# 6. Forking pipes: open -| and open |-
open(my $pin, "-|", "/bin/sh", "-c", "printf 'child_out\n'") or die "-| failed: $!";
my $pin_line = <$pin>;
chomp $pin_line;
close $pin;

open(my $pout, "|-", "/bin/sh", "-c", "cat > '$base.pout'") or die "|- failed: $!";
print $pout "parent_to_child\n";
close $pout;

open(my $pout_r, "<", "$base.pout") or die $!;
my $pout_line = <$pout_r>;
chomp $pout_line;
close $pout_r;
print "pipe_open=$pin_line|$pout_line\n";

# 7. %SIG (USR1, ALRM, CHLD) + kill + alarm
my ($got_usr1, $got_alrm, $got_chld) = (0, 0, 0);
{
    local $SIG{USR1} = sub { $got_usr1++ };
    local $SIG{ALRM} = sub { $got_alrm++ };
    local $SIG{CHLD} = sub { $got_chld++ };

    kill 'USR1', $$;
    alarm(5);
    my $rem = alarm(0);
    my $alrm_rem_ok = ($rem > 0) ? 1 : 0;
    kill 'ALRM', $$;

    my $cpid = fork();
    die "fork: $!" unless defined $cpid;
    if ($cpid == 0) {
        exit 0;
    }
    my $wp = waitpid($cpid, 0);
    for (1 .. 20) {
        last if $got_chld;
        select(undef, undef, undef, 0.005);
    }
    my $reaped_ok = ($wp == $cpid && ($? >> 8) == 0) ? 1 : 0;
    print "sig=$got_usr1:$alrm_rem_ok:$got_alrm:$got_chld:$reaped_ok\n";
}

# 8. qx// + $? + $!
my $qx_ok = qx(/bin/sh -c 'printf "qx_done"');
my $rc_0 = $? >> 8;
my $qx_fail = qx(/bin/sh -c 'exit 7');
my $rc_7 = $? >> 8;
my $enoent_ok = (!open(my $nope, "<", "/tmp/perlrs_no_such_file_${$}_z") && ($! + 0) > 0 && length($!) > 0) ? 1 : 0;
print "qx=$qx_ok:$rc_0:$rc_7:enoent=$enoent_ok\n";
