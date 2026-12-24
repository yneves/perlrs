use strict;
use warnings;

$| = 1;

$SIG{ALRM} = sub { die "timeout in 24_multiprocess\n" };
alarm(15);

# 1. Parent-child bidirectional pipe() IPC
{
    pipe(my $p2c_r, my $p2c_w) or die "pipe p2c: $!";
    pipe(my $c2p_r, my $c2p_w) or die "pipe c2p: $!";
    select((select($p2c_w), $| = 1)[0]);
    select((select($c2p_w), $| = 1)[0]);

    my $pid = fork();
    die "fork 1 failed: $!" unless defined $pid;

    if ($pid == 0) {
        close $p2c_w;
        close $c2p_r;
        while (my $line = <$p2c_r>) {
            chomp $line;
            my ($tag, $n) = split /:/, $line;
            print $c2p_w uc($tag) . ":" . ($n * 10) . "\n";
        }
        close $p2c_r;
        close $c2p_w;
        exit(0);
    }

    close $p2c_r;
    close $c2p_w;
    for my $i (1 .. 4) {
        print $p2c_w "item$i:$i\n";
    }
    close $p2c_w;

    my @replies;
    while (my $r = <$c2p_r>) {
        chomp $r;
        push @replies, $r;
    }
    close $c2p_r;
    my $reaped = waitpid($pid, 0);
    my $rc = $? >> 8;
    print "bidir=", ($reaped == $pid ? 1 : 0), ":rc=$rc:", join(",", @replies), "\n";
}

# 2. 4-worker parallel fan-out + waitpid($pid, 0) + $? >> 8 + wait()
{
    my @pipes_r;
    my @pids;
    for my $w (0 .. 3) {
        pipe(my $r, my $wr) or die "worker pipe: $!";
        select((select($wr), $| = 1)[0]);
        my $pid = fork();
        die "worker fork: $!" unless defined $pid;
        if ($pid == 0) {
            close $r;
            close $_ for @pipes_r;
            my $sum = 0;
            $sum += ($w * 100 + $_) for (1 .. 25);
            print $wr "w$w=$sum\n";
            close $wr;
            exit(20 + $w);
        }
        close $wr;
        push @pipes_r, $r;
        push @pids, $pid;
    }

    my @w_out;
    my @w_rc;
    for my $w (0 .. 3) {
        my $r = $pipes_r[$w];
        my $line = <$r>;
        chomp $line if defined $line;
        close $r;
        my $rp = waitpid($pids[$w], 0);
        die "waitpid mismatch" if $rp != $pids[$w];
        push @w_out, $line;
        push @w_rc, ($? >> 8);
    }

    # Also test bare wait()
    my $wpid = fork();
    die "wait fork: $!" unless defined $wpid;
    if ($wpid == 0) {
        exit(7);
    }
    my $got_wait = wait();
    my $wait_rc = $? >> 8;
    print "fanout=", join(",", @w_out), "|rcs=", join(",", @w_rc),
          "|wait=", ($got_wait == $wpid ? 1 : 0), ":$wait_rc\n";
}

# 3. Forking open("-|") and open("|-")
{
    my $pid_in = open(my $fh_in, "-|");
    die "open -|: $!" unless defined $pid_in;
    if ($pid_in == 0) {
        print "pipe_out_a\n";
        print "pipe_out_b\n";
        exit(0);
    }
    my @got_in = map { s/\n$//r } <$fh_in>;
    close $fh_in;
    my $rc_in = $? >> 8;

    pipe(my $ack_r, my $ack_w) or die "ack pipe: $!";
    select((select($ack_w), $| = 1)[0]);
    my $pid_out = open(my $fh_out, "|-");
    die "open |-: $!" unless defined $pid_out;
    if ($pid_out == 0) {
        close $ack_r;
        my @lines;
        while (my $ln = <STDIN>) {
            chomp $ln;
            push @lines, uc($ln);
        }
        print $ack_w join("+", @lines) . "\n";
        close $ack_w;
        exit(0);
    }
    close $ack_w;
    select((select($fh_out), $| = 1)[0]);
    print $fh_out "one\ntwo\nthree\n";
    close $fh_out;
    my $rc_out = $? >> 8;
    my $ack_line = <$ack_r>;
    chomp $ack_line if defined $ack_line;
    close $ack_r;

    print "fork_open=in:$rc_in:", join(",", @got_in), "|out:$rc_out:$ack_line\n";
}

# 4. Cross-process kill 'USR1', $pid with %SIG{USR1} & pipe sync
{
    pipe(my $ready_r, my $ready_w) or die "ready pipe: $!";
    pipe(my $ack_r, my $ack_w) or die "ack pipe: $!";
    my $got_sig = 0;

    my $pid = fork();
    die "sig fork: $!" unless defined $pid;
    if ($pid == 0) {
        close $ready_r;
        close $ack_r;
        $SIG{USR1} = sub { $got_sig++; };
        syswrite($ready_w, "R\n");
        close $ready_w;
        # Wait safely for USR1 without racy fixed sleep
        for (1 .. 500) {
            last if $got_sig > 0;
            select(undef, undef, undef, 0.01);
        }
        syswrite($ack_w, "SIG:$got_sig\n");
        close $ack_w;
        exit($got_sig > 0 ? 0 : 1);
    }

    close $ready_w;
    close $ack_w;
    my $ready = <$ready_r>;
    close $ready_r;
    die "child not ready" unless defined $ready && $ready =~ /^R/;

    kill 'USR1', $pid or die "kill USR1: $!";
    my $ack = <$ack_r>;
    chomp $ack if defined $ack;
    close $ack_r;
    waitpid($pid, 0);
    my $rc = $? >> 8;
    print "signal=rc:$rc|$ack\n";
}

alarm(0);
