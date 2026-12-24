package SysMon::LowLevel;
use strict;
use warnings;
use Fcntl qw(F_GETFL);
use Socket qw(AF_INET AF_UNIX SOCK_STREAM SOL_SOCKET SO_REUSEADDR pack_sockaddr_in inet_aton);

# Low-level POSIX File I/O, Socket, Process, and SysV IPC Diagnostics

sub run_io_and_sockets {
    my ($dir) = @_;

    # 1. File open / seek / tell / read / getc / eof / select
    my $f = "$dir/sysmon_ll_$$.dat";
    open(my $wfh, '>', $f) or return { ok => 0 };
    print $wfh "ABCDEFGH";
    close($wfh);

    open(my $rfh, '<', $f) or return { ok => 0 };
    my $fl_flags = fcntl($rfh, F_GETFL, 0);
    my $c0 = getc($rfh);
    seek($rfh, 3, 0);
    my $pos = tell($rfh);
    my $chunk = '';
    read($rfh, $chunk, 3);
    my $eof1 = eof($rfh) ? 1 : 0;
    my $tail = '';
    read($rfh, $tail, 16);
    my $eof2 = eof($rfh) ? 1 : 0;
    close($rfh);
    unlink($f);

    # 2. Raw TCP socket / bind / listen / getsockname / connect / accept / getpeername /
    #    getsockopt / send / recv / shutdown + socketpair
    socket(my $srv, AF_INET, SOCK_STREAM, 0) or return { ok => 0 };
    setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, pack('i', 1));
    my $optv = getsockopt($srv, SOL_SOCKET, SO_REUSEADDR);
    bind($srv, pack_sockaddr_in(0, inet_aton('127.0.0.1'))) or return { ok => 0 };
    listen($srv, 8) or return { ok => 0 };
    my $sname = getsockname($srv);
    my ($port) = unpack('x2n', $sname);

    socket(my $cli, AF_INET, SOCK_STREAM, 0) or return { ok => 0 };
    connect($cli, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) or return { ok => 0 };
    accept(my $acc, $srv) or return { ok => 0 };
    my $pname = getpeername($acc);
    send($cli, 'PING', 0);
    my $got = '';
    recv($acc, $got, 16, 0);
    shutdown($cli, 1);
    close($cli);
    close($acc);
    close($srv);

    # Unix socketpair
    socketpair(my $sp1, my $sp2, AF_UNIX, SOCK_STREAM, 0);
    syswrite($sp1, 'SP');
    my $sp_buf = '';
    sysread($sp2, $sp_buf, 8);
    close($sp1);
    close($sp2);

    # 3. Process / timer / system / fork / wait / sleep / alarm
    my $sys_rc = system('true');
    sleep(0);
    my $prev_al = alarm(0);
    my $pid = fork();
    if (defined($pid) && $pid == 0) {
        exit(0);
    }
    my $reaped = defined($pid) ? wait() : -1;

    # 4. Safe SysV IPC & low-level OS syscall probes (non-fatal if sandbox/kernel denies)
    my $ipc_probed = 0;
    {
        my $shmid = shmget(0, 64, 0600 | 01000); # IPC_PRIVATE, IPC_CREAT
        if (defined($shmid)) {
            shmwrite($shmid, "SYSMON", 0, 6);
            my $sbuf = '';
            shmread($shmid, $sbuf, 0, 6);
            shmctl($shmid, 0, undef); # IPC_RMID = 0
            $ipc_probed++ if $sbuf eq 'SYSMON';
        }
        my $semid = semget(0, 1, 0600 | 01000);
        if (defined($semid)) {
            semctl($semid, 0, 16, 1); # SETVAL or no-op
            eval { semop($semid, pack('s3', 0, 0, 04000)); };
            semctl($semid, 0, 0, 0);  # IPC_RMID
            $ipc_probed++;
        }
        my $msqid = msgget(0, 0600 | 01000);
        if (defined($msqid)) {
            msgsnd($msqid, pack('l!a4', 1, 'PING'), 04000);
            my $mbuf = '';
            msgrcv($msqid, $mbuf, 16, 1, 04000);
            msgctl($msqid, 0, undef);
            $ipc_probed++;
        }
        # ioctl & syscall & chroot probes (safe non-destructive paths)
        my $ibuf = pack('i', 0);
        {
            no warnings 'closed';
            eval { ioctl($rfh, 0, $ibuf); };
        }
        my $getpid_nr = ($^O eq 'darwin') ? 20 : 39;
        eval { syscall($getpid_nr); };
        eval { chroot('/nonexistent_sysmon_jail_000'); };
    }

    return {
        ok         => (defined($fl_flags) && $c0 eq 'A' && $pos == 3 && $chunk eq 'DEF' && $eof1 == 0 && $eof2 == 1
                       && defined($optv) && defined($pname) && $got eq 'PING' && $sp_buf eq 'SP'
                       && $sys_rc == 0 && $reaped > 0 && defined($prev_al)) ? 1 : 0,
        port       => $port,
        ipc_probed => $ipc_probed,
    };
}

# Guarded destructive-process helpers (compiled to real bytecode; never invoked in normal run)
sub _guarded_exec_or_dump {
    my ($mode, @cmd) = @_;
    if ($mode eq 'exec' && @cmd) {
        exec(@cmd);
    }
    if ($mode eq 'dump') {
        CORE::dump();
    }
    return 0;
}

1;
