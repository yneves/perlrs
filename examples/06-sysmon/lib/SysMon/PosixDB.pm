package SysMon::PosixDB;
use strict;
use warnings;
use Cwd qw(getcwd);

# Live POSIX System Database & Credential Inspector (zero dependencies)

sub collect_users {
    my ($limit) = @_;
    $limit ||= 12;
    my @users;
    setpwent();
    while (my ($name, $pw, $uid, $gid, $quota, $comment, $gcos, $dir, $shell) = getpwent()) {
        push @users, {
            name  => $name,
            uid   => $uid,
            gid   => $gid,
            gcos  => $gcos // '',
            dir   => $dir // '',
            shell => $shell // '',
        };
        last if @users >= $limit;
    }
    endpwent();
    return \@users;
}

sub lookup_user {
    my ($who) = @_;
    if ($who =~ /^\d+$/) {
        my @r = getpwuid($who);
        return @r ? { name => $r[0], uid => $r[2], gid => $r[3], dir => $r[7], shell => $r[8] } : undef;
    }
    my @r = getpwnam($who);
    return @r ? { name => $r[0], uid => $r[2], gid => $r[3], dir => $r[7], shell => $r[8] } : undef;
}

sub collect_groups {
    my ($limit) = @_;
    $limit ||= 12;
    my @groups;
    setgrent();
    while (my ($name, $pw, $gid, $members) = getgrent()) {
        push @groups, { name => $name, gid => $gid, members => $members // '' };
        last if @groups >= $limit;
    }
    endgrent();
    return \@groups;
}

sub lookup_group {
    my ($who) = @_;
    if ($who =~ /^\d+$/) {
        my @r = getgrgid($who);
        return @r ? { name => $r[0], gid => $r[2], members => $r[3] // '' } : undef;
    }
    my @r = getgrnam($who);
    return @r ? { name => $r[0], gid => $r[2], members => $r[3] // '' } : undef;
}

sub collect_protocols {
    my ($limit) = @_;
    $limit ||= 10;
    my @out;
    setprotoent(0);
    while (my ($name, $aliases, $proto) = getprotoent()) {
        push @out, { name => $name, aliases => $aliases // '', proto => $proto };
        last if @out >= $limit;
    }
    endprotoent();
    return \@out;
}

sub collect_services {
    my ($limit) = @_;
    $limit ||= 12;
    my @out;
    setservent(0);
    while (my ($name, $aliases, $port, $proto) = getservent()) {
        push @out, { name => $name, aliases => $aliases // '', port => $port, proto => $proto };
        last if @out >= $limit;
    }
    endservent();
    return \@out;
}

sub collect_hosts_and_nets {
    my @hosts;
    sethostent(0);
    while (my ($name, $aliases, $atype, $len, @addrs) = gethostent()) {
        next unless defined($atype) && $atype == 2 && defined($len) && $len == 4;
        my $al = $aliases // '';
        $al =~ s/\s*#.*$//;
        my $ip = @addrs ? join('.', unpack('C4', $addrs[0])) : '';
        push @hosts, { name => $name, aliases => $al, ip => $ip };
        last if @hosts >= 8;
    }
    endhostent();

    my @nets;
    my %seen_net;
    setnetent(0);
    while (my ($name, $aliases, $atype, $net) = getnetent()) {
        next if $seen_net{$name}++;
        push @nets, { name => $name, aliases => $aliases // '', net => $net };
        last if @nets >= 8;
    }
    endnetent();
    return (\@hosts, \@nets);
}

sub process_snapshot {
    my ($u, $s, $cu, $cs) = times();
    my $login = getlogin();
    my $ppid  = getppid();
    my $pgrp  = getpgrp(0);
    my $prio  = getpriority(0, 0);
    my $now   = time();
    my @lt    = localtime($now);
    my @gt    = gmtime($now);
    my $hash  = crypt('sysmon-ops', 'ab');
    my $tcp_n = getprotobyname('tcp');
    my $tcp_s = getprotobynumber(6);
    my $http  = getservbyname('http', 'tcp');
    my $httpn = getservbyport(80, 'tcp');
    my $lh    = gethostbyname('localhost');
    my $lh_nm = defined($lh) ? gethostbyaddr($lh, 2) : 'localhost';
    my $n1    = getnetbyname('loopback');
    my $n2    = getnetbyaddr(127, 2);

    return {
        pid       => $$,
        ppid      => $ppid,
        pgrp      => $pgrp,
        priority  => $prio,
        login     => defined($login) ? $login : 'daemon',
        cpu_user  => sprintf('%.3f', $u),
        cpu_sys   => sprintf('%.3f', $s),
        cpu_cuser => sprintf('%.3f', $cu),
        cpu_csys  => sprintf('%.3f', $cs),
        local_yr  => $lt[5] + 1900,
        gmt_yr    => $gt[5] + 1900,
        cred_tag  => $hash,
        tcp_proto => ($tcp_n // 6) . '/' . ($tcp_s // 'tcp'),
        http_svc  => ($http // 80) . '/' . ($httpn // 'http'),
        localhost => $lh_nm // 'localhost',
        net_probe => (defined($n1) ? 1 : 0) + (defined($n2) ? 1 : 0),
    };
}

sub inspect_dir_and_fs {
    my ($dir) = @_;
    my $tmp = "$dir/sysmon_probe_$$";
    mkdir($tmp, 0755);
    chmod(0755, $tmp);
    my $f1 = "$tmp/a.tmp";
    open(my $fh, '>', $f1) or return { ok => 0 };
    print $fh "sysmon\n";
    close($fh);

    my @st  = stat($f1);
    my @lst = lstat($f1);

    # Exercise POSIX filesystem builtins: link, symlink, readlink, truncate, umask, utime, chown
    my $f_hard = "$tmp/a_hard.tmp";
    my $f_sym  = "$tmp/a_sym.tmp";
    my $ln_ok  = link($f1, $f_hard) ? 1 : 0;
    my $sl_ok  = symlink($f1, $f_sym) ? 1 : 0;
    my $rl_val = readlink($f_sym) // '';
    my $ut_ok  = utime(1700000000, 1700000000, $f1);
    my $ch_ok  = chown(-1, -1, $f1);
    my $old_um = umask();
    my $um_ret = umask($old_um);
    my $tr_ok  = truncate($f_hard, 3) ? 1 : 0;
    my @st_tr  = stat($f_hard);

    my $prev_cwd = getcwd();
    chdir($tmp);
    my @gl = glob('*.tmp');
    my @gl2 = <*.tmp>;
    chdir($prev_cwd) if defined($prev_cwd) && length($prev_cwd);

    opendir(my $dh, $tmp) or return { ok => 0 };
    my $p0 = telldir($dh);
    my $e1 = readdir($dh);
    my $p1 = telldir($dh);
    my $e2 = readdir($dh);
    rewinddir($dh);
    my $e1b = readdir($dh);
    seekdir($dh, $p1);
    my $e2b = readdir($dh);
    closedir($dh);

    unlink($f_sym, $f_hard, $f1);
    rmdir($tmp);

    # Safe non-destructive priority/pgrp probes (no-op same values)
    eval { setpriority(0, 0, getpriority(0, 0)); };
    eval { setpgrp(0, getpgrp(0)); };

    my $fs_posix_ok = ($ln_ok && $sl_ok && $rl_val eq $f1 && $ut_ok == 1
        && $ch_ok == 1 && defined($old_um) && $um_ret == $old_um
        && $tr_ok && $st_tr[7] == 3) ? 1 : 0;

    return {
        ok       => (($e1 // '') eq ($e1b // '') && ($e2 // '') eq ($e2b // '')
                     && $st[7] == 7 && $lst[7] == 7 && $fs_posix_ok) ? 1 : 0,
        glob_cnt => scalar(@gl),
        p0       => $p0,
        p1       => $p1,
    };
}

1;
