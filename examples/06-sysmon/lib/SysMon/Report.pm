package SysMon::AlertBase;
use strict;
use warnings;
use mro 'c3';

sub new {
    my ($class, $label, $score) = @_;
    my $obj = bless { label => $label, score => $score }, "SysMon::AlertBase";
    return $obj;
}

sub label { return $_[0]->{label}; }
sub trace { return 'base:' . $_[0]->{label}; }

package SysMon::AlertMetric;
use strict;
use warnings;
use mro 'c3';
our @ISA = ('SysMon::AlertBase');
use overload
    '""'     => sub { return $_[0]->{label} . '=' . $_[0]->{score}; },
    '0+'     => sub { return $_[0]->{score}; },
    fallback => 1;

sub create {
    my ($class, $label, $score) = @_;
    return bless { label => $label, score => $score }, "SysMon::AlertMetric";
}

sub trace {
    my $self = shift;
    return 'metric>' . $self->next::method();
}

package SysMon::AuditTie;
use strict;
use warnings;

sub TIEHASH {
    my ($class) = @_;
    return bless { data => {}, writes => 0 }, "SysMon::AuditTie";
}
sub STORE {
    my ($self, $k, $v) = @_;
    $self->{writes}++;
    $self->{data}{$k} = $v;
}
sub FETCH    { return $_[0]->{data}{$_[1]}; }
sub EXISTS   { return exists $_[0]->{data}{$_[1]}; }
sub DELETE   { return delete $_[0]->{data}{$_[1]}; }
sub FIRSTKEY { my $a = scalar keys %{$_[0]->{data}}; return each %{$_[0]->{data}}; }
sub NEXTKEY  { return each %{$_[0]->{data}}; }
sub CLEAR    { %{$_[0]->{data}} = (); }
sub UNTIE    { return 1; }

package SysMon::Report;
use strict;
use warnings;
use feature 'evalbytes';

our $TAG    = 'Y2K-OPS';
our $Z_TEMP = 'resettable';

sub proto_sample ($@) {
    my $head = shift;
    my $wa = wantarray();
    my @cal = caller(0);
    return $wa ? ($head, scalar(@_), $cal[0] // __PACKAGE__) : $head;
}

sub _tail_target {
    my ($x) = @_;
    return "tail:$x";
}

sub tail_bounce {
    goto &_tail_target;
}

sub _jump_next_outer {
    no warnings 'exiting';
    next OUTER_SCAN;
}

sub render_ascii_report {
    my ($rows) = @_;
    $^A = '';
    formline("SYSMON 2000 OPS REPORT [@<<<<<<<<<]\n", $TAG);
    formline("HOST            LOAD    STATUS\n");
    formline("--------------- ------- ----------\n");
    for my $r (@$rows) {
        formline("@<<<<<<<<<<<<<< @###.## @<<<<<<<<<\n", $r->{host}, $r->{load}, $r->{status});
    }
    my $txt = $^A;
    $^A = '';
    return $txt;
}

sub write_format_report {
    my ($path, $host, $load, $status) = @_;
    open(my $out, '>', $path) or return '';
    my ($f_host, $f_load, $f_stat) = ($host, $load, $status);
    format FMT_ROW =
ROW @<<<<<<<<<<<<<< @###.## @<<<<<<<<<
$f_host, $f_load, $f_stat
.
    my $old_sel = select($out);
    local $~ = 'FMT_ROW';
    write();
    select($old_sel);
    close($out);
    open(my $in, '<', $path) or return '';
    local $/;
    my $content = <$in>;
    close($in);
    return $content // '';
}

sub run_workbench_checks {
    my ($dir) = @_;
    # Local dynamic scoping + symbolic lookup + __PACKAGE__
    my $pkg_name = __PACKAGE__;
    my $sym_val;
    {
        local $TAG = 'OPS-LOCAL';
        no strict 'refs';
        my $vname = "${pkg_name}::TAG";
        $sym_val = $$vname;
    }

    # Dynamic method call + C3 MRO + overload
    my $m = SysMon::AlertMetric->create('cpu', 42);
    my $meth = 'trace';
    my $tr = $m->$meth();
    my $str_ov = "$m";

    # Prototype introspection + wantarray + caller + goto &sub
    my $ps = prototype('SysMon::Report::proto_sample');
    my @pl = proto_sample('k', 1, 2);
    my $tb = tail_bounce('ok');

    # Non-local loop control
    my $skipped = 0;
    OUTER_SCAN: for my $i (1..3) {
        if ($i == 2) {
            $skipped++;
            _jump_next_outer();
        }
    }

    # eval STRING + evalbytes + do FILE + qx// + readpipe
    my $ev1 = eval '20 + 22';
    my $ev2 = evalbytes('30 + 12');
    my $do_f = "$dir/sysmon_do_$$.pl";
    open(my $dfh, '>', $do_f) or die $!;
    print $dfh "return 1234;\n";
    close($dfh);
    my $do_v = do $do_f;
    unlink($do_f);
    my $qx_v = `echo qx_ok`;
    chomp($qx_v);
    my $rp_v = readpipe('echo rp_ok');
    chomp($rp_v);

    # DBM persistent store (`dbmopen` / `dbmclose`)
    my $dbm_base = "$dir/sysmon_dbm_$$";
    my %db;
    dbmopen(%db, $dbm_base, 0644) or die "dbmopen: $!";
    $db{alert_host} = 'web01';
    $db{alert_lvl}  = 'OK';
    dbmclose(%db);
    my %db2;
    dbmopen(%db2, $dbm_base, 0644) or die "dbmopen ro: $!";
    my $db_val = $db2{alert_host} // '';
    dbmclose(%db2);
    unlink("$dbm_base.db", "$dbm_base.dir", "$dbm_base.pag");

    # Tie / tied / untie
    my %aud;
    tie %aud, 'SysMon::AuditTie';
    $aud{boot} = 'yes';
    my $is_tied = tied(%aud) ? 1 : 0;
    my $aud_v = $aud{boot};
    untie %aud;

    # format/write + study + lock + reset + import
    my $fmt_f = "$dir/sysmon_fmt_$$.txt";
    my $fmt_out = write_format_report($fmt_f, 'db01', 1.25, 'UP');
    unlink($fmt_f);
    my $st_buf = 'sysmon-study';
    study($st_buf);
    lock($st_buf);
    $Z_TEMP = 'set';
    reset 'Z';
    my $rst_ok = defined($Z_TEMP) ? 0 : 1;
    my $imp_ok = 1;
    if (0) { import(); }

    return {
        ok      => ($sym_val eq 'OPS-LOCAL' && $tr eq 'metric>base:cpu' && $str_ov eq 'cpu=42'
                    && ($ps // '') eq '$@' && $pl[1] == 2 && $tb eq 'tail:ok' && $skipped == 1
                    && $ev1 == 42 && $ev2 == 42 && $do_v == 1234 && $qx_v eq 'qx_ok' && $rp_v eq 'rp_ok'
                    && $db_val eq 'web01' && $is_tied == 1 && $aud_v eq 'yes'
                    && $fmt_out =~ /ROW db01/ && $rst_ok == 1 && $imp_ok) ? 1 : 0,
        trace   => $tr,
        dbm_val => $db_val,
        fmt_out => $fmt_out,
    };
}

1;
