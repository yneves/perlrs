package BugMill::DB;

use strict;
use warnings;
use Fcntl qw(O_RDWR O_CREAT O_APPEND O_TRUNC SEEK_SET SEEK_END);
use File::Path qw(make_path);

# Binary magic constants
use constant BUG_MAGIC     => 'BM01';
use constant WAL_MAGIC     => 'BWA1';
use constant BUG_HDR_LEN   => 28; # a4 N C4 N4
use constant WAL_HDR_LEN   => 20; # a4 N4

our @STATUSES = ('NEW', 'ASSIGNED', 'RESOLVED', 'VERIFIED', 'CLOSED', 'REOPENED');
our %STATUS_TO_CODE = map { $STATUSES[$_] => $_ } (0 .. $#STATUSES);
our %CODE_TO_STATUS = map { $_ => $STATUSES[$_] } (0 .. $#STATUSES);

our @PRIORITIES = ('P1', 'P2', 'P3', 'P4', 'P5');
our %PRIO_TO_CODE = ( P1 => 1, P2 => 2, P3 => 3, P4 => 4, P5 => 5 );
our %CODE_TO_PRIO = ( 1 => 'P1', 2 => 'P2', 3 => 'P3', 4 => 'P4', 5 => 'P5' );

our @SEVERITIES = ('blocker', 'critical', 'major', 'normal', 'enhancement');
our %SEV_TO_CODE = ( blocker => 1, critical => 2, major => 3, normal => 4, enhancement => 5 );
our %CODE_TO_SEV = ( 1 => 'blocker', 2 => 'critical', 3 => 'major', 4 => 'normal', 5 => 'enhancement' );

our @COMPONENTS = ('VM', 'Parser', 'Regex', 'GC', 'Networking', 'Stdlib');
our %VALID_COMPONENT = map { $_ => 1 } @COMPONENTS;

sub statuses   { return @STATUSES; }
sub priorities { return @PRIORITIES; }
sub severities { return @SEVERITIES; }
sub components { return @COMPONENTS; }

our %OPEN_STATUS = (
    NEW      => 1,
    ASSIGNED => 1,
    REOPENED => 1,
);

# Strict Bugzilla 2.16 workflow state machine
our %WORKFLOW = (
    NEW      => [ 'NEW', 'ASSIGNED', 'RESOLVED' ],
    ASSIGNED => [ 'ASSIGNED', 'NEW', 'RESOLVED' ],
    RESOLVED => [ 'RESOLVED', 'VERIFIED', 'REOPENED' ],
    VERIFIED => [ 'VERIFIED', 'CLOSED', 'REOPENED' ],
    CLOSED   => [ 'CLOSED', 'REOPENED' ],
    REOPENED => [ 'REOPENED', 'ASSIGNED', 'RESOLVED' ],
);

# Pure-Perl IEEE 802.3 CRC32 lookup table
my @CRC_TABLE;
for my $n (0 .. 255) {
    my $c = $n;
    for (0 .. 7) {
        $c = ($c & 1) ? (0xEDB88320 ^ ($c >> 1)) : ($c >> 1);
    }
    $CRC_TABLE[$n] = $c;
}

sub crc32 {
    my ($data) = @_;
    my $c = 0xFFFFFFFF;
    my $len = length($data);
    for (my $i = 0; $i < $len; $i++) {
        $c = $CRC_TABLE[($c ^ ord(substr($data, $i, 1))) & 0xFF] ^ ($c >> 8);
    }
    return ($c ^ 0xFFFFFFFF) & 0xFFFFFFFF;
}

sub _html_escape {
    my ($s) = @_;
    return '' unless defined $s;
    return $s if $s !~ /[&<>"']/;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

sub _populate_cached_fields {
    my ($bug) = @_;
    $bug->{title_html}     = _html_escape($bug->{title});
    $bug->{component_html} = _html_escape($bug->{component});
    $bug->{assignee_html}  = _html_escape($bug->{assignee});
    $bug->{reporter_html}  = _html_escape($bug->{reporter});
    $bug->{milestone_html} = _html_escape($bug->{milestone});
    $bug->{desc_html}      = _html_escape($bug->{description});
    my $tags = $bug->{tags} || [];
    if (@$tags) {
        my $te = _html_escape(join(', ', @$tags));
        $bug->{tags_esc}  = $te;
        $bug->{tags_html} = ' <span class="muted">[' . $te . ']</span>';
    } else {
        $bug->{tags_esc}  = '';
        $bug->{tags_html} = '';
    }
    my $c_utc = format_utc($bug->{created_ts});
    my $u_utc = ($bug->{updated_ts} == $bug->{created_ts}) ? $c_utc : format_utc($bug->{updated_ts});
    $bug->{created_utc}  = $c_utc;
    $bug->{updated_utc}  = $u_utc;
    $bug->{updated_date} = substr($u_utc, 0, 10);
    for my $cm (@{ $bug->{comments} || [] }) {
        $cm->{utc} = format_utc($cm->{ts}) unless defined $cm->{utc};
    }
    return $bug;
}

sub format_utc {
    my ($epoch) = @_;
    $epoch = 0 unless defined $epoch;
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    return sprintf('%04d-%02d-%02d %02d:%02d:%02d UTC',
        $year + 1900, $mon + 1, $mday, $hour, $min, $sec);
}

sub format_date {
    my ($epoch) = @_;
    $epoch = 0 unless defined $epoch;
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    return sprintf('%04d-%02d-%02d', $year + 1900, $mon + 1, $mday);
}

sub allowed_transitions {
    my ($status) = @_;
    my $list = $WORKFLOW{$status};
    return $list ? [ @$list ] : [];
}

sub is_valid_transition {
    my ($from, $to) = @_;
    my $list = $WORKFLOW{$from};
    return 0 unless $list;
    for my $s (@$list) {
        return 1 if $s eq $to;
    }
    return 0;
}

sub _pack_str {
    my ($s) = @_;
    $s = '' unless defined $s;
    return pack('N', length($s)) . $s;
}

sub _unpack_str {
    my ($buf_ref, $pos_ref) = @_;
    my $len = length($$buf_ref);
    die "Truncated string length" if $$pos_ref + 4 > $len;
    my $slen = unpack('N', substr($$buf_ref, $$pos_ref, 4));
    $$pos_ref += 4;
    die "Truncated string data" if $$pos_ref + $slen > $len;
    my $val = substr($$buf_ref, $$pos_ref, $slen);
    $$pos_ref += $slen;
    return $val;
}

sub _tokenize {
    my ($text) = @_;
    return () unless defined $text && length($text);
    my $lc = lc($text);
    my %seen;
    my @toks;
    while ($lc =~ /([a-z0-9_]{2,})/g) {
        my $t = $1;
        if (!$seen{$t}++) {
            push @toks, $t;
        }
    }
    return @toks;
}

sub new {
    my ($class, %args) = @_;
    my $dir = $args{data_dir} || die("BugMill::DB requires data_dir");
    make_path($dir) unless -d $dir;

    my $self = {
        data_dir    => $dir,
        bugs_path   => "$dir/bugs.bin",
        wal_path    => "$dir/audit.wal",
        bugs_fh     => undef,
        wal_fh      => undef,
        bugs        => {},
        audit       => {},
        next_id     => 1,
        record_cnt  => 0,
        wal_cnt     => 0,
        epoch       => 1,
        idx         => {
            status    => {},
            priority  => {},
            severity  => {},
            component => {},
            assignee  => {},
            milestone => {},
            tag       => {},
            word      => {},
        },
    };
    bless $self, $class;
    $self->_open_and_load();
    if (scalar(keys %{ $self->{bugs} }) == 0 && !$args{no_seed}) {
        $self->_seed_initial_bugs();
    }
    return $self;
}

sub epoch {
    return $_[0]->{epoch};
}

sub close {
    my ($self) = @_;
    if ($self->{bugs_fh}) {
        close($self->{bugs_fh});
        $self->{bugs_fh} = undef;
    }
    if ($self->{wal_fh}) {
        close($self->{wal_fh});
        $self->{wal_fh} = undef;
    }
}

sub _syswrite_all {
    my ($fh, $buf) = @_;
    my $len = length($buf);
    my $off = 0;
    while ($off < $len) {
        my $n = syswrite($fh, $buf, $len - $off, $off);
        die "syswrite failed: $!" unless defined $n && $n > 0;
        $off += $n;
    }
    return $off;
}

sub _sysread_exact {
    my ($fh, $need) = @_;
    my $buf = '';
    while (length($buf) < $need) {
        my $chunk = '';
        my $r = sysread($fh, $chunk, $need - length($buf));
        die "sysread failed: $!" unless defined $r;
        last if $r == 0;
        $buf .= $chunk;
    }
    return $buf;
}

sub _open_and_load {
    my ($self) = @_;
    sysopen(my $bfh, $self->{bugs_path}, O_RDWR | O_CREAT)
        or die "Cannot open $self->{bugs_path}: $!";
    binmode($bfh);
    $self->{bugs_fh} = $bfh;

    sysopen(my $wfh, $self->{wal_path}, O_RDWR | O_CREAT)
        or die "Cannot open $self->{wal_path}: $!";
    binmode($wfh);
    $self->{wal_fh} = $wfh;

    # Load bugs.bin sequentially
    sysseek($bfh, 0, SEEK_SET);
    while (1) {
        my $hdr = _sysread_exact($bfh, BUG_HDR_LEN);
        last if length($hdr) == 0;
        die "Corrupt bug header in $self->{bugs_path}" if length($hdr) < BUG_HDR_LEN;

        my ($magic, $bug_id, $st_c, $pr_c, $sv_c, $flags, $created, $updated, $crc, $plen)
            = unpack('a4 N C4 N4', $hdr);
        die "Bad bug magic '$magic' in $self->{bugs_path}" if $magic ne BUG_MAGIC;

        my $payload = _sysread_exact($bfh, $plen);
        die "Truncated bug payload for #$bug_id" if length($payload) < $plen;

        my $check_blob = pack('N C4 N3', $bug_id, $st_c, $pr_c, $sv_c, $flags, $created, $updated, $plen) . $payload;
        my $calc_crc = crc32($check_blob);
        die sprintf("CRC32 mismatch on bug #%d (stored=%08x calc=%08x)", $bug_id, $crc, $calc_crc)
            if $calc_crc != $crc;

        my $bug = $self->_decode_bug_payload($bug_id, $st_c, $pr_c, $sv_c, $created, $updated, \$payload);
        if (exists $self->{bugs}{$bug_id}) {
            $self->_unindex_bug($self->{bugs}{$bug_id});
        }
        $self->{bugs}{$bug_id} = $bug;
        $self->_index_bug($bug);
        $self->{record_cnt}++;
        if ($bug_id >= $self->{next_id}) {
            $self->{next_id} = $bug_id + 1;
        }
    }

    # Load audit.wal sequentially
    sysseek($wfh, 0, SEEK_SET);
    while (1) {
        my $hdr = _sysread_exact($wfh, WAL_HDR_LEN);
        last if length($hdr) == 0;
        die "Corrupt WAL header in $self->{wal_path}" if length($hdr) < WAL_HDR_LEN;

        my ($magic, $bug_id, $ts, $crc, $plen) = unpack('a4 N4', $hdr);
        die "Bad WAL magic '$magic' in $self->{wal_path}" if $magic ne WAL_MAGIC;

        my $payload = _sysread_exact($wfh, $plen);
        die "Truncated WAL payload for #$bug_id" if length($payload) < $plen;

        my $check_blob = pack('N3', $bug_id, $ts, $plen) . $payload;
        my $calc_crc = crc32($check_blob);
        die sprintf("WAL CRC32 mismatch on bug #%d", $bug_id) if $calc_crc != $crc;

        my $pos = 0;
        my $actor   = _unpack_str(\$payload, \$pos);
        my $field   = _unpack_str(\$payload, \$pos);
        my $old_val = _unpack_str(\$payload, \$pos);
        my $new_val = _unpack_str(\$payload, \$pos);
        my $note    = _unpack_str(\$payload, \$pos);

        push @{ $self->{audit}{$bug_id} }, {
            bug_id  => $bug_id,
            ts      => $ts,
            actor   => $actor,
            field   => $field,
            old_val => $old_val,
            new_val => $new_val,
            note    => $note,
        };
        $self->{wal_cnt}++;
    }
}

sub _encode_bug_record {
    my ($self, $bug) = @_;
    my $st_c = $STATUS_TO_CODE{$bug->{status}};
    my $pr_c = $PRIO_TO_CODE{$bug->{priority}};
    my $sv_c = $SEV_TO_CODE{$bug->{severity}};
    my $tags_str = join(',', @{ $bug->{tags} || [] });

    my $payload = ''
        . _pack_str($bug->{title})
        . _pack_str($bug->{component})
        . _pack_str($bug->{assignee})
        . _pack_str($bug->{reporter})
        . _pack_str($bug->{milestone})
        . _pack_str($tags_str)
        . _pack_str($bug->{description});

    my $comments = $bug->{comments} || [];
    $payload .= pack('N', scalar(@$comments));
    for my $cm (@$comments) {
        $payload .= pack('N', $cm->{ts} || 0)
                  . _pack_str($cm->{author} || 'anon')
                  . _pack_str($cm->{body} || '');
    }

    my $plen = length($payload);
    my $check_blob = pack('N C4 N3',
        $bug->{id}, $st_c, $pr_c, $sv_c, 0,
        $bug->{created_ts}, $bug->{updated_ts}, $plen
    ) . $payload;
    my $crc = crc32($check_blob);

    my $hdr = pack('a4 N C4 N4',
        BUG_MAGIC, $bug->{id}, $st_c, $pr_c, $sv_c, 0,
        $bug->{created_ts}, $bug->{updated_ts}, $crc, $plen
    );
    return $hdr . $payload;
}

sub _decode_bug_payload {
    my ($self, $bug_id, $st_c, $pr_c, $sv_c, $created, $updated, $payload_ref) = @_;
    my $pos = 0;
    my $title       = _unpack_str($payload_ref, \$pos);
    my $component   = _unpack_str($payload_ref, \$pos);
    my $assignee    = _unpack_str($payload_ref, \$pos);
    my $reporter    = _unpack_str($payload_ref, \$pos);
    my $milestone   = _unpack_str($payload_ref, \$pos);
    my $tags_str    = _unpack_str($payload_ref, \$pos);
    my $description = _unpack_str($payload_ref, \$pos);

    die "Truncated comment count" if $pos + 4 > length($$payload_ref);
    my $ccnt = unpack('N', substr($$payload_ref, $pos, 4));
    $pos += 4;
    my @comments;
    for (1 .. $ccnt) {
        die "Truncated comment ts" if $pos + 4 > length($$payload_ref);
        my $cts = unpack('N', substr($$payload_ref, $pos, 4));
        $pos += 4;
        my $cauthor = _unpack_str($payload_ref, \$pos);
        my $cbody   = _unpack_str($payload_ref, \$pos);
        push @comments, { ts => $cts, author => $cauthor, body => $cbody };
    }

    my @tags = grep { length($_) } map { my $x = $_; $x =~ s/^\s+|\s+$//g; $x } split /,/, $tags_str;

    return _populate_cached_fields({
        id            => $bug_id,
        status        => $CODE_TO_STATUS{$st_c} || 'NEW',
        status_code   => $st_c,
        priority      => $CODE_TO_PRIO{$pr_c} || 'P3',
        priority_code => $pr_c,
        severity      => $CODE_TO_SEV{$sv_c} || 'normal',
        severity_code => $sv_c,
        created_ts    => $created,
        updated_ts    => $updated,
        title         => $title,
        component     => $component,
        assignee      => $assignee,
        reporter      => $reporter,
        milestone     => $milestone,
        tags          => \@tags,
        description   => $description,
        comments      => \@comments,
    });
}

sub _append_bug_record {
    my ($self, $bug) = @_;
    my $rec = $self->_encode_bug_record($bug);
    sysseek($self->{bugs_fh}, 0, SEEK_END);
    _syswrite_all($self->{bugs_fh}, $rec);
    $self->{record_cnt}++;
}

sub _append_audit {
    my ($self, $bug_id, $ts, $actor, $field, $old_val, $new_val, $note) = @_;
    $actor   = 'system' unless defined $actor && length($actor);
    $field   = '' unless defined $field;
    $old_val = '' unless defined $old_val;
    $new_val = '' unless defined $new_val;
    $note    = '' unless defined $note;

    my $payload = _pack_str($actor)
                . _pack_str($field)
                . _pack_str($old_val)
                . _pack_str($new_val)
                . _pack_str($note);
    my $plen = length($payload);
    my $crc = crc32(pack('N3', $bug_id, $ts, $plen) . $payload);
    my $rec = pack('a4 N4', WAL_MAGIC, $bug_id, $ts, $crc, $plen) . $payload;

    sysseek($self->{wal_fh}, 0, SEEK_END);
    _syswrite_all($self->{wal_fh}, $rec);

    my $entry = {
        bug_id  => $bug_id,
        ts      => $ts,
        actor   => $actor,
        field   => $field,
        old_val => $old_val,
        new_val => $new_val,
        note    => $note,
    };
    push @{ $self->{audit}{$bug_id} }, $entry;
    $self->{wal_cnt}++;
    return $entry;
}

sub _index_bug {
    my ($self, $bug) = @_;
    my $id  = $bug->{id};
    my $idx = $self->{idx};

    $idx->{status}{ $bug->{status} }{$id}               = 1;
    $idx->{priority}{ $bug->{priority} }{$id}           = 1;
    $idx->{severity}{ $bug->{severity} }{$id}           = 1;
    $idx->{component}{ $bug->{component} }{$id}         = 1;
    $idx->{assignee}{ lc($bug->{assignee}) }{$id}       = 1;
    $idx->{milestone}{ lc($bug->{milestone}) }{$id}     = 1;

    for my $t (@{ $bug->{tags} || [] }) {
        $idx->{tag}{ lc($t) }{$id} = 1;
    }

    my $searchable = $bug->{title} . ' ' . join(' ', @{ $bug->{tags} || [] });
    for my $w (_tokenize($searchable)) {
        $idx->{word}{$w}{$id} = 1;
    }
}

sub _unindex_bug {
    my ($self, $bug) = @_;
    my $id  = $bug->{id};
    my $idx = $self->{idx};

    for my $pair (
        [ 'status',    $bug->{status} ],
        [ 'priority',  $bug->{priority} ],
        [ 'severity',  $bug->{severity} ],
        [ 'component', $bug->{component} ],
        [ 'assignee',  lc($bug->{assignee}) ],
        [ 'milestone', lc($bug->{milestone}) ],
    ) {
        my ($col, $k) = @$pair;
        if (exists $idx->{$col}{$k}) {
            delete $idx->{$col}{$k}{$id};
            delete $idx->{$col}{$k} unless keys %{ $idx->{$col}{$k} };
        }
    }

    for my $t (@{ $bug->{tags} || [] }) {
        my $k = lc($t);
        if (exists $idx->{tag}{$k}) {
            delete $idx->{tag}{$k}{$id};
            delete $idx->{tag}{$k} unless keys %{ $idx->{tag}{$k} };
        }
    }

    my $searchable = $bug->{title} . ' ' . join(' ', @{ $bug->{tags} || [] });
    for my $w (_tokenize($searchable)) {
        if (exists $idx->{word}{$w}) {
            delete $idx->{word}{$w}{$id};
            delete $idx->{word}{$w} unless keys %{ $idx->{word}{$w} };
        }
    }
}

sub get_bug {
    my ($self, $id) = @_;
    return undef unless defined $id && $id =~ /^\d+$/;
    return $self->{bugs}{ int($id) };
}

sub get_audit {
    my ($self, $id) = @_;
    return [] unless defined $id && $id =~ /^\d+$/;
    return $self->{audit}{ int($id) } || [];
}

sub all_bugs {
    my ($self) = @_;
    return $self->{bugs};
}

sub total_count {
    my ($self) = @_;
    return scalar(keys %{ $self->{bugs} });
}

sub open_count {
    my ($self) = @_;
    my $n = 0;
    for my $st (keys %OPEN_STATUS) {
        my $set = $self->{idx}{status}{$st};
        $n += scalar(keys %$set) if $set;
    }
    return $n;
}

sub _normalize_tags {
    my ($raw) = @_;
    return [] unless defined $raw;
    my @list = ref($raw) eq 'ARRAY' ? @$raw : split /,/, $raw;
    my %seen;
    my @out;
    for my $t (@list) {
        next unless defined $t;
        $t =~ s/^\s+|\s+$//g;
        $t = lc($t);
        next unless length($t);
        push @out, $t unless $seen{$t}++;
    }
    return \@out;
}

sub create_bug {
    my ($self, $in) = @_;
    my $title = defined $in->{title} ? $in->{title} : '';
    $title =~ s/^\s+|\s+$//g;
    return (undef, 'Title is required') unless length($title);

    my $component = defined $in->{component} && length($in->{component}) ? $in->{component} : 'VM';
    return (undef, "Invalid component: $component") unless $VALID_COMPONENT{$component};

    my $priority = defined $in->{priority} && length($in->{priority}) ? uc($in->{priority}) : 'P3';
    return (undef, "Invalid priority: $priority") unless exists $PRIO_TO_CODE{$priority};

    my $severity = defined $in->{severity} && length($in->{severity}) ? lc($in->{severity}) : 'normal';
    return (undef, "Invalid severity: $severity") unless exists $SEV_TO_CODE{$severity};

    my $status = defined $in->{status} && length($in->{status}) ? uc($in->{status}) : 'NEW';
    return (undef, "Invalid status: $status") unless exists $STATUS_TO_CODE{$status};

    my $assignee  = defined $in->{assignee}  && length($in->{assignee})  ? $in->{assignee}  : 'unassigned';
    my $reporter  = defined $in->{reporter}  && length($in->{reporter})  ? $in->{reporter}  : 'anonymous';
    my $milestone = defined $in->{milestone} && length($in->{milestone}) ? $in->{milestone} : '2.0-final';
    my $desc      = defined $in->{description} ? $in->{description} : '';
    my $tags      = _normalize_tags($in->{tags});
    my $now       = defined $in->{ts} ? int($in->{ts}) : int(time());

    my @comments_copy;
    if ($in->{comments}) {
        for my $cm (@{ $in->{comments} }) {
            push @comments_copy, {
                ts     => $cm->{ts},
                author => $cm->{author},
                body   => $cm->{body},
            };
        }
    }

    my $id = $self->{next_id}++;
    my $bug = _populate_cached_fields({
        id            => $id,
        status        => $status,
        status_code   => $STATUS_TO_CODE{$status},
        priority      => $priority,
        priority_code => $PRIO_TO_CODE{$priority},
        severity      => $severity,
        severity_code => $SEV_TO_CODE{$severity},
        created_ts    => $now,
        updated_ts    => $now,
        title         => $title,
        component     => $component,
        assignee      => $assignee,
        reporter      => $reporter,
        milestone     => $milestone,
        tags          => $tags,
        description   => $desc,
        comments      => \@comments_copy,
    });

    $self->{bugs}{$id} = $bug;
    $self->_index_bug($bug);
    $self->_append_bug_record($bug);
    $self->_append_audit($id, $now, $reporter, 'status', '', $status, 'Bug filed');
    $self->{epoch}++;

    return ($bug, undef);
}

sub transition_bug {
    my ($self, $id, $in) = @_;
    my $bug = $self->get_bug($id);
    return (undef, "Bug #$id not found") unless $bug;

    my $actor = defined $in->{actor} && length($in->{actor}) ? $in->{actor} : 'triager';
    my $now   = defined $in->{ts} ? int($in->{ts}) : int(time());

    my $new_status    = (defined $in->{status} && length($in->{status})) ? uc($in->{status}) : $bug->{status};
    my $new_priority  = (defined $in->{priority} && length($in->{priority})) ? uc($in->{priority}) : $bug->{priority};
    my $new_severity  = (defined $in->{severity} && length($in->{severity})) ? lc($in->{severity}) : $bug->{severity};
    my $new_assignee  = (defined $in->{assignee} && length($in->{assignee})) ? $in->{assignee} : $bug->{assignee};
    my $new_milestone = (defined $in->{milestone} && length($in->{milestone})) ? $in->{milestone} : $bug->{milestone};
    my $comment       = defined $in->{comment} ? $in->{comment} : '';
    $comment =~ s/^\s+|\s+$//g;

    return (undef, "Invalid status: $new_status") unless exists $STATUS_TO_CODE{$new_status};
    if (!is_valid_transition($bug->{status}, $new_status)) {
        my $allowed = join(', ', @{ allowed_transitions($bug->{status}) });
        return (undef, "Invalid workflow transition $bug->{status} -> $new_status (allowed: $allowed)");
    }
    return (undef, "Invalid priority: $new_priority") unless exists $PRIO_TO_CODE{$new_priority};
    return (undef, "Invalid severity: $new_severity") unless exists $SEV_TO_CODE{$new_severity};

    my @changes;
    if ($new_status ne $bug->{status}) {
        push @changes, [ 'status', $bug->{status}, $new_status ];
    }
    if ($new_priority ne $bug->{priority}) {
        push @changes, [ 'priority', $bug->{priority}, $new_priority ];
    }
    if ($new_severity ne $bug->{severity}) {
        push @changes, [ 'severity', $bug->{severity}, $new_severity ];
    }
    if ($new_assignee ne $bug->{assignee}) {
        push @changes, [ 'assignee', $bug->{assignee}, $new_assignee ];
    }
    if ($new_milestone ne $bug->{milestone}) {
        push @changes, [ 'milestone', $bug->{milestone}, $new_milestone ];
    }

    if (!@changes && !length($comment)) {
        return ($bug, undef);
    }

    # Maintain secondary indexes incrementally
    $self->_unindex_bug($bug);

    my $u_utc = format_utc($now);
    $bug->{status}         = $new_status;
    $bug->{status_code}    = $STATUS_TO_CODE{$new_status};
    $bug->{priority}       = $new_priority;
    $bug->{priority_code}  = $PRIO_TO_CODE{$new_priority};
    $bug->{severity}       = $new_severity;
    $bug->{severity_code}  = $SEV_TO_CODE{$new_severity};
    $bug->{assignee}       = $new_assignee;
    $bug->{assignee_html}  = _html_escape($new_assignee);
    $bug->{milestone}      = $new_milestone;
    $bug->{milestone_html} = _html_escape($new_milestone);
    $bug->{updated_ts}     = $now;
    $bug->{updated_utc}    = $u_utc;
    $bug->{updated_date}   = substr($u_utc, 0, 10);

    if (length($comment)) {
        push @{ $bug->{comments} }, {
            ts     => $now,
            utc    => $u_utc,
            author => $actor,
            body   => $comment,
        };
    }

    $self->_index_bug($bug);
    $self->_append_bug_record($bug);

    for my $ch (@changes) {
        $self->_append_audit($bug->{id}, $now, $actor, $ch->[0], $ch->[1], $ch->[2], $comment);
    }
    if (!@changes && length($comment)) {
        $self->_append_audit($bug->{id}, $now, $actor, 'comment', '', 'added', $comment);
    }
    $self->{epoch}++;

    return ($bug, undef);
}

sub report_matrix {
    my ($self) = @_;
    my %comp_prio;
    my %comp_status;
    my %prio_totals   = map { $_ => 0 } @PRIORITIES;
    my %status_totals = map { $_ => 0 } @STATUSES;
    my %sev_totals    = map { $_ => 0 } @SEVERITIES;
    my %comp_totals;
    my %comp_open;

    for my $c (@COMPONENTS) {
        $comp_totals{$c} = 0;
        $comp_open{$c}   = 0;
        $comp_prio{$c}   = { map { $_ => 0 } @PRIORITIES };
        $comp_status{$c} = { map { $_ => 0 } @STATUSES };
    }

    for my $bug (values %{ $self->{bugs} }) {
        my $c = $bug->{component};
        my $p = $bug->{priority};
        my $s = $bug->{status};
        my $v = $bug->{severity};
        $comp_prio{$c}{$p}++;
        $comp_status{$c}{$s}++;
        $prio_totals{$p}++;
        $status_totals{$s}++;
        $sev_totals{$v}++;
        $comp_totals{$c}++;
        $comp_open{$c}++ if $OPEN_STATUS{$s};
    }

    return {
        components    => \@COMPONENTS,
        priorities    => \@PRIORITIES,
        statuses      => \@STATUSES,
        severities    => \@SEVERITIES,
        comp_prio     => \%comp_prio,
        comp_status   => \%comp_status,
        prio_totals   => \%prio_totals,
        status_totals => \%status_totals,
        sev_totals    => \%sev_totals,
        comp_totals   => \%comp_totals,
        comp_open     => \%comp_open,
        total         => $self->total_count(),
        open          => $self->open_count(),
    };
}

sub serialize_bug {
    my ($self, $bug) = @_;
    return {
        id          => $bug->{id},
        status      => $bug->{status},
        priority    => $bug->{priority},
        severity    => $bug->{severity},
        component   => $bug->{component},
        assignee    => $bug->{assignee},
        reporter    => $bug->{reporter},
        milestone   => $bug->{milestone},
        tags        => [ @{ $bug->{tags} || [] } ],
        title       => $bug->{title},
        description => $bug->{description},
        created_ts  => $bug->{created_ts},
        updated_ts  => $bug->{updated_ts},
        created_utc => defined $bug->{created_utc} ? $bug->{created_utc} : format_utc($bug->{created_ts}),
        updated_utc => defined $bug->{updated_utc} ? $bug->{updated_utc} : format_utc($bug->{updated_ts}),
        comments    => [
            map {
                {
                    ts     => $_->{ts},
                    utc    => defined $_->{utc} ? $_->{utc} : format_utc($_->{ts}),
                    author => $_->{author},
                    body   => $_->{body},
                }
            } @{ $bug->{comments} || [] }
        ],
    };
}

# Deterministic Year-2000 120-bug catalog across 6 components, 5 priorities, 5 severities
sub _seed_initial_bugs {
    my ($self) = @_;

    my @devs = ('larry', 'gisle', 'jarkko', 'sarah', 'nick', 'hugo', 'tchrist', 'damian', 'rachel', 'ken');
    my @milestones = ('2.0-alpha', '2.0-beta1', '2.0-rc1', '2.0-final', '2.1-backlog');

    # 20 distinct realistic engineering templates per component (6 * 20 = 120 bugs)
    my %templates = (
        VM => [
            ['Closure capture memory leak in nested eval blocks', 'memory,leak,closure,eval', 'Retained pad references in nested eval closures are never released after scope exit under tight loops.'],
            ['Stack frame memory leak when unwinding die inside sort comparator', 'memory,leak,unwind,sort', 'Abnormal exception unwinding inside custom sort blocks leaves temporary SVs pinned on the mortal stack.'],
            ['Bytecode dispatch table overflows jump offset on 64KB subroutines', 'bytecode,jump,overflow', 'Large generated subs exceed signed 16-bit relative branch targets in the VM dispatch loop.'],
            ['Tie magic FETCH invoked twice during compound assignment', 'magic,tie,assign', 'Executing $tied{$k} .= "x" triggers duplicate FETCH callbacks before STORE.'],
            ['Opcode peephole optimizer drops side effects in void-context map', 'peephole,optimizer,map', 'Void-context map with post-increment mutates loop counter out of order when constant-folded.'],
            ['Lexical scratchpad memory leak across recursive anonymous subs', 'memory,leak,recursion,pad', 'Recursive anonymous subroutines allocate fresh pad slots without freeing exited recursion depth frames.'],
            ['Unsigned 32-bit shift right differs on big-endian SPARC vs x86', 'bitwise,portability,endian', 'Integer shift with count >= 32 wraps on x86 registers instead of saturating cleanly.'],
            ['Localizing array slice fails to restore deleted sparse elements', 'local,slice,array', 'Using local @arr[2,5] converts non-existent indices into undef instead of restoring existence state.'],
            ['Tail-call goto &sub corrupts caller() frame depth reporting', 'goto,caller,stack', 'Chained goto &sub invocations report stale line numbers in caller(1).'],
            ['Integer overflow in range operator 0..2147483647 causes hang', 'range,overflow,loop', 'Lazy range iteration wraps signed 32-bit IV into negative territory instead of promoting to NV.'],
            ['Signal handler deferred delivery starves tight arithmetic loop', 'signals,safe,latency', 'Safe signal flag is only polled at subroutine boundaries, delaying SIGINT in compute loops.'],
            ['Dualvar numeric cache stale after string concatenation in-place', 'dualvar,cache,string', 'Appending to a dualvar retains stale IOK flag when accessed via XS-style numeric op.'],
            ['Add fast-path opcode specialization for hash key lookup by constant', 'perf,hash,opcode', 'Pre-computing hash value for constant literal keys cuts hot dispatch overhead by 18%.'],
            ['Read-only literal modification error points to wrong source line', 'diagnostics,readonly', 'Modifying an aliased constant inside foreach reports the loop header instead of assignment line.'],
            ['Subroutine prototype ($) mishandles empty list return in scalar context', 'prototype,context', 'Calling foo(bar()) where bar() returns empty list passes stale stack mark.'],
            ['Format picture field buffer overrun on 1024-char multiline wrap', 'format,buffer,wrap', 'Caret-fill picture lines truncate multibyte characters when wrapping across page boundaries.'],
            ['Reference count underflow during global destruction of cyclic stash', 'refcount,destruction,stash', 'Deleting symbol table globs during END blocks triggers double-free warning in debug builds.'],
            ['Thread-local scratch buffer memory leak on interpreter clone', 'memory,leak,threads', 'Cloning interpreter state copies temporary regex and format buffers without freeing parent scratch.'],
            ['Expose VM opcode execution counters via diagnostic hook', 'profiling,vm,metrics', 'Provide lightweight per-opcode counters for regression benchmarking without DTrace.'],
            ['Method resolution cache fails to invalidate after @ISA splice', 'mro,isa,cache', 'Mutating @ISA via splice() leaves stale cached method pointer on child package.'],
        ],
        Parser => [
            ['Heredoc terminator missed when file lacks trailing newline', 'heredoc,eof,lexer', 'Indented or EOF-adjacent heredoc delimiters raise runaway string error without final LF.'],
            ['Indirect object syntax ambiguity misparses print $fh + 1', 'grammar,indirect,print', 'Unary plus following filehandle expression is parsed as indirect method call on $fh.'],
            ['Nested qw() delimiter escaping fails with balanced brackets', 'quote,qw,lexer', 'Using qw<a \< b> terminates early on escaped closing angle bracket.'],
            ['POD =cut directive inside multiline string breaks line numbering', 'pod,lexer,lineno', 'A line beginning with =head1 inside a quoted literal triggers POD skipping prematurely.'],
            ['Bareword hash key starting with v5 misparsed as v-string', 'vstring,hash,bareword', 'Expression $h{v5} is tokenized as version literal chr(5) rather than string "v5".'],
            ['Smart heredoc indentation strips tabs inconsistently with spaces', 'heredoc,whitespace', 'Mixed tab/space indentation in heredoc bodies misaligns reported syntax error column.'],
            ['Anonymous hash vs block disambiguation fails after map with unary +', 'grammar,block,hash', 'Parsing map +{ a => $_ }, @list fails when followed by postfix if modifier.'],
            ['Use of // defined-or collides with empty regex match in ternary', 'lexer,operator,regex', 'Expression $a ? $b // $c : $d parses // as pattern match delimiter instead of defined-or.'],
            ['Package version declaration rejects underscore alpha suffix', 'package,version,syntax', 'Statement package Foo 2.01_03; throws syntax error on valid developer release number.'],
            ['Chained comparison diagnostics should suggest explicit && grouping', 'diagnostics,syntax', 'Improve parser error message when users write 0 < $x < 10 in strict mode.'],
            ['BEGIN block syntax error leaks partial AST nodes into eval', 'begin,eval,ast', 'Compilation failure inside string eval leaves partially linked BEGIN CV in package stash.'],
            ['UTF-8 BOM at start of required module causes bareword failure', 'utf8,bom,require', 'Modules saved with EF BB BF byte order mark fail compilation on line 1.'],
            ['Regex delimiter s###g misreads comment # inside /x replacement', 'regex,substitution,lexer', 'Using # as substitution delimiter with /x flag swallows replacement body as comment.'],
            ['Attribute list parser truncates arguments containing nested parens', 'attributes,parser', 'Subroutine attribute :Lock(a(b)) terminates at first closing parenthesis.'],
            ['Constant folding divides by zero at compile time inside dead branch', 'fold,const,branch', 'Expression 0 && (1 / 0) aborts compilation instead of eliminating dead RHS.'],
            ['Format of __DATA__ handle offset wrong after #line directive', 'data,line,lexer', 'Synthetic #line directives shift DATA filehandle seek position by one line.'],
            ['Support trailing comma in my ($a, $b,) = @_ declarations', 'syntax,list,cleanup', 'Allow harmless trailing commas in multi-variable lexical declaration lists.'],
            ['Prototype parser rejects semicolon before backslash group \\[@%]', 'prototype,syntax', 'Optional reference prototypes fail validation when preceded by optional delimiter.'],
            ['String interpolation of $arr[$#arr] inside double quotes fails', 'interpolation,array', 'Complex $#arr index inside qq{} triggers premature subscript termination.'],
            ['Deeply nested parentheses (>256 levels) crash yacc parser stack', 'stack,recursion,yacc', 'Pathological generated expressions exceed fixed parser state stack without graceful error.'],
        ],
        Regex => [
            ['Catastrophic backtracking on nested quantifiers (a+)+b hangs worker', 'backtrack,dos,engine', 'Unbounded exponential backtracking stalls single-threaded request workers for 30+ seconds.'],
            ['Zero-width lookbehind fails with variable-length alternation', 'lookbehind,syntax', 'Alternation (?<=foo|ba) rejects valid fixed-branch patterns at compile time.'],
            ['Case-insensitive /i character class misses Turkish dotted I fold', 'unicode,casefold,class', 'ASCII fast path skips Unicode case folding tables when pattern mixes [a-z] and high bytes.'],
            ['Global /g match pos() reset incorrectly after failed zero-width split', 'pos,global,split', 'Matching /\\G.../gc after an empty capture resets study offset to 0.'],
            ['Capture group $1 retains stale value across failed alternation branch', 'capture,backtrack', 'Backtracking out of (foo)|bar leaves $1 populated instead of undef.'],
            ['Compiled qr// pattern memory leak when interpolated into loop regex', 'memory,leak,qr', 'Interpolating precompiled qr// objects inside tight match loops allocates orphaned prog structs.'],
            ['Possessive quantifier *+ ignores backtrack fence inside lookahead', 'possessive,lookahead', 'Atomic group semantics leak out when nested inside negative lookahead (?!...).'],
            ['Word boundary \\b treats underscore inconsistently under locale', 'locale,boundary', 'POSIX locale switch flips \\w classification without invalidating compiled regex trie.'],
            ['Anchored ^foo optimization skips multiline /m check on CRLF lines', 'anchor,multiline,crlf', 'Boyer-Moore prefix scan assumes LF-only line breaks on Windows/HTTP CRLF inputs.'],
            ['Named capture %+ lookup allocates full hash on every match', 'perf,named,capture', 'Delaying %+ tie materialization until accessed speeds up hot log-parsing loops by 25%.'],
            ['Substitution s///eg corrupts target string when callback modifies $_', 'subst,eval,reentrant', 'Re-entrant regex invocation inside /e replacement clobbers outer match buffer pointers.'],
            ['Character class negation [^\\d\\s] miscompiled in bitmap fast path', 'charset,bitmap', 'Inverted shorthand classes clear bit 0 (NUL byte) in 256-bit ASCII lookup table.'],
            ['Quantifier {0,32767} silently wraps upper bound to 0', 'quantifier,overflow', 'Repetition limit near INT16_MAX overflows unsigned short field in regex node.'],
            ['Backreference \\1 fails to match empty string captured in optional group', 'backref,empty', 'Pattern (a?)\\1 rejects empty input instead of matching zero-length capture.'],
            ['Add Aho-Corasick trie optimization for large literal alternations', 'perf,trie,alternation', 'Alternations of 50+ fixed keywords currently execute linear O(N) branch attempts.'],
            ['Recursive pattern (?R) exceeds C stack before hitting depth limit', 'recursion,stack,crash', 'Self-referential regex patterns segfault at depth 400 on 512KB thread stacks.'],
            ['Split with capturing parentheses drops trailing empty fields with -1', 'split,capture', 'Calling split(/(,)/, "a,b,", -1) omits final empty string after delimiter capture.'],
            ['Study optimizer degrades performance on short HTTP header strings', 'perf,study,http', 'Frequency table construction costs more than direct linear scan on strings < 64 bytes.'],
            ['Inline modifier (?s-i:...) leaks /s flag past closing parenthesis', 'modifier,scope', 'Scoped dot-all flag remains active for subsequent tokens in the same branch.'],
            ['Unicode property \\p{Hex_Digit} missing ASCII A-F in minimal table', 'unicode,property', 'Compact property lookup table omitted uppercase hex range 0x41..0x46.'],
        ],
        GC => [
            ['Circular reference cycle between HTTP conn and closure causes memory leak', 'memory,leak,cycle', 'Request handler closures referencing connection hash create uncollected reference cycles.'],
            ['Arena slab fragmentation doubles peak RSS after 100k transient hashes', 'arena,fragmentation,rss', 'Freed HV buckets remain pinned across sparse 4KB slabs preventing OS page reclamation.'],
            ['Weak reference backpointer table O(N) scan stalls on 10k weakrefs', 'weakref,perf,scan', 'Destroying a heavily referenced target linearly scans magic list causing 40ms pause.'],
            ['Mortal stack bulk sweep spikes p99 latency during large SSR render', 'mortal,latency,p99', 'Deferring 50,000 temporary string frees until FREETMPS creates visible tail latency jitter.'],
            ['String buffer COW sharing broken on substr() lvalue slices', 'cow,substr,memory', 'Taking read-only substr copies full buffer instead of sharing immutable slice header.'],
            ['Hash table shrink never triggers after deleting 99% of keys', 'hash,shrink,memory', 'Long-lived caches retain peak bucket arrays forever after bulk key eviction.'],
            ['Add incremental cycle collector diagnostic counter to /stats', 'diagnostics,cycle,stats', 'Expose reclaimed cycle counts and slab utilization for live memory tuning.'],
            ['Finalizer DESTROY invoked in non-deterministic order during shutdown', 'destroy,order,shutdown', 'Objects referencing open filehandles may be destroyed after the DB handle closes.'],
            ['Large string reallocation grows by +1 byte in repeated .= loops', 'realloc,string,perf', 'Pathological append pattern bypasses geometric 1.5x growth factor above 64KB.'],
            ['Array av_clear retains backing pointer array indefinitely', 'array,memory,clear', 'Clearing temporary scratch arrays keeps peak pointer capacity allocated.'],
            ['Interned shared hash keys leak when package stash is wiped', 'heks,leak,stash', 'Shared key table refcount never drops to zero for dynamically generated symbol names.'],
            ['Zero-fill newly allocated SV arenas lazily to cut startup RSS', 'startup,rss,arena', 'Pre-touching entire 2MB arena pool on startup inflates baseline RSS unnecessarily.'],
            ['Mortalize return values in list context without double-copying', 'perf,mortal,list', 'Returning large lists from query planner copies SV bodies twice across stack unwind.'],
            ['Weakref becomes undef prematurely during hash rehash', 'weakref,rehash,bug', 'Moving bucket entries during hv_split fails to preserve weak magic back-pointer.'],
            ['Slab allocator alignment triggers unaligned trap on 64-bit ARM', 'alignment,arm64,slab', '12-byte SV headers misalign 8-byte double payload fields on strict architectures.'],
            ['Track peak heap watermarks per request for memory profiling', 'profiling,memory,rss', 'Record allocation delta per HTTP route to pinpoint high-churn render paths.'],
            ['Free-list coalescing misses adjacent chunks in custom binary buffer pool', 'allocator,coalesce', 'Adjacent freed IO buffers stay split into 4KB fragments instead of merging into 16KB blocks.'],
            ['Temp filehandle scalar reference outlives lexical scope on exception', 'fh,leak,exception', 'Autovivified lexical filehandles remain open until process exit when die aborts open().'],
            ['String table compaction pauses reactor for 12ms under load', 'compaction,pause,gc', 'Synchronous string intern compaction blocks select() loop; break into bounded slices.'],
            ['Double-free guard assertion fails when cloning empty regex SV', 'assert,clone,sv', 'Zero-length compiled pattern shares static sentinel that gets freed on scope exit.'],
        ],
        Networking => [
            ['Partial syswrite under EAGAIN drops trailing HTTP response bytes', 'http,eagain,syswrite', 'When kernel socket send buffer fills, write offset was reset to 0 instead of advancing by $n.'],
            ['Keep-alive pipelined requests stall when two GETs arrive in one packet', 'http,keepalive,pipeline', 'Reactor processed only one request per select() wakeup, delaying pipelined second request until timeout.'],
            ['Missing SIGPIPE ignore crashes server when client aborts mid-CSV', 'sigpipe,crash,csv', 'Client closing socket while streaming large CSV triggers fatal SIGPIPE termination.'],
            ['Half-closed TCP connection spins 100% CPU in select() read loop', 'tcp,eof,cpu', 'Socket returning 0 bytes from sysread remained set in $rin bitmask, burning a full core.'],
            ['Content-Length header with leading whitespace rejected as 400', 'http,header,parser', 'Strict regex rejected valid OWS around Content-Length values from older proxies.'],
            ['Idle keep-alive connections accumulate past ulimit -n under slowloris', 'dos,timeout,sockets', 'Connections that never send CRLFCRLF stay open indefinitely without idle timeout sweep.'],
            ['HTTP/1.0 client without Connection header kept open after response', 'http10,keepalive', 'Server defaulted HTTP/1.0 clients to keep-alive, causing curl --http1.0 to hang waiting for EOF.'],
            ['TCP_NODELAY not set adds 40ms Nagle delay on small JSON responses', 'tcp,nodelay,latency', 'Split header and body writes collided with delayed ACK on Linux/BSD loopback.'],
            ['URL percent-decoding corrupts literal + in query path vs query string', 'url,decode,query', 'Plus-to-space substitution was applied to path segments rather than only query parameters.'],
            ['Accept loop handles only 1 socket per select() tick under burst', 'accept,burst,perf', 'Draining accept() until EAGAIN cuts connection queue latency under 100-client concurrency.'],
            ['Malformed UTF-8 percent-escape %ZZ throws uninitialized warning', 'url,escape,warning', 'Invalid hex escape sequences triggered noisy stderr warnings during fuzzing.'],
            ['Support X-Forwarded-For logging without trusting spoofed headers', 'proxy,security,header', 'Parse proxy chain safely while retaining direct peer address for audit logs.'],
            ['Response header injection possible via CR/LF in redirect Location', 'security,crlf,header', 'Sanitize all dynamic response header values by stripping \\r and \\n characters.'],
            ['Ephemeral --port 0 binding prints 0 instead of OS-assigned port', 'cli,port,bind', 'Startup banner printed configured 0 instead of querying $listen->sockport after bind.'],
            ['Large POST body > 64KB truncated when split across multiple TCP segments', 'post,fragment,tcp', 'Body accumulator discarded prior chunks instead of appending until Content-Length bytes arrive.'],
            ['Add graceful drain on max-requests before closing listening socket', 'shutdown,drain,http', 'Ensure final HTTP response flushes completely before process exits on --max-requests.'],
            ['Case-sensitive Host and Content-Type lookup misses mixed-case clients', 'http,case,headers', 'Lowercase all incoming header names consistently during header block parse.'],
            ['Zero-length POST with Content-Length: 0 hangs waiting for body', 'post,empty,hang', 'Reactor waited for additional sysread even when Content-Length was explicitly 0.'],
            ['IPv4 localhost bind fails when SO_REUSEADDR is omitted on restart', 'socket,reuseaddr', 'Rapid benchmark restarts hit EADDRINUSE TIME_WAIT without ReuseAddr => 1.'],
            ['Coalesce HTTP headers and body into single buffer before syswrite', 'perf,coalesce,syscall', 'Combining header and payload halves syscalls per request and avoids TCP packet splitting.'],
        ],
        Stdlib => [
            ['pack("N") silently truncates timestamps beyond 32-bit epoch boundary', 'pack,y2038,binary', 'Document and guard 32-bit unsigned network integers up to year 2106 cleanly.'],
            ['JSON::PP encode_json escapes forward slashes unnecessarily', 'json,escape,perf', 'Check canonical JSON output parity across runtimes for API responses.'],
            ['gmtime() month and year offsets off-by-one in custom UTC formatter', 'gmtime,date,utc', 'Ensure pure-Perl format_utc adds 1900 to year and 1 to 0-indexed month consistently.'],
            ['RFC-4180 CSV exporter fails to double internal quotes in bug titles', 'csv,rfc4180,quote', 'Titles containing double quotes broke spreadsheet import when quotes were not doubled as "".'],
            ['CRC32 checksum table signs bit 31 differently on 32-bit vs 64-bit IV', 'crc32,bitwise,binary', 'Mask final CRC32 result with & 0xFFFFFFFF to guarantee identical unsigned 32-bit integers.'],
            ['Binary WAL recovery skips last record if file size is non-multiple of 4', 'wal,recovery,binary', 'Use exact header payload_len framing rather than fixed alignment assumptions.'],
            ['HTML entity escaper misses single quotes inside attribute values', 'html,xss,escape', 'Escape &, <, >, ", and single quote (&#39;) in all SSR template attributes.'],
            ['File::Path make_path fails silently when parent permission denied', 'fs,path,error', 'Propagate clear OS error message when --data-dir cannot be created.'],
            ['List::Util sort stability differs for equal priority bugs', 'sort,deterministic', 'Always include bug ID as final tie-breaker in multi-key sort comparators.'],
            ['Time::HiRes elapsed microsecond timer returns negative on NTP step', 'time,monotonic,stats', 'Clamp query timing delta to >= 0 microseconds when wall clock steps backwards.'],
            ['sysseek SEEK_END race appends record before reading current offset', 'sysseek,io,wal', 'Always seek explicitly to SEEK_END immediately before writing binary append records.'],
            ['Cwd::abs_path fails on relative symlinked server.pl invocation', 'cwd,path,inc', 'Resolve script directory via dirname(abs_path($0)) in BEGIN block for reliable @INC.'],
            ['CSV export missing CRLF line endings required by RFC-4180', 'csv,crlf,export', 'Emit \\r\\n line endings in /export.csv for strict RFC-4180 compliance.'],
            ['Query DSL tokenizer splits quoted phrase when multiple spaces appear', 'query,parser,phrase', 'Preserve internal spaces inside double-quoted phrases like "memory leak".'],
            ['Secondary index update leaves ghost ID in old status bucket', 'index,update,bug', 'Unindex previous field values before mutating bug hash and re-indexing.'],
            ['Audit WAL entries lose chronological order when two fields change', 'audit,wal,order', 'Preserve insertion order of per-field audit records within the same transition timestamp.'],
            ['Add pure-Perl bitmap/hash intersection planner telemetry to JSON API', 'query,planner,api', 'Expose clause cardinalities and scan counts so operators can verify index selectivity.'],
            ['HTML form tag input drops whitespace around comma-separated tags', 'form,tags,parse', 'Trim leading/trailing spaces and deduplicate lowercase tags on bug creation.'],
            ['JSON decode error returns 500 instead of 400 Bad Request', 'json,http,error', 'Catch malformed JSON request payloads cleanly and return HTTP 400 with error detail.'],
            ['Normalize trailing slashes on /bugs/ and /reports/ routes', 'routing,http,url', 'Route /bugs/ cleanly to /bugs handler instead of returning unexpected 404.'],
        ],
    );

    # Deterministic base timestamp: 2000-06-15 12:00:00 UTC = 961070400
    my $base_ts = 961070400;
    my @status_cycle = ('NEW', 'ASSIGNED', 'NEW', 'ASSIGNED', 'RESOLVED', 'VERIFIED', 'CLOSED', 'REOPENED', 'ASSIGNED', 'NEW');
    my @prio_cycle   = ('P1', 'P2', 'P2', 'P3', 'P3', 'P3', 'P4', 'P4', 'P5', 'P1');
    my @sev_cycle    = ('blocker', 'critical', 'major', 'normal', 'normal', 'major', 'enhancement', 'normal', 'critical', 'enhancement');

    my $idx_num = 0;
    for my $round (0 .. 19) {
        for my $comp_i (0 .. $#COMPONENTS) {
            my $comp = $COMPONENTS[$comp_i];
            my $tpl  = $templates{$comp}[$round];
            my ($title, $tags, $desc) = @$tpl;

            my $st   = $status_cycle[ ($idx_num + $comp_i) % scalar(@status_cycle) ];
            my $prio = $prio_cycle[ ($idx_num * 3 + $round) % scalar(@prio_cycle) ];
            my $sev  = $sev_cycle[ ($idx_num * 7 + $comp_i) % scalar(@sev_cycle) ];

            # Guarantee key realistic high-priority VM memory leak bugs for demo/tests
            if ($comp eq 'VM' && ($round == 0 || $round == 1 || $round == 5 || $round == 17)) {
                $st   = ($round % 2 == 0) ? 'NEW' : 'ASSIGNED';
                $prio = ($round < 5) ? 'P1' : 'P2';
                $sev  = ($round == 0) ? 'blocker' : 'critical';
            }

            my $assignee  = $devs[ ($idx_num * 5 + $comp_i) % scalar(@devs) ];
            my $reporter  = $devs[ ($idx_num * 3 + 4) % scalar(@devs) ];
            my $milestone = $milestones[ ($idx_num + $round) % scalar(@milestones) ];
            my $ts        = $base_ts + ($idx_num * 3600);

            my @comments;
            if ($idx_num % 3 == 0) {
                push @comments, {
                    ts     => $ts + 900,
                    author => $assignee,
                    body   => "Reproduced on Solaris 2.7 / Linux 2.2.16 test rig; investigating $comp code path.",
                };
            }

            $self->create_bug({
                title       => $title,
                component   => $comp,
                priority    => $prio,
                severity    => $sev,
                status      => $st,
                assignee    => $assignee,
                reporter    => $reporter,
                milestone   => $milestone,
                tags        => $tags,
                description => $desc,
                ts          => $ts,
                comments    => \@comments,
            });
            $idx_num++;
        }
    }
}

1;
