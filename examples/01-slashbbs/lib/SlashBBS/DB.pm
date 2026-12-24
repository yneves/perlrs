package SlashBBS::DB;

use strict;
use warnings;
use Fcntl qw(:flock O_RDWR O_CREAT O_APPEND O_TRUNC SEEK_SET SEEK_END);
use JSON::PP qw(encode_json decode_json);
use File::Path qw(make_path);
use List::Util qw(min max);

our $WAL_MAGIC    = 'SBW1';
our $HEADER_SIZE  = 17;    # a4 C N N N = 4 + 1 + 4 + 4 + 4
our $OP_STORY     = 1;
our $OP_COMMENT   = 2;
our $OP_MODERATE  = 3;

our @TOPICS = ('Linux', 'Perl', 'Hardware', 'BSD', 'AskSlashBBS');
our %VALID_TOPICS = map { $_ => 1 } @TOPICS;

our %MOD_TAGS = (
    Insightful  => 1,
    Informative => 1,
    Funny       => 1,
    Offtopic    => -1,
    Flamebait   => -1,
);

my @MONTH_NAMES = qw(
    January February March April May June
    July August September October November December
);
my @WEEKDAY_NAMES = qw(
    Sunday Monday Tuesday Wednesday Thursday Friday Saturday
);

# Precompute standard IEEE 802.3 CRC32 lookup table (polynomial 0xEDB88320)
my @CRC32_TABLE;
for my $i (0 .. 255) {
    my $c = $i;
    for (0 .. 7) {
        $c = ($c & 1) ? (0xEDB88320 ^ ($c >> 1)) : ($c >> 1);
    }
    $CRC32_TABLE[$i] = $c & 0xFFFFFFFF;
}

sub topics {
    return @TOPICS;
}

sub crc32 {
    my ($data) = @_;
    my $crc = 0xFFFFFFFF;
    for my $b (unpack('C*', $data)) {
        $crc = $CRC32_TABLE[($crc ^ $b) & 0xFF] ^ (($crc >> 8) & 0x00FFFFFF);
    }
    return ($crc ^ 0xFFFFFFFF) & 0xFFFFFFFF;
}

sub format_utc {
    my ($epoch) = @_;
    $epoch = 0 unless defined $epoch;
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    return sprintf('%04d-%02d-%02d %02d:%02d:%02d UTC',
        $year + 1900, $mon + 1, $mday, $hour, $min, $sec);
}

sub format_slashdate {
    my ($epoch) = @_;
    $epoch = 0 unless defined $epoch;
    my ($sec, $min, $hour, $mday, $mon, $year, $wday) = gmtime($epoch);
    my $ampm = $hour >= 12 ? 'PM' : 'AM';
    my $h12  = $hour % 12;
    $h12 = 12 if $h12 == 0;
    return sprintf('%s %s %02d %04d, @%02d:%02d%s',
        $WEEKDAY_NAMES[$wday], $MONTH_NAMES[$mon], $mday, $year + 1900,
        $h12, $min, $ampm);
}

sub _esc_html {
    my ($s) = @_;
    return '' unless defined $s && length($s);
    return $s if $s !~ /[&<>"']/;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

sub public_story {
    my ($s) = @_;
    return undef unless $s;
    my $out = {
        id         => $s->{id},
        title      => $s->{title},
        author     => $s->{author},
        topic      => $s->{topic},
        dept       => $s->{dept},
        url        => $s->{url},
        body       => $s->{body},
        score      => $s->{score},
        created_at => $s->{created_at},
    };
    $out->{comment_count} = $s->{comment_count} if exists $s->{comment_count};
    $out->{hot_score}     = $s->{hot_score}     if exists $s->{hot_score};
    return $out;
}

sub public_comment {
    my ($c) = @_;
    return undef unless $c;
    my $out = {
        id         => $c->{id},
        story_id   => $c->{story_id},
        parent_id  => $c->{parent_id},
        author     => $c->{author},
        subject    => $c->{subject},
        body       => $c->{body},
        score      => $c->{score},
        mod_tag    => $c->{mod_tag},
        created_at => $c->{created_at},
    };
    $out->{depth}    = $c->{depth}    if exists $c->{depth};
    $out->{children} = $c->{children} if exists $c->{children};
    return $out;
}

sub new {
    my ($class, %args) = @_;
    my $data_dir = $args{data_dir} || './data';
    make_path($data_dir) unless -d $data_dir;

    my $wal_path = "$data_dir/stories.wal";
    my $self = {
        data_dir            => $data_dir,
        wal_path            => $wal_path,
        wal_fh              => undef,
        wal_bytes           => 0,
        wal_frames          => 0,
        recovered_tail      => 0,
        epoch               => 1,
        stories_by_id       => {},
        stories_by_topic    => { map { $_ => [] } @TOPICS },
        comments_by_id      => {},
        comments_by_story   => {},
        children_by_parent  => {},
        story_comment_count => {},
        next_story_id       => 1,
        next_comment_id     => 1,
        base_epoch          => 954547200,    # 2000-04-01 00:00:00 UTC
    };
    bless $self, $class;

    $self->_load_or_init($args{no_seed});
    return $self;
}

sub epoch { $_[0]->{epoch} }

sub close {
    my ($self) = @_;
    if (defined $self->{wal_fh}) {
        CORE::close($self->{wal_fh});
        $self->{wal_fh} = undef;
    }
}

sub _open_wal_append {
    my ($self) = @_;
    $self->close();
    sysopen(my $fh, $self->{wal_path}, O_RDWR | O_CREAT | O_APPEND, 0644)
        or die "SlashBBS::DB: sysopen($self->{wal_path}): $!\n";
    binmode($fh);
    my $pos = sysseek($fh, 0, SEEK_END);
    $self->{wal_fh}    = $fh;
    $self->{wal_bytes} = defined($pos) ? $pos : 0;
}

sub _encode_frame {
    my ($op, $ts, $payload_hash) = @_;
    my $payload = encode_json($payload_hash);
    my $len     = length($payload);
    my $crc     = crc32(pack('C N', $op, $ts) . $payload);
    return pack('a4 C N N N a*', $WAL_MAGIC, $op, $ts, $crc, $len, $payload);
}

sub _append_frame {
    my ($self, $op, $ts, $payload_hash) = @_;
    my $frame = _encode_frame($op, $ts, $payload_hash);
    my $fh    = $self->{wal_fh};
    flock($fh, LOCK_EX) or die "SlashBBS::DB: flock(LOCK_EX) failed: $!\n";
    my $total = length($frame);
    my $off   = 0;
    while ($off < $total) {
        my $w = syswrite($fh, $frame, $total - $off, $off);
        if (!defined $w || $w <= 0) {
            flock($fh, LOCK_UN);
            die "SlashBBS::DB: syswrite failed: $!\n";
        }
        $off += $w;
    }
    flock($fh, LOCK_UN);
    $self->{wal_bytes}  += $total;
    $self->{wal_frames} += 1;
    return $total;
}

sub _apply_story {
    my ($self, $rec) = @_;
    my $id         = int($rec->{id});
    my $topic      = $VALID_TOPICS{$rec->{topic} || ''} ? $rec->{topic} : 'AskSlashBBS';
    my $title      = defined($rec->{title})  ? $rec->{title}  : 'Untitled';
    my $author     = defined($rec->{author}) && length($rec->{author}) ? $rec->{author} : 'Anonymous Coward';
    my $dept       = defined($rec->{dept}) && length($rec->{dept}) ? $rec->{dept} : 'from-the-late-night-hackers-dept';
    my $url        = defined($rec->{url})    ? $rec->{url}    : '';
    my $body       = defined($rec->{body})   ? $rec->{body}   : '';
    my $created_at = defined($rec->{created_at}) ? int($rec->{created_at}) : $self->{base_epoch};

    my $story = {
        id          => $id,
        title       => $title,
        author      => $author,
        topic       => $topic,
        dept        => $dept,
        url         => $url,
        body        => $body,
        score       => defined($rec->{score}) ? int($rec->{score}) : 1,
        created_at  => $created_at,
        title_html  => _esc_html($title),
        author_html => _esc_html($author),
        dept_html   => _esc_html($dept),
        body_html   => _esc_html($body),
        date_str    => format_slashdate($created_at),
    };

    my $existed = exists $self->{stories_by_id}{$id};
    $self->{stories_by_id}{$id} = $story;
    if (!$existed) {
        push @{ $self->{stories_by_topic}{$topic} }, $id;
        $self->{comments_by_story}{$id}   = [] unless exists $self->{comments_by_story}{$id};
        $self->{story_comment_count}{$id} = 0  unless exists $self->{story_comment_count}{$id};
    }
    $self->{next_story_id} = $id + 1 if $id >= $self->{next_story_id};
    $self->{epoch}++;
    return $story;
}

sub _apply_comment {
    my ($self, $rec) = @_;
    my $id        = int($rec->{id});
    my $story_id  = int($rec->{story_id});
    my $parent_id = int($rec->{parent_id} || 0);
    return undef unless exists $self->{stories_by_id}{$story_id};

    my $score = defined($rec->{score}) ? int($rec->{score}) : 1;
    $score = max(-1, min(5, $score));

    my $author     = defined($rec->{author}) && length($rec->{author}) ? $rec->{author} : 'Anonymous Coward';
    my $subject    = defined($rec->{subject}) && length($rec->{subject}) ? $rec->{subject} : 'Re: Untitled';
    my $body       = defined($rec->{body}) ? $rec->{body} : '';
    my $created_at = defined($rec->{created_at}) ? int($rec->{created_at}) : $self->{base_epoch};

    my $comment = {
        id           => $id,
        story_id     => $story_id,
        parent_id    => $parent_id,
        author       => $author,
        subject      => $subject,
        body         => $body,
        score        => $score,
        mod_tag      => defined($rec->{mod_tag}) ? $rec->{mod_tag} : '',
        created_at   => $created_at,
        subject_html => _esc_html($subject),
        author_html  => _esc_html($author),
        body_html    => _esc_html($body),
        date_str     => format_utc($created_at),
    };

    my $existed = exists $self->{comments_by_id}{$id};
    $self->{comments_by_id}{$id} = $comment;
    if (!$existed) {
        push @{ $self->{comments_by_story}{$story_id} }, $id;
        my $pkey = "$story_id:$parent_id";
        $self->{children_by_parent}{$pkey} = [] unless exists $self->{children_by_parent}{$pkey};
        push @{ $self->{children_by_parent}{$pkey} }, $id;
        $self->{story_comment_count}{$story_id} = ($self->{story_comment_count}{$story_id} || 0) + 1;
    }
    $self->{next_comment_id} = $id + 1 if $id >= $self->{next_comment_id};
    $self->{epoch}++;
    return $comment;
}

sub _apply_moderate {
    my ($self, $rec) = @_;
    my $target_type = $rec->{target_type} || 'comment';
    my $target_id   = int($rec->{target_id} || 0);
    my $delta       = int($rec->{delta} || 0);
    $delta = 1  if $delta > 1;
    $delta = -1 if $delta < -1;
    my $tag = defined($rec->{tag}) ? $rec->{tag} : '';

    if ($target_type eq 'story') {
        my $s = $self->{stories_by_id}{$target_id};
        return undef unless $s;
        $s->{score} = max(0, $s->{score} + $delta);
        $self->{epoch}++;
        return $s;
    }

    my $c = $self->{comments_by_id}{$target_id};
    return undef unless $c;
    my $new_score = max(-1, min(5, $c->{score} + $delta));
    $c->{score}   = $new_score;
    $c->{mod_tag} = $tag if length($tag) && exists $MOD_TAGS{$tag};
    $self->{epoch}++;
    return $c;
}

sub _load_or_init {
    my ($self, $no_seed) = @_;
    my $path = $self->{wal_path};

    if (-e $path && (-s $path) > 0) {
        sysopen(my $fh, $path, O_RDWR, 0644)
            or die "SlashBBS::DB: cannot open $path for replay: $!\n";
        binmode($fh);
        flock($fh, LOCK_SH) or die "SlashBBS::DB: flock(LOCK_SH) replay failed: $!\n";
        my $file_size = sysseek($fh, 0, SEEK_END);
        sysseek($fh, 0, SEEK_SET);

        my $raw = '';
        my $rem = $file_size;
        while ($rem > 0) {
            my $chunk = '';
            my $r = sysread($fh, $chunk, min(65536, $rem));
            last if !defined($r) || $r == 0;
            $raw .= $chunk;
            $rem -= $r;
        }
        flock($fh, LOCK_UN);
        CORE::close($fh);

        my $pos       = 0;
        my $total_len = length($raw);
        my $valid_end = 0;
        my $truncated = 0;

        while ($pos < $total_len) {
            if ($pos + $HEADER_SIZE > $total_len) {
                $truncated = 1;
                last;
            }
            my ($magic, $op, $ts, $crc, $len) = unpack('a4 C N N N', substr($raw, $pos, $HEADER_SIZE));
            if ($magic ne $WAL_MAGIC || $len > 1048576 || ($pos + $HEADER_SIZE + $len) > $total_len) {
                $truncated = 1;
                last;
            }
            my $payload  = substr($raw, $pos + $HEADER_SIZE, $len);
            my $expected = crc32(pack('C N', $op, $ts) . $payload);
            if ($crc != $expected) {
                $truncated = 1;
                last;
            }
            my $rec = eval { decode_json($payload) };
            if ($@ || ref($rec) ne 'HASH') {
                $truncated = 1;
                last;
            }

            if ($op == $OP_STORY) {
                $self->_apply_story($rec);
            } elsif ($op == $OP_COMMENT) {
                $self->_apply_comment($rec);
            } elsif ($op == $OP_MODERATE) {
                $self->_apply_moderate($rec);
            }

            $pos += $HEADER_SIZE + $len;
            $valid_end = $pos;
            $self->{wal_frames} += 1;
        }

        if ($truncated) {
            # Recover truncated/corrupt tail safely via atomic temp-file rewrite
            # (avoids truncate() syscall for maximum portability).
            $self->{recovered_tail} = $total_len - $valid_end;
            my $tmp = "$path.recover.$$";
            sysopen(my $tfh, $tmp, O_RDWR | O_CREAT | O_TRUNC, 0644)
                or die "SlashBBS::DB: sysopen($tmp): $!\n";
            binmode($tfh);
            flock($tfh, LOCK_EX) or die "SlashBBS::DB: flock(LOCK_EX) recover failed: $!\n";
            if ($valid_end > 0) {
                my $prefix = substr($raw, 0, $valid_end);
                my $off = 0;
                while ($off < $valid_end) {
                    my $w = syswrite($tfh, $prefix, $valid_end - $off, $off);
                    die "SlashBBS::DB: recovery write failed: $!\n" unless defined $w && $w > 0;
                    $off += $w;
                }
            }
            flock($tfh, LOCK_UN);
            CORE::close($tfh);
            rename($tmp, $path) or die "SlashBBS::DB: recovery rename failed: $!\n";
        }

        $self->_open_wal_append();
        return;
    }

    $self->_open_wal_append();
    $self->_seed_y2k_data() unless $no_seed;
}

sub create_story {
    my ($self, %args) = @_;
    my $title = defined($args{title}) ? $args{title} : '';
    $title =~ s/^\s+//;
    $title =~ s/\s+$//;
    return undef unless length($title);

    my $body = defined($args{body}) ? $args{body} : '';
    $body =~ s/^\s+//;
    $body =~ s/\s+$//;
    return undef unless length($body);

    my $topic = defined($args{topic}) && $VALID_TOPICS{$args{topic}} ? $args{topic} : 'AskSlashBBS';
    my $author = defined($args{author}) && length($args{author}) ? $args{author} : 'Anonymous Coward';
    my $dept = defined($args{dept}) && length($args{dept}) ? $args{dept} : 'from-the-fresh-submission-dept';
    my $url  = defined($args{url}) ? $args{url} : '';
    $url =~ s/^\s+//;
    $url =~ s/\s+$//;
    $url = '' unless $url =~ m{\Ahttps?://[^\s<>"']+\z}i;
    my $ts   = defined($args{created_at}) ? int($args{created_at}) : int(time());
    my $id   = $self->{next_story_id};

    my $rec = {
        id         => $id,
        title      => $title,
        author     => $author,
        topic      => $topic,
        dept       => $dept,
        url        => $url,
        body       => $body,
        score      => defined($args{score}) ? int($args{score}) : 1,
        created_at => $ts,
    };

    $self->_append_frame($OP_STORY, $ts, $rec);
    return $self->_apply_story($rec);
}

sub create_comment {
    my ($self, %args) = @_;
    my $story_id  = int($args{story_id} || 0);
    my $parent_id = int($args{parent_id} || 0);
    return undef unless exists $self->{stories_by_id}{$story_id};
    if ($parent_id > 0) {
        my $p = $self->{comments_by_id}{$parent_id};
        return undef unless $p && $p->{story_id} == $story_id;
    }

    my $body = defined($args{body}) ? $args{body} : '';
    $body =~ s/^\s+//;
    $body =~ s/\s+$//;
    return undef unless length($body);

    my $subject = defined($args{subject}) ? $args{subject} : '';
    $subject =~ s/^\s+//;
    $subject =~ s/\s+$//;
    if (!length($subject)) {
        if ($parent_id > 0) {
            my $ps = $self->{comments_by_id}{$parent_id}{subject};
            $subject = ($ps =~ /^Re:/i) ? $ps : "Re: $ps";
        } else {
            $subject = "Re: " . $self->{stories_by_id}{$story_id}{title};
        }
    }

    my $author = defined($args{author}) && length($args{author}) ? $args{author} : 'Anonymous Coward';
    my $ts     = defined($args{created_at}) ? int($args{created_at}) : int(time());
    my $id     = $self->{next_comment_id};
    my $score  = defined($args{score}) ? max(-1, min(5, int($args{score}))) : 1;
    my $tag    = defined($args{mod_tag}) && exists($MOD_TAGS{$args{mod_tag}}) ? $args{mod_tag} : '';

    my $rec = {
        id         => $id,
        story_id   => $story_id,
        parent_id  => $parent_id,
        author     => $author,
        subject    => $subject,
        body       => $body,
        score      => $score,
        mod_tag    => $tag,
        created_at => $ts,
    };

    $self->_append_frame($OP_COMMENT, $ts, $rec);
    return $self->_apply_comment($rec);
}

sub moderate_comment {
    my ($self, %args) = @_;
    my $comment_id = int($args{comment_id} || 0);
    return undef unless exists $self->{comments_by_id}{$comment_id};

    my $tag = defined($args{tag}) ? $args{tag} : '';
    my $delta;
    if (defined $args{delta} && $args{delta} ne '') {
        $delta = int($args{delta}) >= 0 ? 1 : -1;
    } elsif (exists $MOD_TAGS{$tag}) {
        $delta = $MOD_TAGS{$tag};
    } else {
        $delta = 1;
    }

    if (!exists $MOD_TAGS{$tag}) {
        $tag = $delta > 0 ? 'Insightful' : 'Offtopic';
    }

    my $moderator = defined($args{moderator}) && length($args{moderator}) ? $args{moderator} : 'meta_mod';
    my $ts        = defined($args{ts}) ? int($args{ts}) : int(time());

    my $rec = {
        target_type => 'comment',
        target_id   => $comment_id,
        delta       => $delta,
        tag         => $tag,
        moderator   => $moderator,
    };

    $self->_append_frame($OP_MODERATE, $ts, $rec);
    return $self->_apply_moderate($rec);
}

sub compact {
    my ($self) = @_;
    my $path = $self->{wal_path};
    my $tmp  = "$path.compact.$$";

    sysopen(my $tfh, $tmp, O_RDWR | O_CREAT | O_TRUNC, 0644)
        or die "SlashBBS::DB: compact sysopen($tmp): $!\n";
    binmode($tfh);
    flock($tfh, LOCK_EX) or die "SlashBBS::DB: compact flock(LOCK_EX) failed: $!\n";

    my $frames = 0;
    my $bytes  = 0;

    my $write_all = sub {
        my ($buf) = @_;
        my $len = length($buf);
        my $off = 0;
        while ($off < $len) {
            my $w = syswrite($tfh, $buf, $len - $off, $off);
            die "SlashBBS::DB: compact syswrite failed: $!\n" unless defined $w && $w > 0;
            $off += $w;
        }
        $bytes  += $len;
        $frames += 1;
    };

    for my $sid (sort { $a <=> $b } keys %{ $self->{stories_by_id} }) {
        my $s = $self->{stories_by_id}{$sid};
        $write_all->(_encode_frame($OP_STORY, $s->{created_at}, public_story($s)));
    }
    for my $cid (sort { $a <=> $b } keys %{ $self->{comments_by_id} }) {
        my $c = $self->{comments_by_id}{$cid};
        $write_all->(_encode_frame($OP_COMMENT, $c->{created_at}, public_comment($c)));
    }

    flock($tfh, LOCK_UN);
    CORE::close($tfh);
    $self->close();
    rename($tmp, $path) or die "SlashBBS::DB: compact rename failed: $!\n";

    $self->{wal_frames} = $frames;
    $self->_open_wal_append();
    $self->{epoch}++;
    return { frames => $frames, bytes => $self->{wal_bytes} };
}

sub story_count {
    my ($self) = @_;
    return scalar(keys %{ $self->{stories_by_id} });
}

sub comment_count {
    my ($self) = @_;
    return scalar(keys %{ $self->{comments_by_id} });
}

sub topic_counts {
    my ($self) = @_;
    my %counts;
    for my $t (@TOPICS) {
        $counts{$t} = scalar(@{ $self->{stories_by_topic}{$t} || [] });
    }
    return \%counts;
}

sub get_story {
    my ($self, $id) = @_;
    return undef unless defined $id && $id =~ /^\d+$/;
    my $s = $self->{stories_by_id}{int($id)};
    return undef unless $s;
    return {
        %$s,
        comment_count => $self->{story_comment_count}{$s->{id}} || 0,
    };
}

sub get_comment {
    my ($self, $id) = @_;
    return undef unless defined $id && $id =~ /^\d+$/;
    return $self->{comments_by_id}{int($id)};
}

sub hot_score {
    my ($self, $story, $ref_epoch) = @_;
    my $cc  = $self->{story_comment_count}{$story->{id}} || 0;
    my $age = ($ref_epoch - $story->{created_at}) / 3600.0;
    $age = 0 if $age < 0;
    my $gravity = 1.0 + ($age / 18.0);
    return ($story->{score} * 3.0 + $cc * 1.75 + 2.0) / $gravity;
}

sub list_stories {
    my ($self, %opts) = @_;
    my $topic  = $opts{topic}  || '';
    my $sort   = $opts{sort}   || 'hot';
    my $public = $opts{public} ? 1 : 0;

    my @ids;
    if (length($topic) && $VALID_TOPICS{$topic}) {
        @ids = @{ $self->{stories_by_topic}{$topic} || [] };
    } else {
        @ids = keys %{ $self->{stories_by_id} };
    }

    my $sby    = $self->{stories_by_id};
    my $cc_map = $self->{story_comment_count};
    my $max_ts = $self->{base_epoch};
    for my $id (@ids) {
        my $ts = $sby->{$id}{created_at};
        $max_ts = $ts if $ts > $max_ts;
    }

    my @items;
    for my $id (@ids) {
        my $s   = $sby->{$id};
        my $cc  = $cc_map->{$id} || 0;
        my $age = ($max_ts - $s->{created_at}) / 3600.0;
        $age = 0 if $age < 0;
        my $hs  = ($s->{score} * 3.0 + $cc * 1.75 + 2.0) / (1.0 + ($age / 18.0));
        my $hs2 = sprintf('%.2f', $hs) + 0;
        if ($public) {
            push @items, {
                id            => $s->{id},
                title         => $s->{title},
                author        => $s->{author},
                topic         => $s->{topic},
                dept          => $s->{dept},
                url           => $s->{url},
                body          => $s->{body},
                score         => $s->{score},
                created_at    => $s->{created_at},
                comment_count => $cc,
                hot_score     => $hs2,
            };
        } else {
            push @items, {
                %$s,
                comment_count => $cc,
                hot_score     => $hs2,
            };
        }
    }

    if ($sort eq 'new') {
        @items = sort { $b->{created_at} <=> $a->{created_at} || $b->{id} <=> $a->{id} } @items;
    } else {
        @items = sort { $b->{hot_score} <=> $a->{hot_score} || $b->{id} <=> $a->{id} } @items;
    }

    return \@items;
}

sub _build_comment_subtree {
    my ($self, $story_id, $parent_id, $depth, $has_thresh, $threshold, $total_ref, $hidden_ref, $public) = @_;
    my $key  = "$story_id:$parent_id";
    my $kids = $self->{children_by_parent}{$key};
    return [] unless $kids && @$kids;

    # Sort sibling comments by score DESC, then id ASC
    my $cby = $self->{comments_by_id};
    my @sorted = sort {
        $cby->{$b}{score} <=> $cby->{$a}{score}
        || $a <=> $b
    } @$kids;

    my @nodes;
    for my $cid (@sorted) {
        my $c = $cby->{$cid};
        $$total_ref++;
        my $child_nodes = $self->_build_comment_subtree(
            $story_id, $cid, $depth + 1, $has_thresh, $threshold, $total_ref, $hidden_ref, $public
        );
        if ($has_thresh && $c->{score} < $threshold) {
            $$hidden_ref++;
            push @nodes, @$child_nodes if @$child_nodes;
            next;
        }
        if ($public) {
            push @nodes, {
                id         => $c->{id},
                story_id   => $c->{story_id},
                parent_id  => $c->{parent_id},
                author     => $c->{author},
                subject    => $c->{subject},
                body       => $c->{body},
                score      => $c->{score},
                mod_tag    => $c->{mod_tag},
                created_at => $c->{created_at},
                depth      => $depth,
                children   => $child_nodes,
            };
        } else {
            push @nodes, {
                %$c,
                depth    => $depth,
                children => $child_nodes,
            };
        }
    }
    return \@nodes;
}

sub get_comment_tree {
    my ($self, $story_id, $threshold, $public) = @_;
    $story_id = int($story_id || 0);
    return ([], 0, 0) unless exists $self->{stories_by_id}{$story_id};

    my $has_thresh = defined $threshold;
    my $total      = 0;
    my $hidden     = 0;
    my $tree = $self->_build_comment_subtree($story_id, 0, 0, $has_thresh, $threshold, \$total, \$hidden, $public ? 1 : 0);
    return ($tree, $total, $hidden);
}

sub stats {
    my ($self) = @_;
    return {
        status         => 'ok',
        app            => 'slashbbs',
        stories        => $self->story_count(),
        comments       => $self->comment_count(),
        wal_bytes      => $self->{wal_bytes},
        wal_frames     => $self->{wal_frames},
        recovered_tail => $self->{recovered_tail},
    };
}

sub _seed_y2k_data {
    my ($self) = @_;
    my $t0 = $self->{base_epoch};    # 2000-04-01 00:00:00 UTC

    # 25 realistic Year-2000 tech stories across all 5 topics (5 per topic)
    my @seed_stories = (
        # Linux (5)
        {
            topic  => 'Linux',
            title  => 'Linux 2.4.0-test1 Released: Netfilter, USB, and Real SMP Scaling',
            author => 'CmdrTaco',
            dept   => 'from-the-kernel-compile-party-dept',
            url    => 'http://www.kernel.org/pub/linux/kernel/v2.4/',
            score  => 42,
            body   => 'Linus has officially tagged 2.4.0-test1 on kernel.org. Highlights include Rusty Russell\'s brand-new netfilter/iptables packet filtering framework, unified page/buffer cache, working USB support, and much finer-grained SMP locking for dual-Pentium III boxes. Grab the bzip2 tarball and dust off make menuconfig.',
        },
        {
            topic  => 'Linux',
            title  => 'ReiserFS vs ext3: Journaling Filesystems Enter the Mainstream',
            author => 'Hemos',
            dept   => 'from-the-no-more-twenty-minute-fsck-dept',
            url    => 'http://www.namesys.com/',
            score  => 35,
            body   => 'Anyone who has waited through an ext2 fsck on a 30GB IDE drive after a power flicker knows why journaling matters. Hans Reiser\'s balanced-tree ReiserFS promises dramatic speedups on small Maildir files, while Stephen Tweedie\'s ext3 offers seamless backward compatibility with existing ext2 partitions.',
        },
        {
            topic  => 'Linux',
            title  => 'Building a 16-Node Beowulf Cluster Out of Surplus Celeron 300A Boxes',
            author => 'beowulf_builder',
            dept   => 'from-the-imagine-a-beowulf-cluster-of-these-dept',
            url    => 'http://www.beowulf.org/',
            score  => 51,
            body   => 'Armed with sixteen overclocked Mendocino Celeron 300As running at 450MHz, two 100Base-T switches, and MPICH on Debian Potato, our lab hit 4.8 GFLOPS on Linpack for less than the price of a single Sun Enterprise 450. Full bill of materials and cooling schematics inside.',
        },
        {
            topic  => 'Linux',
            title  => 'XFree86 4.0 Arrives With Modular Drivers and Direct Rendering Infrastructure',
            author => 'kuro5hin_refugee',
            dept   => 'from-the-modeline-tweaking-days-are-numbered-dept',
            url    => 'http://www.xfree86.org/',
            score  => 29,
            body   => 'XFree86 4.0 finally ditches monolithic X servers in favor of dynamically loaded modules, adds Xinerama multi-head desktops, and introduces DRI for hardware-accelerated OpenGL on 3dfx Voodoo3 and Matrox G400 cards. Quake III Arena at 60fps on Linux is now a reality.',
        },
        {
            topic  => 'Linux',
            title  => 'Debian 2.2 (Potato) Enters Deep Freeze Ahead of Summer Release',
            author => 'apt_get_guru',
            dept   => 'from-the-when-its-ready-dept',
            url    => 'http://www.debian.org/',
            score  => 24,
            body   => 'Debian\'s release manager has announced the final test cycle for Potato, shipping with glibc 2.1, APT 0.3, and over 3,900 binary packages across six architectures including SPARC, Alpha, and PowerPC. Time to run apt-get dist-upgrade on your non-production box.',
        },

        # Perl (5)
        {
            topic  => 'Perl',
            title  => 'Perl 5.6.0 Released: Lexical Warnings, UTF-8 Support, and our() Variables',
            author => 'pudge',
            dept   => 'from-the-swiss-army-chainsaw-dept',
            url    => 'http://www.perl.com/pub/2000/03/5.6/',
            score  => 58,
            body   => 'Gurusamy Sarathy and the perl5-porters team have shipped Perl 5.6.0. New features include lexical use warnings, our() package globals, lvalue subroutines, v-strings, 5.6 Unicode semantics, and experimental ithreads. Even better, your 1995 CGI scripts keep running without a hiccup.',
        },
        {
            topic  => 'Perl',
            title  => 'Serving 10 Million Hits a Day With Apache, mod_perl, and Zero Bloated App Servers',
            author => 'chromatic',
            dept   => 'from-the-keep-it-fast-and-simple-dept',
            url    => 'http://perl.apache.org/',
            score  => 47,
            body   => 'Before throwing $200,000 at an enterprise Java application server, look at what a single dual-PIII 600MHz box running Apache 1.3 + mod_perl + a lightweight reverse proxy handles effortlessly. Pre-compiled Perl handlers, persistent database handles, and sub-millisecond template rendering.',
        },
        {
            topic  => 'Perl',
            title  => 'Inside Everything2 and Slashcode: Why Perl Rules High-Traffic Community Sites',
            author => 'mjd',
            dept   => 'from-the-duct-tape-of-the-internet-dept',
            url    => 'http://slashcode.com/',
            score  => 39,
            body   => 'From Slashdot\'s Slashcode to Nate Oostendorp\'s Everything2 engine, Perl powers the busiest interactive discussion communities on the web. We dissect how regex parsers, hash-indexed in-memory caches, and terse templating let two-person teams ship features in hours instead of quarters.',
        },
        {
            topic  => 'Perl',
            title  => 'The Perl Conference 4 Announces Talks on CPAN, POE Event Loops, and XS Speedups',
            author => 'larry_fan',
            dept   => 'from-the-tmtowtdi-dept',
            url    => 'http://conferences.oreilly.com/perl4/',
            score  => 26,
            body   => 'Monterey is hosting TPC4 this July with sessions on non-blocking socket multiplexing in pure Perl, profiling hot loops with Devel::DProf, and keeping CPAN modules rock-solid across Solaris, BSD, Linux, and Win32.',
        },
        {
            topic  => 'Perl',
            title  => 'Writing Zero-Dependency Binary Write-Ahead Logs in Pure Perl With pack/unpack',
            author => 'r00t_42',
            dept   => 'from-the-bytes-on-the-wire-dept',
            url    => 'http://perldoc.perl.org/functions/pack.html',
            score  => 44,
            body   => 'Everyone forgets that Perl\'s pack() and unpack() give you C-struct-level binary framing right out of the box. Combine sysopen, syswrite, and a 256-entry table-driven CRC32 loop and you have crash-safe append-only persistence with zero external libraries.',
        },

        # Hardware (5)
        {
            topic  => 'Hardware',
            title  => 'AMD Breaks the 1 GHz Barrier First With Athlon K7 "Orion"',
            author => 'silicon_sniper',
            dept   => 'from-the-megahertz-myth-is-real-dept',
            url    => 'http://www.amd.com/',
            score  => 63,
            body   => 'Two days ahead of Intel\'s paper launch of the 1 GHz Pentium III, AMD is actually shipping 1,000 MHz Slot-A Athlons in retail systems. With 128KB L1 cache and a 200MHz EV6 bus, integer and FPU benchmarks are neck-and-neck -- and GCC compiles fly.',
        },
        {
            topic  => 'Hardware',
            title  => 'Transmeta Unveils Crusoe: Code-Morphing x86 CPU Running Mobile Linux',
            author => 'linus_watcher',
            dept   => 'from-the-five-years-of-secrecy-dept',
            url    => 'http://www.transmeta.com/',
            score  => 49,
            body   => 'After years of wild rumors about what Linus Torvalds was building in Santa Clara, Transmeta finally revealed the Crusoe TM3120 and TM5400: a low-power VLIW core translating x86 instructions on the fly in software, promising all-day laptop battery life under Mobile Linux.',
        },
        {
            topic  => 'Hardware',
            title  => 'NVIDIA GeForce 256 DDR vs 3dfx Voodoo5 5500: The Hardware T&L Showdown',
            author => 'glxgears',
            dept   => 'from-the-agp-4x-bandwidth-dept',
            url    => 'http://www.anandtech.com/',
            score  => 33,
            body   => '3dfx is betting on dual VSA-100 chips and gorgeous RGSS full-scene anti-aliasing, while NVIDIA\'s GeForce 256 pairs hardware Transform & Lighting with fast DDR SGRAM. Which card ages better for OpenGL developers on Linux and Windows 2000?',
        },
        {
            topic  => 'Hardware',
            title  => 'IBM Deskstar 75GXP Hits 75GB at 7200 RPM Using Glass Platters',
            author => 'scsi_purist',
            dept   => 'from-the-spinning-rust-forever-dept',
            url    => 'http://www.storage.ibm.com/',
            score  => 27,
            body   => 'At 15GB per platter and Ultra ATA/100 interface, IDE storage is nipping at the heels of 10,000 RPM Ultra160 SCSI drives for sequential throughput. Of course, real servers still keep /var/log on hardware RAID-5 SCSI arrays -- right?',
        },
        {
            topic  => 'Hardware',
            title  => 'Sun UltraSPARC III Preview: 64-Bit Workstations Enter the 750MHz Era',
            author => 'sparc_station',
            dept   => 'from-the-dot-in-dot-com-dept',
            url    => 'http://www.sun.com/',
            score  => 22,
            body   => 'Sun Microsystems showed off early UltraSPARC III silicon with an integrated memory controller, 8MB external L2 cache, and copper interconnects designed to scale cleanly to 1,000-way enterprise racks.',
        },

        # BSD (5)
        {
            topic  => 'BSD',
            title  => 'FreeBSD 4.0-RELEASE Ships With kqueue Preview, IPsec, and Rock-Solid VM',
            author => 'bsd_daemon',
            dept   => 'from-the-uptime-measured-in-years-dept',
            url    => 'http://www.freebsd.org/releases/4.0R/',
            score  => 54,
            body   => 'FreeBSD 4.0-RELEASE is out on ftp.freebsd.org! Featuring the unified VM/buffer cache that powers Walnut Creek CDROM and Yahoo!, KAME IPv6/IPsec integration, Soft Updates for blazing FFS metadata writes, and upcoming O(1) event notification via kqueue.',
        },
        {
            topic  => 'BSD',
            title  => 'OpenBSD 2.7: OpenSSH 2.1, ProPolice Ideas, and Four Years Without a Remote Hole',
            author => 'theo_admirer',
            dept   => 'from-the-proactive-security-audit-dept',
            url    => 'http://www.openbsd.org/27.html',
            score  => 61,
            body   => 'Theo de Raadt\'s OpenBSD 2.7 lands with OpenSSH 2.1 supporting SSH protocol v2, Blowfish password hashing by default, and a spotless default-install remote security record. Time to retire telnet and rsh on every router and bastion host.',
        },
        {
            topic  => 'BSD',
            title  => 'NetBSD 1.4.2 Runs Cleanly on Everything From VAX to Sega Dreamcast',
            author => 'toaster_hacker',
            dept   => 'from-the-of-course-it-runs-netbsd-dept',
            url    => 'http://www.netbsd.org/',
            score  => 31,
            body   => 'NetBSD\'s obsession with clean machine-independent abstractions pays off again: 1.4.2 boots cleanly across more than twenty CPU architectures, with pkgsrc delivering reproducible builds on Amiga, Sparc64, MIPS, and SH4 hardware.',
        },
        {
            topic  => 'BSD',
            title  => 'Soft Updates vs Journaling: Kirk McKusick Explains FFS Metadata Integrity',
            author => 'ffs_wizard',
            dept   => 'from-the-dependency-graph-dept',
            url    => 'http://www.mckusick.com/softdep/',
            score  => 36,
            body   => 'Instead of writing every metadata change twice to a journal, BSD Soft Updates orders block writes in memory so the on-disk filesystem is always consistent -- with leaked blocks reclaimed lazily in the background.',
        },
        {
            topic  => 'BSD',
            title  => 'The C10K Problem: Handling 10,000 Simultaneous Connections on One Box',
            author => 'kegel_reader',
            dept   => 'from-the-select-vs-poll-vs-kqueue-dept',
            url    => 'http://www.kegel.com/c10k.html',
            score  => 48,
            body   => 'Dan Kegel\'s famous C10K essay makes the rounds: modern gigabit NICs and 1GB RAM servers are plenty fast for 10,000 concurrent sockets, provided you ditch thread-per-connection overhead and master non-blocking event loops.',
        },

        # AskSlashBBS (5)
        {
            topic  => 'AskSlashBBS',
            title  => 'Ask SlashBBS: Vim vs Emacs in 2000 -- Has Anything Actually Changed?',
            author => 'editor_peacekeeper',
            dept   => 'from-the-holy-war-tuesday-dept',
            url    => '',
            score  => 45,
            body   => 'With Vim 5.6 adding slick syntax highlighting and XEmacs 21 sporting a full GUI toolbar, I\'m curious what seasoned hackers actually live in over a 56k SSH session at 2 AM. Bonus points for defending ed(1) as the standard text editor.',
        },
        {
            topic  => 'AskSlashBBS',
            title  => 'Ask SlashBBS: Best Quiet Mid-Tower Case for a Bedroom Linux Server?',
            author => 'silent_rack',
            dept   => 'from-the-45-decibel-delta-fan-dept',
            url    => '',
            score  => 28,
            body   => 'My dual-Celeron BP6 box sounds like a Boeing 737 spooling up for takeoff whenever I run SETI@home overnight. Looking for recommendations on sturdy steel cases, Panaflo 80mm fans, and power supplies that won\'t keep my roommate awake.',
        },
        {
            topic  => 'AskSlashBBS',
            title  => 'Ask SlashBBS: Will Ogg Vorbis Actually Replace MP3 Before Patents Bite?',
            author => 'audio_codec_nerd',
            dept   => 'from-the-free-as-in-speech-audio-dept',
            url    => 'http://www.xiph.org/ogg/vorbis/',
            score  => 37,
            body   => 'Fraunhofer and Thomson are tightening MP3 encoder licensing just as Xiphophorus releases early Ogg Vorbis betas with better quality at 128kbps and a clean BSD license. Will Winamp, XMMS, and portable Rio players adopt it in time?',
        },
        {
            topic  => 'AskSlashBBS',
            title  => 'Ask SlashBBS: How Do You Back Up 40GB of Home Code Without DDS-4 Tape?',
            author => 'tar_cvzf',
            dept   => 'from-the-raid-is-not-a-backup-dept',
            url    => '',
            score  => 25,
            body   => 'CD-R spindles are cheap at $0.40 a disc, but burning sixty 650MB discs every Sunday is madness. Are people using rsync over SSH to a spare box, removable IDE drive bays, or biting the bullet on an AIT/DLT tape drive?',
        },
        {
            topic  => 'AskSlashBBS',
            title  => 'Ask SlashBBS: Why Do Modern Web Pages Need 300KB of Spacer GIFs and Java Applets?',
            author => 'lynx_user',
            dept   => 'from-the-fits-in-one-tcp-window-dept',
            url    => '',
            score  => 52,
            body   => 'I miss when a web page loaded instantaneously in Netscape 4.7 or Lynx over ISDN. Clean HTML tables, crisp inline styles, and zero client-side bloat can still render rich threaded discussions in under a millisecond. Change my mind.',
        },
    );

    my @authors = qw(
        AnonymousCoward pudge chromatic mjd r00t_42 bsd_daemon kuro5hin_refugee
        beowulf_builder CmdrTaco Hemos silicon_sniper lynx_user apt_get_guru
        sparc_station ffs_wizard tar_cvzf editor_peacekeeper theo_admirer
    );

    my @root_templates = (
        [ 'Benchmarks or it didn\'t happen',
          'We tested this exact setup on a dual-PIII 550 with 512MB PC100 ECC SDRAM last weekend. Latency dropped by almost 40% under sustained load, and context switches fell off a cliff once we tuned the socket buffers.',
          5, 'Insightful' ],
        [ 'Worth reading the fine print',
          'Before rolling this into production, check the mailing list archives from March. There is a subtle edge case under high interrupt rates on older 3Com 3c59x NICs, though a two-line patch already landed in CVS.',
          4, 'Informative' ],
        [ 'Imagine a Beowulf cluster of these!',
          'First post! Wait -- second post. Seriously though, wire sixteen of these together over switched Fast Ethernet and you could render Toy Story in your dorm closet while heating the entire floor.',
          3, 'Funny' ],
        [ 'How does this compare on older hardware?',
          'Still running a trusty Pentium Pro 200MHz with 128MB EDO RAM as my home gateway and mail server. As long as it compiles cleanly with egcs and doesn\'t bloat RSS past 16MB, I\'m upgrading tonight.',
          2, 'Informative' ],
        [ 'In Soviet Russia, daemon forks YOU',
          'All your cycles are belong to us. Also, nobody ever got fired for running Solaris on SPARC... except maybe the dot-com CFO who paid list price for the support contract.',
          0, 'Offtopic' ],
    );

    my @reply_templates = (
        [ 'Re: Benchmarks on real traffic',
          'Can confirm. We saw identical numbers after switching from fork-per-request CGI to a persistent single-process event loop. Coalescing HTTP headers and body into one syswrite() alone eliminated the 40ms delayed-ACK stall.',
          5, 'Insightful' ],
        [ 'Re: Patch status in CVS',
          'Good catch -- I just verified the diff in CVS HEAD. Applying it cleanly fixed the ring-buffer wraparound under heavy ab -k concurrency tests.',
          4, 'Informative' ],
        [ 'Re: Dorm room power budget',
          'Our RA tripped the hallway breaker at node #9. Switched to undervolted chips and 80mm Panaflos and made it all the way through finals week without a kernel panic.',
          3, 'Funny' ],
        [ 'Re: Memory footprint matters',
          'Exactly right. Keeping hot data structures compact and avoiding unnecessary regex allocations in the render loop makes even modest hardware feel instant.',
          4, 'Insightful' ],
        [ 'Re: Flamebait much?',
          'Please read the FAQ before posting generic OS advocacy. We are trying to compare actual engineering trade-offs here, not replay 1998 Usenet threads.',
          -1, 'Flamebait' ],
    );

    my @deep_templates = (
        [ 'Re: Delayed-ACK + Nagle interaction',
          'Classic Stevens TCP/IP Illustrated Vol. 1 territory! Writing headers in one write() and body in a second write() triggers Nagle waiting on the peer\'s delayed ACK. Single-buffer syswrite() solves it cleanly every time.',
          5, 'Insightful' ],
        [ 'Re: Confirmed on loopback and LAN',
          'Measured with tcpdump -tt on 100Base-T: went from 41.2ms per keep-alive request down to 0.18ms immediately. That single trick is worth its weight in gold.',
          4, 'Informative' ],
    );

    # Seed 25 stories + 190 nested comments deterministically (depths 0, 1, 2)
    my $idx = 0;
    for my $st (@seed_stories) {
        $idx++;
        my $story_ts = $t0 + ($idx * 3600) + (($idx % 5) * 420);
        my $story = $self->create_story(
            title      => $st->{title},
            author     => $st->{author},
            topic      => $st->{topic},
            dept       => $st->{dept},
            url        => $st->{url},
            body       => $st->{body},
            score      => $st->{score},
            created_at => $story_ts,
        );

        my $sid = $story->{id};
        # 4 top-level comments per story = 100 top-level
        my @root_ids;
        for my $r (0 .. 3) {
            my $tpl = $root_templates[($idx + $r) % scalar(@root_templates)];
            my $auth = $authors[($idx * 3 + $r) % scalar(@authors)];
            my $c = $self->create_comment(
                story_id   => $sid,
                parent_id  => 0,
                author     => $auth,
                subject    => $tpl->[0],
                body       => $tpl->[1],
                score      => $tpl->[2],
                mod_tag    => $tpl->[3],
                created_at => $story_ts + 300 + ($r * 480),
            );
            push @root_ids, $c->{id};
        }

        # 2..3 depth-1 replies per story (~65 replies)
        my @mid_ids;
        my $mid_count = ($idx % 2 == 0) ? 3 : 2;
        for my $m (0 .. $mid_count - 1) {
            my $parent_id = $root_ids[$m % scalar(@root_ids)];
            my $tpl  = $reply_templates[($idx + $m) % scalar(@reply_templates)];
            my $auth = $authors[($idx * 5 + $m + 2) % scalar(@authors)];
            my $c = $self->create_comment(
                story_id   => $sid,
                parent_id  => $parent_id,
                author     => $auth,
                subject    => $tpl->[0],
                body       => $tpl->[1],
                score      => $tpl->[2],
                mod_tag    => $tpl->[3],
                created_at => $story_ts + 2400 + ($m * 510),
            );
            push @mid_ids, $c->{id};
        }

        # 1..2 depth-2 nested replies on select stories (~35 deep replies; total ~200 comments)
        my $deep_count = ($idx % 3 == 0) ? 2 : 1;
        for my $d (0 .. $deep_count - 1) {
            my $parent_id = $mid_ids[$d % scalar(@mid_ids)];
            my $tpl  = $deep_templates[($idx + $d) % scalar(@deep_templates)];
            my $auth = $authors[($idx * 7 + $d + 4) % scalar(@authors)];
            $self->create_comment(
                story_id   => $sid,
                parent_id  => $parent_id,
                author     => $auth,
                subject    => $tpl->[0],
                body       => $tpl->[1],
                score      => $tpl->[2],
                mod_tag    => $tpl->[3],
                created_at => $story_ts + 4200 + ($d * 600),
            );
        }
    }
}

1;
