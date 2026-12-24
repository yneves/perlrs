package PlanetWire::DB;

use strict;
use warnings;

use Fcntl qw(O_RDWR O_CREAT O_APPEND O_TRUNC SEEK_SET SEEK_END);
use POSIX qw(EINTR);
use File::Path qw(make_path);
use List::Util qw(min);
use PlanetWire::XML;

my $WIRE_MAGIC   = 'PWIR';
my $WIRE_VERSION = 1;
my $BIT_MAGIC    = 'PBIT';
my $BIT_VERSION  = 1;

my $REC_FEED = 1;
my $REC_ITEM = 2;

sub new {
    my ($class, %args) = @_;
    my $data_dir = $args{data_dir} or die "PlanetWire::DB requires data_dir\n";
    my $auto_seed = exists $args{auto_seed} ? $args{auto_seed} : 1;

    make_path($data_dir) unless -d $data_dir;

    my $self = {
        data_dir      => $data_dir,
        wire_path     => "$data_dir/wire.bin",
        bit_path      => "$data_dir/state.bit",
        wire_fh       => undef,
        feeds         => [],       # 1-indexed via feed_by_id, ordered list here
        feed_by_id    => {},
        feed_by_slug  => {},
        feed_by_url   => {},
        items         => [],       # ordered by insertion
        item_by_id    => {},
        dedup         => {},       # "$feed_id:$hash_hex" => $item_id
        next_feed_id  => 1,
        next_item_id  => 1,
        read_bits     => '',       # compact vec(..., $item_id, 1)
        star_bits     => '',       # compact vec(..., $item_id, 1)
        etag_version  => 1,
        unread_count  => 0,
        starred_count => 0,
    };
    bless $self, $class;

    $self->_open_and_load();

    if ($auto_seed && scalar(@{ $self->{feeds} }) == 0) {
        $self->_seed_defaults();
    }

    return $self;
}

# Pure-Perl 64-bit content hash (two independent 32-bit FNV-1a passes + length mix)
# Safe within 64-bit signed integer arithmetic on both perl v5.34 and perlrs.
sub content_hash64 {
    my ($str) = @_;
    $str = '' unless defined $str;
    my $h1 = 2166136261;
    my $h2 = 3655213040; # 0x811c9dc5 ^ 0x5bd1e995
    my $len = length($str);

    for my $b (unpack('C*', $str)) {
        $h1 = (($h1 ^ $b) * 16777619) & 0xFFFFFFFF;
        $h2 = (($h2 ^ ($b ^ 0xA5)) * 16777619) & 0xFFFFFFFF;
    }

    $h2 = (($h2 ^ $len) * 16777619) & 0xFFFFFFFF;
    my $hex = sprintf('%08x%08x', $h1, $h2);
    return ($h1, $h2, $hex);
}

sub slugify {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s = lc($s);
    $s =~ s/[^a-z0-9]+/-/g;
    $s =~ s/^-+//;
    $s =~ s/-+$//;
    return $s ne '' ? $s : 'feed';
}

sub _syswrite_all {
    my ($fh, $buf) = @_;
    my $len = length($buf);
    my $off = 0;
    while ($off < $len) {
        my $n = syswrite($fh, $buf, $len - $off, $off);
        if (!defined $n) {
            next if $! == EINTR;
            die "syswrite failed: $!\n";
        }
        die "syswrite returned 0\n" if $n == 0;
        $off += $n;
    }
    return $off;
}

sub _sysread_all {
    my ($fh, $want) = @_;
    my $buf = '';
    while (length($buf) < $want) {
        my $chunk = '';
        my $n = sysread($fh, $chunk, $want - length($buf));
        if (!defined $n) {
            next if $! == EINTR;
            die "sysread failed: $!\n";
        }
        last if $n == 0;
        $buf .= $chunk;
    }
    return $buf;
}

sub _pack_str {
    my ($s) = @_;
    $s = '' unless defined $s;
    return pack('N', length($s)) . $s;
}

sub _unpack_str {
    my ($buf_ref, $pos_ref) = @_;
    return '' if $$pos_ref + 4 > length($$buf_ref);
    my $slen = unpack('N', substr($$buf_ref, $$pos_ref, 4));
    $$pos_ref += 4;
    return '' if $$pos_ref + $slen > length($$buf_ref);
    my $s = substr($$buf_ref, $$pos_ref, $slen);
    $$pos_ref += $slen;
    return $s;
}

sub _open_and_load {
    my ($self) = @_;

    my $wire_exists = (-f $self->{wire_path}) ? 1 : 0;
    sysopen(my $wfh, $self->{wire_path}, O_RDWR | O_CREAT, 0644)
        or die "Cannot open $self->{wire_path}: $!\n";
    $self->{wire_fh} = $wfh;

    my $size = sysseek($wfh, 0, SEEK_END);
    die "Cannot seek $self->{wire_path}: $!\n" unless defined $size;

    if (!$wire_exists || $size == 0) {
        sysseek($wfh, 0, SEEK_SET);
        _syswrite_all($wfh, pack('a4NNN', $WIRE_MAGIC, $WIRE_VERSION, 0, 0));
    } else {
        sysseek($wfh, 0, SEEK_SET);
        my $hdr = _sysread_all($wfh, 16);
        die "Corrupt wire.bin header\n" if length($hdr) < 16;
        my ($magic, $ver) = unpack('a4N', $hdr);
        die "Invalid wire.bin magic: $magic\n" if $magic ne $WIRE_MAGIC;
        die "Unsupported wire.bin version: $ver\n" if $ver != $WIRE_VERSION;

        while (1) {
            my $rhdr = _sysread_all($wfh, 20);
            last if length($rhdr) == 0;
            last if length($rhdr) < 20;
            my ($rec_type, $flags, $resv, $rec_id, $h1, $h2, $plen) = unpack('CCnNNNN', $rhdr);
            my $payload = _sysread_all($wfh, $plen);
            last if length($payload) < $plen;
            my $hash_hex = sprintf('%08x%08x', $h1, $h2);

            if ($rec_type == $REC_FEED) {
                $self->_decode_feed_record($rec_id, $hash_hex, $payload);
            } elsif ($rec_type == $REC_ITEM) {
                $self->_decode_item_record($rec_id, $hash_hex, $payload);
            }
        }
    }

    $self->_load_state();
    $self->_recompute_counts();
}

sub _decode_feed_record {
    my ($self, $feed_id, $hash_hex, $payload) = @_;
    my $pos = 0;
    my $created_at  = unpack('N', substr($payload, $pos, 4)); $pos += 4;
    my $slug        = _unpack_str(\$payload, \$pos);
    my $title       = _unpack_str(\$payload, \$pos);
    my $site_url    = _unpack_str(\$payload, \$pos);
    my $feed_url    = _unpack_str(\$payload, \$pos);
    my $format      = _unpack_str(\$payload, \$pos);
    my $description = _unpack_str(\$payload, \$pos);

    my $feed = {
        id           => $feed_id,
        slug         => $slug,
        title        => $title,
        site_url     => $site_url,
        feed_url     => $feed_url,
        format       => $format || 'rss',
        description  => $description,
        created_at   => $created_at,
        hash         => $hash_hex,
        item_count   => 0,
        unread_count => 0,
    };

    push @{ $self->{feeds} }, $feed;
    $self->{feed_by_id}{$feed_id} = $feed;
    $self->{feed_by_slug}{$slug}  = $feed if $slug ne '';
    $self->{feed_by_url}{$feed_url} = $feed if $feed_url ne '';
    $self->{next_feed_id} = $feed_id + 1 if $feed_id >= $self->{next_feed_id};
}

sub _decode_item_record {
    my ($self, $item_id, $hash_hex, $payload) = @_;
    my $pos = 0;
    my ($feed_id, $published_at, $ingested_at) = unpack('NNN', substr($payload, $pos, 12));
    $pos += 12;
    my $guid       = _unpack_str(\$payload, \$pos);
    my $title      = _unpack_str(\$payload, \$pos);
    my $link       = _unpack_str(\$payload, \$pos);
    my $author     = _unpack_str(\$payload, \$pos);
    my $summary    = _unpack_str(\$payload, \$pos);
    my $content    = _unpack_str(\$payload, \$pos);
    my $cats_str   = _unpack_str(\$payload, \$pos);
    my @cats       = ($cats_str ne '') ? split(/,/, $cats_str) : ();

    my $feed = $self->{feed_by_id}{$feed_id};
    my $item = {
        id           => $item_id,
        feed_id      => $feed_id,
        feed_title   => $feed ? $feed->{title} : "Feed #$feed_id",
        feed_slug    => $feed ? $feed->{slug}  : "feed-$feed_id",
        published_at => $published_at,
        ingested_at  => $ingested_at,
        guid         => $guid,
        title        => $title,
        link         => $link,
        author       => $author,
        summary      => $summary,
        content      => $content,
        categories   => \@cats,
        hash         => $hash_hex,
    };

    push @{ $self->{items} }, $item;
    $self->{item_by_id}{$item_id} = $item;
    $self->{dedup}{"$feed_id:$hash_hex"} = $item_id;
    $self->{next_item_id} = $item_id + 1 if $item_id >= $self->{next_item_id};
}

sub _load_state {
    my ($self) = @_;
    if (!-f $self->{bit_path}) {
        $self->{read_bits}    = '';
        $self->{star_bits}    = '';
        $self->{etag_version} = 1;
        $self->save_state();
        return;
    }

    sysopen(my $bfh, $self->{bit_path}, O_RDWR, 0644)
        or die "Cannot open $self->{bit_path}: $!\n";
    my $hdr = _sysread_all($bfh, 20);
    if (length($hdr) == 20) {
        my ($magic, $ver, $etag_v, $rlen, $slen) = unpack('a4NNNN', $hdr);
        if ($magic eq $BIT_MAGIC && $ver == $BIT_VERSION) {
            $self->{etag_version} = $etag_v > 0 ? $etag_v : 1;
            $self->{read_bits}    = $rlen > 0 ? _sysread_all($bfh, $rlen) : '';
            $self->{star_bits}    = $slen > 0 ? _sysread_all($bfh, $slen) : '';
        }
    }
    close($bfh);
}

sub save_state {
    my ($self) = @_;
    my $rb = defined $self->{read_bits} ? $self->{read_bits} : '';
    my $sb = defined $self->{star_bits} ? $self->{star_bits} : '';
    my $frame = pack('a4NNNN', $BIT_MAGIC, $BIT_VERSION, $self->{etag_version}, length($rb), length($sb))
              . $rb . $sb;

    my $tmp = $self->{bit_path} . '.tmp';
    sysopen(my $bfh, $tmp, O_RDWR | O_CREAT | O_TRUNC, 0644)
        or die "Cannot open $tmp: $!\n";
    _syswrite_all($bfh, $frame);
    close($bfh);

    if (!rename($tmp, $self->{bit_path})) {
        # Fallback direct overwrite if rename fails on unusual FS
        sysopen(my $dfh, $self->{bit_path}, O_RDWR | O_CREAT | O_TRUNC, 0644)
            or die "Cannot write $self->{bit_path}: $!\n";
        _syswrite_all($dfh, $frame);
        close($dfh);
        unlink($tmp);
    }
    return 1;
}

sub _recompute_counts {
    my ($self) = @_;
    for my $f (@{ $self->{feeds} }) {
        $f->{item_count}   = 0;
        $f->{unread_count} = 0;
    }
    my $unread  = 0;
    my $starred = 0;
    for my $it (@{ $self->{items} }) {
        my $f = $self->{feed_by_id}{ $it->{feed_id} };
        $f->{item_count}++ if $f;
        if (!vec($self->{read_bits}, $it->{id}, 1)) {
            $unread++;
            $f->{unread_count}++ if $f;
        }
        if (vec($self->{star_bits}, $it->{id}, 1)) {
            $starred++;
        }
    }
    $self->{unread_count}  = $unread;
    $self->{starred_count} = $starred;
}

sub close {
    my ($self) = @_;
    if ($self->{wire_fh}) {
        close($self->{wire_fh});
        $self->{wire_fh} = undef;
    }
}

sub etag_version {
    my ($self) = @_;
    return $self->{etag_version};
}

sub etag {
    my ($self, $scope) = @_;
    if (defined $scope && $scope ne '') {
        return sprintf('"pw-%d-%s"', $self->{etag_version}, $scope);
    }
    return sprintf('"pw-%d"', $self->{etag_version});
}

sub stats {
    my ($self) = @_;
    return {
        feeds       => scalar(@{ $self->{feeds} }),
        items       => scalar(@{ $self->{items} }),
        unread      => $self->{unread_count},
        starred     => $self->{starred_count},
        etag        => $self->etag(),
        etag_ver    => $self->{etag_version},
        read_bytes  => length($self->{read_bits}),
        star_bytes  => length($self->{star_bits}),
    };
}

sub ensure_feed {
    my ($self, %f) = @_;
    my $feed_url = defined $f{feed_url} ? $f{feed_url} : '';
    my $title    = defined $f{title}    ? $f{title}    : '';
    my $slug     = defined $f{slug} && $f{slug} ne '' ? slugify($f{slug}) : slugify($title || $feed_url);

    if ($feed_url ne '' && exists $self->{feed_by_url}{$feed_url}) {
        return $self->{feed_by_url}{$feed_url};
    }
    if ($slug ne '' && exists $self->{feed_by_slug}{$slug}) {
        return $self->{feed_by_slug}{$slug};
    }

    my $feed_id    = $self->{next_feed_id}++;
    my $created_at = int(defined $f{created_at} ? $f{created_at} : CORE::time());
    my $site_url   = defined $f{site_url}    ? $f{site_url}    : '';
    my $format     = defined $f{format}      ? $f{format}      : 'rss';
    my $desc       = defined $f{description} ? $f{description} : '';
    $title         = $slug if $title eq '';

    my ($h1, $h2, $hash_hex) = content_hash64("feed\0$slug\0$feed_url");

    my $payload = pack('N', $created_at)
                . _pack_str($slug)
                . _pack_str($title)
                . _pack_str($site_url)
                . _pack_str($feed_url)
                . _pack_str($format)
                . _pack_str($desc);

    my $frame = pack('CCnNNNN', $REC_FEED, 0, 0, $feed_id, $h1, $h2, length($payload)) . $payload;
    sysseek($self->{wire_fh}, 0, SEEK_END);
    _syswrite_all($self->{wire_fh}, $frame);

    my $feed = {
        id           => $feed_id,
        slug         => $slug,
        title        => $title,
        site_url     => $site_url,
        feed_url     => $feed_url,
        format       => $format,
        description  => $desc,
        created_at   => $created_at,
        hash         => $hash_hex,
        item_count   => 0,
        unread_count => 0,
    };

    push @{ $self->{feeds} }, $feed;
    $self->{feed_by_id}{$feed_id}   = $feed;
    $self->{feed_by_slug}{$slug}    = $feed;
    $self->{feed_by_url}{$feed_url} = $feed if $feed_url ne '';

    return $feed;
}

sub ingest_xml {
    my ($self, $xml, %opts) = @_;
    my $parsed = PlanetWire::XML::parse_feed($xml);
    return undef unless $parsed;

    my $ch = $parsed->{channel};
    my $feed_title = (defined $opts{feed_title} && $opts{feed_title} ne '')
        ? $opts{feed_title}
        : ($ch->{title} ne '' ? $ch->{title} : 'Untitled Feed');
    my $feed_url = (defined $opts{feed_url} && $opts{feed_url} ne '')
        ? $opts{feed_url}
        : ($ch->{self_url} ne '' ? $ch->{self_url} : $ch->{link});

    my $feed = $self->ensure_feed(
        slug        => $opts{slug},
        title       => $feed_title,
        site_url    => $opts{site_url} || $ch->{link} || '',
        feed_url    => $feed_url,
        format      => $parsed->{format},
        description => $ch->{description} || '',
    );

    my $now        = defined($opts{ingested_at}) ? int($opts{ingested_at}) : CORE::time();
    my $added      = 0;
    my $duplicates = 0;
    my @added_ids;
    my $batch_buf  = '';

    for my $raw (@{ $parsed->{items} }) {
        my $identity = ($raw->{guid} ne '')  ? $raw->{guid}
                     : ($raw->{link} ne '')  ? $raw->{link}
                     :                         $raw->{title};
        my ($h1, $h2, $hash_hex) = content_hash64("$feed->{id}\0$identity");
        my $dedup_key = "$feed->{id}:$hash_hex";

        if (exists $self->{dedup}{$dedup_key}) {
            $duplicates++;
            next;
        }

        my $item_id = $self->{next_item_id}++;
        my $pub_at  = ($raw->{published_epoch} && $raw->{published_epoch} > 0)
            ? int($raw->{published_epoch})
            : $now;
        my @cats = ($raw->{categories} && ref($raw->{categories}) eq 'ARRAY')
            ? @{ $raw->{categories} }
            : ();
        my $cats_str = join(',', @cats);

        my $payload = pack('NNN', $feed->{id}, $pub_at, $now)
                    . _pack_str($raw->{guid})
                    . _pack_str($raw->{title})
                    . _pack_str($raw->{link})
                    . _pack_str($raw->{author})
                    . _pack_str($raw->{summary})
                    . _pack_str($raw->{content})
                    . _pack_str($cats_str);

        $batch_buf .= pack('CCnNNNN', $REC_ITEM, 0, 0, $item_id, $h1, $h2, length($payload)) . $payload;

        my $item = {
            id           => $item_id,
            feed_id      => $feed->{id},
            feed_title   => $feed->{title},
            feed_slug    => $feed->{slug},
            published_at => $pub_at,
            ingested_at  => $now,
            guid         => $raw->{guid},
            title        => $raw->{title},
            link         => $raw->{link},
            author       => $raw->{author},
            summary      => $raw->{summary},
            content      => $raw->{content},
            categories   => \@cats,
            hash         => $hash_hex,
        };

        push @{ $self->{items} }, $item;
        $self->{item_by_id}{$item_id} = $item;
        $self->{dedup}{$dedup_key}    = $item_id;
        $feed->{item_count}++;
        $feed->{unread_count}++;
        $self->{unread_count}++;
        $added++;
        push @added_ids, $item_id;
    }

    if (length($batch_buf) > 0) {
        sysseek($self->{wire_fh}, 0, SEEK_END);
        _syswrite_all($self->{wire_fh}, $batch_buf);
    }

    if ($added > 0 && !$opts{defer_state_save}) {
        $self->{etag_version}++;
        $self->save_state();
    }

    return {
        feed_id    => $feed->{id},
        feed_slug  => $feed->{slug},
        feed_title => $feed->{title},
        format     => $parsed->{format},
        parsed     => scalar(@{ $parsed->{items} }),
        added      => $added,
        duplicates => $duplicates,
        added_ids  => \@added_ids,
        etag       => $self->etag(),
    };
}

sub is_read {
    my ($self, $item_id) = @_;
    return 0 if !defined $item_id || $item_id < 1;
    return vec($self->{read_bits}, int($item_id), 1) ? 1 : 0;
}

sub is_starred {
    my ($self, $item_id) = @_;
    return 0 if !defined $item_id || $item_id < 1;
    return vec($self->{star_bits}, int($item_id), 1) ? 1 : 0;
}

sub set_read {
    my ($self, $item_id, $state, $defer_save) = @_;
    $item_id = int($item_id || 0);
    my $item = $self->{item_by_id}{$item_id};
    return undef unless $item;

    my $new_val = $state ? 1 : 0;
    my $old_val = vec($self->{read_bits}, $item_id, 1) ? 1 : 0;

    if ($new_val != $old_val) {
        vec($self->{read_bits}, $item_id, 1) = $new_val;
        my $feed = $self->{feed_by_id}{ $item->{feed_id} };
        if ($new_val == 1) {
            $self->{unread_count}-- if $self->{unread_count} > 0;
            $feed->{unread_count}-- if $feed && $feed->{unread_count} > 0;
        } else {
            $self->{unread_count}++;
            $feed->{unread_count}++ if $feed;
        }
        $self->{etag_version}++;
        $self->save_state() unless $defer_save;
    }

    return $new_val;
}

sub toggle_read {
    my ($self, $item_id) = @_;
    $item_id = int($item_id || 0);
    return undef unless exists $self->{item_by_id}{$item_id};
    my $cur = $self->is_read($item_id);
    return $self->set_read($item_id, $cur ? 0 : 1);
}

sub set_starred {
    my ($self, $item_id, $state, $defer_save) = @_;
    $item_id = int($item_id || 0);
    return undef unless exists $self->{item_by_id}{$item_id};

    my $new_val = $state ? 1 : 0;
    my $old_val = vec($self->{star_bits}, $item_id, 1) ? 1 : 0;

    if ($new_val != $old_val) {
        vec($self->{star_bits}, $item_id, 1) = $new_val;
        if ($new_val == 1) {
            $self->{starred_count}++;
        } else {
            $self->{starred_count}-- if $self->{starred_count} > 0;
        }
        $self->{etag_version}++;
        $self->save_state() unless $defer_save;
    }

    return $new_val;
}

sub toggle_starred {
    my ($self, $item_id) = @_;
    $item_id = int($item_id || 0);
    return undef unless exists $self->{item_by_id}{$item_id};
    my $cur = $self->is_starred($item_id);
    return $self->set_starred($item_id, $cur ? 0 : 1);
}

sub list_feeds {
    my ($self) = @_;
    return [ @{ $self->{feeds} } ];
}

sub find_feed {
    my ($self, $key) = @_;
    return undef if !defined $key || $key eq '';
    if ($key =~ /^\d+$/) {
        return $self->{feed_by_id}{ int($key) };
    }
    return $self->{feed_by_slug}{$key};
}

sub get_item {
    my ($self, $item_id) = @_;
    $item_id = int($item_id || 0);
    my $it = $self->{item_by_id}{$item_id};
    return undef unless $it;
    return {
        %$it,
        read    => $self->is_read($item_id),
        starred => $self->is_starred($item_id),
    };
}

sub query_items {
    my ($self, %opts) = @_;
    my $filter  = lc($opts{filter} || 'all');
    my $feed_id = undef;
    if (defined $opts{feed} && $opts{feed} ne '' && $opts{feed} ne 'all') {
        my $f = $self->find_feed($opts{feed});
        return [] unless $f;
        $feed_id = $f->{id};
    }

    my @out;
    for my $it (@{ $self->{items} }) {
        next if defined $feed_id && $it->{feed_id} != $feed_id;
        my $read    = vec($self->{read_bits}, $it->{id}, 1) ? 1 : 0;
        my $starred = vec($self->{star_bits}, $it->{id}, 1) ? 1 : 0;
        next if $filter eq 'unread'  && $read;
        next if $filter eq 'starred' && !$starred;
        push @out, {
            %$it,
            read    => $read,
            starred => $starred,
        };
    }

    # Newest first, tie-break by descending id
    @out = sort {
        ($b->{published_at} <=> $a->{published_at}) || ($b->{id} <=> $a->{id})
    } @out;

    if (defined $opts{limit} && $opts{limit} > 0 && @out > $opts{limit}) {
        @out = @out[ 0 .. $opts{limit} - 1 ];
    }

    return \@out;
}

# ==============================================================================
# Authentic Year-2000 Embedded RSS 2.0 & Atom 1.0 Seed Fixtures (8 feeds, 64 items)
# Parsed live through PlanetWire::XML::parse_feed on initial bootstrap.
# ==============================================================================
sub _seed_defaults {
    my ($self) = @_;
    my $fixtures = _seed_xml_fixtures();

    for my $fx (@$fixtures) {
        $self->ingest_xml(
            $fx->{xml},
            slug             => $fx->{slug},
            feed_url         => $fx->{feed_url},
            ingested_at      => 954547200,
            defer_state_save => 1,
        );
    }

    # Pre-mark a handful of older entries read & classic essays starred so the
    # initial Bloglines UI demonstrates read/unread/starred states & bitsets.
    for my $rid (8, 16, 24, 32, 40, 48) {
        $self->set_read($rid, 1, 1) if exists $self->{item_by_id}{$rid};
    }
    for my $sid (1, 9, 33, 57) {
        $self->set_starred($sid, 1, 1) if exists $self->{item_by_id}{$sid};
    }

    $self->{etag_version} = 1;
    $self->save_state();
    return 1;
}

sub _seed_xml_fixtures {
    return [
        # 1. use.perl.org (RSS 2.0)
        {
            slug     => 'use-perl-org',
            feed_url => 'http://use.perl.org/index.rss',
            xml      => <<'XML_USE_PERL',
<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>use.perl.org</title>
    <link>http://use.perl.org/</link>
    <description>All the Perl that&apos;s Practical to Extract and Report</description>
    <language>en-us</language>
    <item>
      <title>Perl 5.6.0 &amp; Lexical Warnings Ship to CPAN Mirrors</title>
      <link>http://use.perl.org/articles/00/11/14/1830210.shtml</link>
      <guid>urn:useperl:2000:101</guid>
      <dc:creator>pudge</dc:creator>
      <pubDate>Tue, 14 Nov 2000 18:30:00 GMT</pubDate>
      <category>perl5</category>
      <category>release</category>
      <description><![CDATA[Perl 5.6.0 brings lexical <code>use warnings</code>, <code>our</code> declarations, UTF-8 groundwork, and 64-bit integer support across Solaris, Linux, and BSD mirrors.]]></description>
      <content:encoded><![CDATA[Perl 5.6.0 brings lexical <code>use warnings</code>, <code>our</code> declarations, weak references, and 64-bit integer support across CPAN. Pumpking Gurusamy Sarathy noted that fine-grained warning categories replace crude global <code>-w</code> flags in large multi-module codebases.]]></content:encoded>
    </item>
    <item>
      <title>Damian Conway on Quantum::Superpositions &amp; Expressive Perl</title>
      <link>http://use.perl.org/articles/00/11/12/1415000.shtml</link>
      <guid>urn:useperl:2000:102</guid>
      <dc:creator>chromatic</dc:creator>
      <pubDate>Sun, 12 Nov 2000 14:15:00 GMT</pubDate>
      <category>cpan</category>
      <description>A walkthrough of operator overloading for &lt;code&gt;any()&lt;/code&gt; and &lt;code&gt;all()&lt;/code&gt; junctions &#8212; primality testing in one declarative expression.</description>
    </item>
    <item>
      <title>Perl 6 RFC Process Closes With 361 Community Proposals</title>
      <link>http://use.perl.org/articles/00/11/09/0945000.shtml</link>
      <guid>urn:useperl:2000:103</guid>
      <dc:creator>nat</dc:creator>
      <pubDate>Thu, 09 Nov 2000 09:45:00 GMT</pubDate>
      <category>perl6</category>
      <description><![CDATA[Larry Wall begins synthesizing 361 RFCs into the first Apocalypses while Dan Sugalski sketches the register-based bytecode VM internals.]]></description>
    </item>
    <item>
      <title>mod_perl 1.24 Powers High-Traffic Slashcode Sites</title>
      <link>http://use.perl.org/articles/00/11/05/2010000.shtml</link>
      <guid>urn:useperl:2000:104</guid>
      <dc:creator>stas</dc:creator>
      <pubDate>Sun, 05 Nov 2000 20:10:00 GMT</pubDate>
      <category>mod_perl</category>
      <description><![CDATA[Persistent Apache/Perl handlers, copy-on-write module preloading in startup.pl, and reverse-proxy buffering keep dynamic pages under 12ms on dual Pentium III boxes.]]></description>
    </item>
    <item>
      <title>Inside Perl&apos;s Backtracking Regex Engine &amp; Study Optimizations</title>
      <link>http://use.perl.org/articles/00/11/01/1120000.shtml</link>
      <guid>urn:useperl:2000:105</guid>
      <dc:creator>japhy</dc:creator>
      <pubDate>Wed, 01 Nov 2000 11:20:00 GMT</pubDate>
      <category>internals</category>
      <description><![CDATA[How <code>\G</code> anchored lexing and Boyer-Moore literal prefix scanning let pure-Perl XML tokenizers fly without XS compilation.]]></description>
    </item>
    <item>
      <title>YAPC::NA 2000 Pittsburgh Proceedings &amp; Lightning Talks Posted</title>
      <link>http://use.perl.org/articles/00/10/28/1600000.shtml</link>
      <guid>urn:useperl:2000:106</guid>
      <dc:creator>mjd</dc:creator>
      <pubDate>Sat, 28 Oct 2000 16:00:00 GMT</pubDate>
      <category>community</category>
      <description><![CDATA[Mark Jason Dominus debuted 5-minute Lightning Talks at Carnegie Mellon; slides on Memoize, iterators, and Higher-Order Perl are now mirrored.]]></description>
    </item>
    <item>
      <title>Bit-Vector Magic With Perl&apos;s Built-in vec() Function</title>
      <link>http://use.perl.org/articles/00/10/24/1305000.shtml</link>
      <guid>urn:useperl:2000:107</guid>
      <dc:creator>tchrist</dc:creator>
      <pubDate>Tue, 24 Oct 2000 13:05:00 GMT</pubDate>
      <category>algorithms</category>
      <description><![CDATA[Packing 100,000 boolean flags into 12.5 kilobytes of raw string storage with O(1) <code>vec()</code> access and direct <code>select()</code> fd masks.]]></description>
    </item>
    <item>
      <title>CPAN Passes 2,500 Distributions &amp; Automated Smoke Testers</title>
      <link>http://use.perl.org/articles/00/10/19/0815000.shtml</link>
      <guid>urn:useperl:2000:108</guid>
      <dc:creator>jhi</dc:creator>
      <pubDate>Thu, 19 Oct 2000 08:15:00 GMT</pubDate>
      <category>cpan</category>
      <description><![CDATA[Volunteers running CPAN Testers across Tru64, IRIX, Solaris, and Linux report automated pass/fail matrices within hours of PAUSE uploads.]]></description>
    </item>
  </channel>
</rss>
XML_USE_PERL
        },

        # 2. LWN Weekly (RSS 2.0)
        {
            slug     => 'lwn-weekly',
            feed_url => 'http://lwn.net/headlines/rss',
            xml      => <<'XML_LWN',
<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>LWN Weekly</title>
    <link>http://lwn.net/</link>
    <description>Linux Weekly News &#x2014; Kernel, Security, and Distributions</description>
    <item>
      <title>Linux 2.4.0-test11 VM Stability &amp; Page Cache Tuning</title>
      <link>http://lwn.net/2000/1116/kernel.php3</link>
      <guid>urn:lwn:2000:201</guid>
      <dc:creator>Jonathan Corbet</dc:creator>
      <pubDate>Thu, 16 Nov 2000 15:00:00 GMT</pubDate>
      <category>kernel</category>
      <description><![CDATA[Rik van Riel and Linus Torvalds converge on active/inactive page aging lists to prevent swap storms under heavy web-server load.]]></description>
    </item>
    <item>
      <title>Netfilter &amp; iptables Stateful Packet Inspection Replaces ipchains</title>
      <link>http://lwn.net/2000/1113/netfilter.php3</link>
      <guid>urn:lwn:2000:202</guid>
      <dc:creator>Rusty Russell</dc:creator>
      <pubDate>Mon, 13 Nov 2000 12:40:00 GMT</pubDate>
      <category>networking</category>
      <description><![CDATA[The 2.4 networking stack introduces clean hooks for connection tracking, NAT masquerading, and modular target matching with zero user-space copies.]]></description>
    </item>
    <item>
      <title>Journaling Filesystems Face-Off: ext3, ReiserFS, and XFS Ports</title>
      <link>http://lwn.net/2000/1109/fs.php3</link>
      <guid>urn:lwn:2000:203</guid>
      <dc:creator>Jonathan Corbet</dc:creator>
      <pubDate>Thu, 09 Nov 2000 17:20:00 GMT</pubDate>
      <category>filesystems</category>
      <description><![CDATA[No more 40-minute <code>fsck</code> delays after power loss: Stephen Tweedie&apos;s ext3 offers drop-in compatibility with existing ext2 partitions while ReiserFS shines on tiny maildir files.]]></description>
    </item>
    <item>
      <title>XFree86 4.0.1 Brings DRI Hardware 3D &amp; Modular Drivers</title>
      <link>http://lwn.net/2000/1104/xfree86.php3</link>
      <guid>urn:lwn:2000:204</guid>
      <dc:creator>Elizabeth Coolbaugh</dc:creator>
      <pubDate>Sat, 04 Nov 2000 10:30:00 GMT</pubDate>
      <category>desktop</category>
      <description><![CDATA[Direct Rendering Infrastructure lets 3dfx Voodoo3 and Matrox G400 cards render OpenGL directly from X clients with TrueType font anti-aliasing via Render.]]></description>
    </item>
    <item>
      <title>Debian 2.2 &quot;Potato&quot; Security Updates &amp; apt-get Pinning</title>
      <link>http://lwn.net/2000/1031/debian.php3</link>
      <guid>urn:lwn:2000:205</guid>
      <dc:creator>LWN Editorial</dc:creator>
      <pubDate>Tue, 31 Oct 2000 19:00:00 GMT</pubDate>
      <category>distributions</category>
      <description><![CDATA[Over 3,900 binary packages across six CPU architectures ship with cryptographic dependency resolution and seamless upgrades from Slink.]]></description>
    </item>
    <item>
      <title>Zero-Copy sendfile() &amp; kHTTPd Benchmarks on 100Mbps Ethernet</title>
      <link>http://lwn.net/2000/1026/sendfile.php3</link>
      <guid>urn:lwn:2000:206</guid>
      <dc:creator>Ingo Molnar</dc:creator>
      <pubDate>Thu, 26 Oct 2000 14:15:00 GMT</pubDate>
      <category>performance</category>
      <description><![CDATA[Saturating Fast Ethernet from single-process event loops by combining non-blocking sockets, TCP_CORK, and kernel page-cache transfers.]]></description>
    </item>
    <item>
      <title>GCC 3.0 Development Freeze: New C++ ABI &amp; SSA Optimizer</title>
      <link>http://lwn.net/2000/1022/gcc3.php3</link>
      <guid>urn:lwn:2000:207</guid>
      <dc:creator>LWN Editorial</dc:creator>
      <pubDate>Sun, 22 Oct 2000 11:00:00 GMT</pubDate>
      <category>compilers</category>
      <description><![CDATA[The EGCS merger matures toward GCC 3.0 with ISO C++ standard library compliance (libstdc++-v3) and static single-assignment register allocation passes.]]></description>
    </item>
    <item>
      <title>ALSA 0.5 Prepares to Supersede OSS Audio Drivers</title>
      <link>http://lwn.net/2000/1018/alsa.php3</link>
      <guid>urn:lwn:2000:208</guid>
      <dc:creator>Jaroslav Kysela</dc:creator>
      <pubDate>Wed, 18 Oct 2000 09:30:00 GMT</pubDate>
      <category>kernel</category>
      <description><![CDATA[Full-duplex multi-channel Sound Blaster Live! support, hardware MIDI sequencing, and clean OSS emulation modules arrive for Linux audio workstations.]]></description>
    </item>
  </channel>
</rss>
XML_LWN
        },

        # 3. Advogato (Atom 1.0)
        {
            slug     => 'advogato',
            feed_url => 'http://www.advogato.org/recentlog.atom',
            xml      => <<'XML_ADVOGATO',
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Advogato</title>
  <subtitle>Free Software Developer Diaries &amp; Attack-Resistant Trust Metrics</subtitle>
  <link rel="alternate" href="http://www.advogato.org/"/>
  <link rel="self" href="http://www.advogato.org/recentlog.atom"/>
  <updated>2000-11-15T21:10:00Z</updated>
  <entry>
    <id>urn:advogato:2000:301</id>
    <title>Maximum-Flow Trust Metrics &amp; Sybil Resistance in Practice</title>
    <link rel="alternate" href="http://www.advogato.org/trust-metric.html"/>
    <author><name>Raph Levien</name></author>
    <published>2000-11-15T21:10:00Z</published>
    <category term="algorithms"/>
    <summary>How capacity-constrained network flow from trusted seed nodes prevents fake-account flooding from certifying spammers as Masters.</summary>
    <content><![CDATA[By modeling peer certifications as directed edges with decaying node capacities, Advogato computes Apprentice, Journeyer, and Master tiers in milliseconds without central moderators.]]></content>
  </entry>
  <entry>
    <id>urn:advogato:2000:302</id>
    <title>GTK+ 1.3 Pango Text Layout &amp; Bidirectional Rendering</title>
    <link rel="alternate" href="http://www.advogato.org/person/otaylor/diary.html#302"/>
    <author><name>Owen Taylor</name></author>
    <published>2000-11-11T16:45:00Z</published>
    <category term="gtk"/>
    <summary>First full Unicode shaping milestones in Pango bring Arabic, Hebrew, and Devanagari support cleanly into upcoming GNOME 2 widgets.</summary>
  </entry>
  <entry>
    <id>urn:advogato:2000:303</id>
    <title>Why Syndication Needs Both RSS &amp; Clean XML Namespaces</title>
    <link rel="alternate" href="http://www.advogato.org/person/rssdev/diary.html#303"/>
    <author><name>Rael Dornfest</name></author>
    <published>2000-11-08T13:20:00Z</published>
    <category term="syndication"/>
    <summary>Comparing lightweight RSS 0.91 simplicity with Dublin Core &amp; RDF extensibility for personal aggregators and blogrolls.</summary>
  </entry>
  <entry>
    <id>urn:advogato:2000:304</id>
    <title>GIMP 1.2 Pre-Release: Script-Fu, Tile Cache, and Print Plugins</title>
    <link rel="alternate" href="http://www.advogato.org/person/yosh/diary.html#304"/>
    <author><name>Manish Singh</name></author>
    <published>2000-11-03T18:05:00Z</published>
    <category term="graphics"/>
    <summary>Memory-mapped tile swapping lets 64MB Linux workstations edit print-resolution posters without thrashing X11 pixmaps.</summary>
  </entry>
  <entry>
    <id>urn:advogato:2000:305</id>
    <title>XML-RPC Services Over Plain HTTP/1.1 Keep-Alive</title>
    <link rel="alternate" href="http://www.advogato.org/person/miguel/diary.html#305"/>
    <author><name>Miguel de Icaza</name></author>
    <published>2000-10-30T10:50:00Z</published>
    <category term="protocols"/>
    <summary>Exposing Advogato diary posting and certification lookups via simple HTTP POST endpoints instead of heavyweight CORBA ORBs.</summary>
  </entry>
  <entry>
    <id>urn:advogato:2000:306</id>
    <title>Subversion Milestones: Replacing CVS Atomic Commits &amp; Renames</title>
    <link rel="alternate" href="http://www.advogato.org/person/kfogel/diary.html#306"/>
    <author><name>Karl Fogel</name></author>
    <published>2000-10-25T15:30:00Z</published>
    <category term="vcs"/>
    <summary>Designing a versioned tree filesystem backed by Berkeley DB and WebDAV/DeltaV so moving a directory preserves full file history.</summary>
  </entry>
  <entry>
    <id>urn:advogato:2000:307</id>
    <title>Libart Anti-Aliased Vector Paths on the Canvas</title>
    <link rel="alternate" href="http://www.advogato.org/person/raph/diary.html#307"/>
    <author><name>Raph Levien</name></author>
    <published>2000-10-21T20:00:00Z</published>
    <category term="graphics"/>
    <summary>Sorted-vector-path rasterization delivers PostScript-quality bezier curves and alpha compositing at interactive frame rates.</summary>
  </entry>
  <entry>
    <id>urn:advogato:2000:308</id>
    <title>The Cathedral, the Bazaar, and Sustainable Maintainer Burnout</title>
    <link rel="alternate" href="http://www.advogato.org/article/308.html"/>
    <author><name>Havoc Pennington</name></author>
    <published>2000-10-16T11:40:00Z</published>
    <category term="community"/>
    <summary>Practical notes on patch review queues, clear architecture docs, and keeping small free-software teams cohesive.</summary>
  </entry>
</feed>
XML_ADVOGATO
        },

        # 4. Kuro5hin (RSS 2.0)
        {
            slug     => 'kuro5hin',
            feed_url => 'http://www.kuro5hin.org/backend.rdf',
            xml      => <<'XML_K5',
<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>Kuro5hin</title>
    <link>http://www.kuro5hin.org/</link>
    <description>Technology and Culture, From the Trenches</description>
    <item>
      <title>Scoop: The Collaborative Perl/MySQL Engine Behind Kuro5hin</title>
      <link>http://www.kuro5hin.org/story/2000/11/15/162000/401</link>
      <guid>urn:k5:2000:401</guid>
      <dc:creator>rusty</dc:creator>
      <pubDate>Wed, 15 Nov 2000 16:20:00 GMT</pubDate>
      <category>perl</category>
      <description><![CDATA[How community story-queue voting replaced single-editor bottlenecks using mod_perl, cached HTML fragments, and nested comment rating.]]></description>
    </item>
    <item>
      <title>Freenet 0.3 &amp; Gnutella: Decentralized Routing Without Central Servers</title>
      <link>http://www.kuro5hin.org/story/2000/11/11/221500/402</link>
      <guid>urn:k5:2000:402</guid>
      <dc:creator>Ian Clarke</dc:creator>
      <pubDate>Sat, 11 Nov 2000 22:15:00 GMT</pubDate>
      <category>p2p</category>
      <description><![CDATA[Content-addressed keys and adaptive peer caches let documents migrate closer to requesters while surviving node churn.]]></description>
    </item>
    <item>
      <title>DeCSS, Gallery of CSS Descramblers, and Code as Speech</title>
      <link>http://www.kuro5hin.org/story/2000/11/07/140000/403</link>
      <guid>urn:k5:2000:403</guid>
      <dc:creator>k5_legal</dc:creator>
      <pubDate>Tue, 07 Nov 2000 14:00:00 GMT</pubDate>
      <category>policy</category>
      <description><![CDATA[From 7-line Perl scripts to T-shirts and haiku, computer scientists debate reverse-engineering interoperability under the DMCA.]]></description>
    </item>
    <item>
      <title>Surviving the Slashdot Effect on a Single 512Kbps DSL Line</title>
      <link>http://www.kuro5hin.org/story/2000/11/02/194500/404</link>
      <guid>urn:k5:2000:404</guid>
      <dc:creator>webmaster_joe</dc:creator>
      <pubDate>Thu, 02 Nov 2000 19:45:00 GMT</pubDate>
      <category>ops</category>
      <description><![CDATA[Why <code>ETag</code>, <code>If-None-Match</code>, and HTTP <code>304 Not Modified</code> save 90% of bandwidth when thousands of RSS pollers check in every hour.]]></description>
    </item>
    <item>
      <title>FreeBSD vs. Linux: Comparing Ports, Jails, and Licensing Philosophy</title>
      <link>http://www.kuro5hin.org/story/2000/10/29/173000/405</link>
      <guid>urn:k5:2000:405</guid>
      <dc:creator>daemon_fan</dc:creator>
      <pubDate>Sun, 29 Oct 2000 17:30:00 GMT</pubDate>
      <category>bsd</category>
      <description><![CDATA[A sober comparison of unified base-system releases and FreeBSD 4.x <code>jail()</code> isolation against Linux&apos;s distribution diversity.]]></description>
    </item>
    <item>
      <title>Why Pure HTML Tables Still Outperform Nested Frame Chaos</title>
      <link>http://www.kuro5hin.org/story/2000/10/25/121000/406</link>
      <guid>urn:k5:2000:406</guid>
      <dc:creator>semantic_web</dc:creator>
      <pubDate>Wed, 25 Oct 2000 12:10:00 GMT</pubDate>
      <category>web</category>
      <description><![CDATA[Building fast, bookmarkable, zero-JavaScript 3-pane portals that render identically in Netscape 4.7, IE 5, Opera, and Lynx.]]></description>
    </item>
    <item>
      <title>The Rise of Personal Weblogs &amp; Desktop News Aggregators</title>
      <link>http://www.kuro5hin.org/story/2000/10/20/210000/407</link>
      <guid>urn:k5:2000:407</guid>
      <dc:creator>blog_watcher</dc:creator>
      <pubDate>Fri, 20 Oct 2000 21:00:00 GMT</pubDate>
      <category>culture</category>
      <description><![CDATA[Instead of checking 40 bookmarks every morning, readers subscribe to OPML outlines and scan hundreds of headlines in one unified inbox.]]></description>
    </item>
    <item>
      <title>Post-Dot-Com Reality Check: Profitable Micro-ISVs &amp; Lean Stacks</title>
      <link>http://www.kuro5hin.org/story/2000/10/15/101500/408</link>
      <guid>urn:k5:2000:408</guid>
      <dc:creator>indie_dev</dc:creator>
      <pubDate>Sun, 15 Oct 2000 10:15:00 GMT</pubDate>
      <category>industry</category>
      <description><![CDATA[As VC burn rates collapse, two-person shops running lean Unix servers and single-binary apps quietly thrive.]]></description>
    </item>
  </channel>
</rss>
XML_K5
        },

        # 5. Joel on Software (Atom 1.0)
        {
            slug     => 'joel-on-software',
            feed_url => 'http://joel.editthispage.com/atom.xml',
            xml      => <<'XML_JOEL',
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Joel on Software</title>
  <subtitle>Essays on Software Engineering, Management, and Craft</subtitle>
  <link rel="alternate" href="http://joel.editthispage.com/"/>
  <link rel="self" href="http://joel.editthispage.com/atom.xml"/>
  <updated>2000-11-16T12:00:00Z</updated>
  <entry>
    <id>urn:joel:2000:501</id>
    <title>The Joel Test: 12 Steps to Better Code</title>
    <link rel="alternate" href="http://joel.editthispage.com/stories/storyReader$188"/>
    <author><name>Joel Spolsky</name></author>
    <published>2000-11-16T12:00:00Z</published>
    <category term="management"/>
    <summary>Source control, one-step builds, daily builds, bug databases, fixing bugs before writing new code, specs, quiet working conditions, and hallway usability testing.</summary>
    <content><![CDATA[A score of 12 is perfect, 11 is tolerable, and 10 or lower means you have serious problems. The truth is most software organizations run with a score of 2 or 3 &#8212; and fixing step 1 (source control) pays off on day one.]]></content>
  </entry>
  <entry>
    <id>urn:joel:2000:502</id>
    <title>Things You Should Never Do, Part I</title>
    <link rel="alternate" href="http://joel.editthispage.com/stories/storyReader$56"/>
    <author><name>Joel Spolsky</name></author>
    <published>2000-11-10T16:30:00Z</published>
    <category term="architecture"/>
    <summary>Why throwing away working battle-tested code to rewrite from scratch is the single worst strategic mistake any software company can make.</summary>
  </entry>
  <entry>
    <id>urn:joel:2000:503</id>
    <title>Painless Functional Specifications &#x2014; Part 1: Why Bother?</title>
    <link rel="alternate" href="http://joel.editthispage.com/stories/storyReader$211"/>
    <author><name>Joel Spolsky</name></author>
    <published>2000-11-06T14:00:00Z</published>
    <category term="specs"/>
    <summary>Designing on paper takes minutes instead of weeks; a short, funny, concrete spec saves programmers from guessing edge cases mid-sprint.</summary>
  </entry>
  <entry>
    <id>urn:joel:2000:504</id>
    <title>User Interface Design for Programmers: Controlling Your Environment</title>
    <link rel="alternate" href="http://joel.editthispage.com/stories/storyReader$145"/>
    <author><name>Joel Spolsky</name></author>
    <published>2000-11-01T18:45:00Z</published>
    <category term="ui"/>
    <summary>A UI is well-designed when the program behaves exactly how the user thought it would &#8212; matching the user model beats exposing the implementation model.</summary>
  </entry>
  <entry>
    <id>urn:joel:2000:505</id>
    <title>Daily Builds Are Your Friend</title>
    <link rel="alternate" href="http://joel.editthispage.com/stories/storyReader$195"/>
    <author><name>Joel Spolsky</name></author>
    <published>2000-10-27T11:20:00Z</published>
    <category term="process"/>
    <summary>Automating a clean build and self-test every day catches integration breaks while the culprit diff is still fresh in memory.</summary>
  </entry>
  <entry>
    <id>urn:joel:2000:506</id>
    <title>Painless Bug Tracking: Keep Every Repro Step Crisp</title>
    <link rel="alternate" href="http://joel.editthispage.com/stories/storyReader$220"/>
    <author><name>Joel Spolsky</name></author>
    <published>2000-10-23T15:10:00Z</published>
    <category term="quality"/>
    <summary>Every good bug report needs exactly three things: exact steps to reproduce, what you expected to see, and what you saw instead.</summary>
  </entry>
  <entry>
    <id>urn:joel:2000:507</id>
    <title>Back to Basics: Why Shlemiel the Painter Makes Strings O(n^2)</title>
    <link rel="alternate" href="http://joel.editthispage.com/stories/storyReader$225"/>
    <author><name>Joel Spolsky</name></author>
    <published>2000-10-19T13:00:00Z</published>
    <category term="performance"/>
    <summary>Understanding null-terminated buffers, length-prefixed binary records, and coalesced socket writes separates snappy apps from sluggish ones.</summary>
  </entry>
  <entry>
    <id>urn:joel:2000:508</id>
    <title>Fog Creek Software Launches With Zero Debt &amp; Private Offices</title>
    <link rel="alternate" href="http://joel.editthispage.com/stories/storyReader$170"/>
    <author><name>Joel Spolsky</name></author>
    <published>2000-10-14T10:00:00Z</published>
    <category term="startups"/>
    <summary>Building FogBUGZ in New York with real doors, ergonomic chairs, and fast dual-monitor workstations instead of noisy bullpens.</summary>
  </entry>
</feed>
XML_JOEL
        },

        # 6. OSNews (RSS 2.0)
        {
            slug     => 'osnews',
            feed_url => 'http://www.osnews.com/files/recent.rdf',
            xml      => <<'XML_OSNEWS',
<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>OSNews</title>
    <link>http://www.osnews.com/</link>
    <description>Exploring the Future of Computing &amp; Operating Systems</description>
    <item>
      <title>BeOS R5 Personal Edition: 64-bit BFS Queries &amp; Pervasive Multithreading</title>
      <link>http://www.osnews.com/story.php?news_id=601</link>
      <guid>urn:osnews:2000:601</guid>
      <dc:creator>Eugenia Loli</dc:creator>
      <pubDate>Wed, 15 Nov 2000 10:30:00 GMT</pubDate>
      <category>beos</category>
      <description><![CDATA[Booting in 14 seconds on commodity x86 hardware while playing four simultaneous MPEG streams and indexing live mail attributes in the filesystem.]]></description>
    </item>
    <item>
      <title>Mac OS X Public Beta Hands-On: Mach, BSD, and the Aqua Dock</title>
      <link>http://www.osnews.com/story.php?news_id=602</link>
      <guid>urn:osnews:2000:602</guid>
      <dc:creator>Thom Holwerda</dc:creator>
      <pubDate>Sun, 12 Nov 2000 17:45:00 GMT</pubDate>
      <category>macos</category>
      <description><![CDATA[Apple&apos;s $29.95 Public Beta pairs a full Darwin Unix shell and protected memory with Display PDF compositing via Quartz.]]></description>
    </item>
    <item>
      <title>FreeBSD 4.2-RELEASE Introduces kqueue() O(1) Event Notification</title>
      <link>http://www.osnews.com/story.php?news_id=603</link>
      <guid>urn:osnews:2000:603</guid>
      <dc:creator>Jonathan Lemon</dc:creator>
      <pubDate>Wed, 08 Nov 2000 14:20:00 GMT</pubDate>
      <category>bsd</category>
      <description><![CDATA[Jonathan Lemon&apos;s kqueue/kevent subsystem eliminates O(N) descriptor scanning at 10,000+ concurrent sockets while remaining tiny and clean.]]></description>
    </item>
    <item>
      <title>Plan 9 From Bell Labs 3rd Edition Goes Open Source</title>
      <link>http://www.osnews.com/story.php?news_id=604</link>
      <guid>urn:osnews:2000:604</guid>
      <dc:creator>OSNews Staff</dc:creator>
      <pubDate>Sat, 04 Nov 2000 09:00:00 GMT</pubDate>
      <category>plan9</category>
      <description><![CDATA[Everything really is a file: per-process namespaces, 9P network transparency, native UTF-8 everywhere, and the Acme programmer&apos;s editor.]]></description>
    </item>
    <item>
      <title>QNX Realtime Platform: 1.44MB Floppy Demo With Full Web Browser</title>
      <link>http://www.osnews.com/story.php?news_id=605</link>
      <guid>urn:osnews:2000:605</guid>
      <dc:creator>Eugenia Loli</dc:creator>
      <pubDate>Tue, 31 Oct 2000 16:15:00 GMT</pubDate>
      <category>microkernel</category>
      <description><![CDATA[A POSIX microkernel, TCP/IP stack, Photon GUI, and dial-up web browser fit onto a single 1.44MB floppy disk with deterministic message passing.]]></description>
    </item>
    <item>
      <title>Solaris 8 Ships Free for Non-Commercial x86 &amp; SPARC Workstations</title>
      <link>http://www.osnews.com/story.php?news_id=606</link>
      <guid>urn:osnews:2000:606</guid>
      <dc:creator>Sun Watch</dc:creator>
      <pubDate>Thu, 26 Oct 2000 12:30:00 GMT</pubDate>
      <category>solaris</category>
      <description><![CDATA[IPv6 support, Role-Based Access Control, and live kernel patching bring enterprise Unix features to desktop developers.]]></description>
    </item>
    <item>
      <title>AtheOS 0.3 Shows Promise as an Open-Source BeOS-Inspired Desktop</title>
      <link>http://www.osnews.com/story.php?news_id=607</link>
      <guid>urn:osnews:2000:607</guid>
      <dc:creator>Kurt Skauen</dc:creator>
      <pubDate>Sat, 21 Oct 2000 18:40:00 GMT</pubDate>
      <category>hobby-os</category>
      <description><![CDATA[Written largely by one developer in Norway, AtheOS features SMP support, a 64-bit journaling AFS filesystem, and a crisp native C++ GUI toolkit.]]></description>
    </item>
    <item>
      <title>OpenBSD 2.8: Four Years Without a Remote Hole in the Default Install</title>
      <link>http://www.osnews.com/story.php?news_id=608</link>
      <guid>urn:osnews:2000:608</guid>
      <dc:creator>Theo Watch</dc:creator>
      <pubDate>Tue, 17 Oct 2000 08:50:00 GMT</pubDate>
      <category>security</category>
      <description><![CDATA[OpenSSH 2.3, relentless line-by-line source auditing, and integrated IPsec cement OpenBSD&apos;s reputation for hardened edge routers.]]></description>
    </item>
  </channel>
</rss>
XML_OSNEWS
        },

        # 7. Ars Technica (RSS 2.0)
        {
            slug     => 'ars-technica',
            feed_url => 'http://arstechnica.com/etc/rdf/ars.rdf',
            xml      => <<'XML_ARS',
<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>Ars Technica</title>
    <link>http://arstechnica.com/</link>
    <description>The PC Enthusiast&apos;s Resource &#8212; Deep Microarchitecture &amp; Hardware</description>
    <item>
      <title>Pentium 4 &quot;Willamette&quot; 20-Stage Pipeline vs. Athlon Thunderbird</title>
      <link>http://arstechnica.com/cpu/4q00/p4andg4e/p4andg4e-1.html</link>
      <guid>urn:ars:2000:701</guid>
      <dc:creator>Jon &quot;Hannibal&quot; Stokes</dc:creator>
      <pubDate>Thu, 16 Nov 2000 09:00:00 GMT</pubDate>
      <category>cpu</category>
      <description><![CDATA[Deep dive into NetBurst&apos;s Execution Trace Cache, double-pumped ALUs, and why higher clock frequency trades off instructions per cycle against AMD&apos;s K7.]]></description>
    </item>
    <item>
      <title>DDR SDRAM vs. Rambus RDRAM: Bandwidth, Latency, and Cost</title>
      <link>http://arstechnica.com/paedia/r/ram_guide/ram_guide.part3-1.html</link>
      <guid>urn:ars:2000:702</guid>
      <dc:creator>Jon &quot;Hannibal&quot; Stokes</dc:creator>
      <pubDate>Sun, 12 Nov 2000 13:10:00 GMT</pubDate>
      <category>hardware</category>
      <description><![CDATA[Comparing dual-channel PC800 RDRAM serial bursts against commodity PC2100 DDR-SDRAM on real Quake III and compilation workloads.]]></description>
    </item>
    <item>
      <title>NVIDIA GeForce2 GTS &amp; Hardware Transform and Lighting</title>
      <link>http://arstechnica.com/reviews/2q00/geforce2/gf2-1.html</link>
      <guid>urn:ars:2000:703</guid>
      <dc:creator>Ken Fisher</dc:creator>
      <pubDate>Wed, 08 Nov 2000 19:30:00 GMT</pubDate>
      <category>gpu</category>
      <description><![CDATA[Four pixel pipelines with dual texture units push 1.6 gigatexels/sec, shifting bottlenecks squarely onto memory bandwidth.]]></description>
    </item>
    <item>
      <title>The 1 GHz Barrier Broken: Thermal Envelopes &amp; Copper Interconnects</title>
      <link>http://arstechnica.com/cpu/1q00/1ghz/1ghz-1.html</link>
      <guid>urn:ars:2000:704</guid>
      <dc:creator>Ken Fisher</dc:creator>
      <pubDate>Fri, 03 Nov 2000 15:00:00 GMT</pubDate>
      <category>cpu</category>
      <description><![CDATA[Both AMD and Intel cross 1,000 MHz at 180nm, ushering in larger heatsinks, on-die full-speed L2 caches, and tighter VRM design.]]></description>
    </item>
    <item>
      <title>Transmeta Crusoe &amp; Code Morphing Software Architecture</title>
      <link>http://arstechnica.com/cpu/1q00/crusoe/crusoe-1.html</link>
      <guid>urn:ars:2000:705</guid>
      <dc:creator>Jon &quot;Hannibal&quot; Stokes</dc:creator>
      <pubDate>Mon, 30 Oct 2000 11:45:00 GMT</pubDate>
      <category>cpu</category>
      <description><![CDATA[Translating x86 instructions dynamically onto a 128-bit VLIW core delivers all-day subnotebook battery life with LongRun voltage scaling.]]></description>
    </item>
    <item>
      <title>802.11b Wireless Ethernet: 11Mbps AirPort &amp; Orinoco Cards Tested</title>
      <link>http://arstechnica.com/reviews/4q00/wireless/wifi-1.html</link>
      <guid>urn:ars:2000:706</guid>
      <dc:creator>Eric Bangeman</dc:creator>
      <pubDate>Wed, 25 Oct 2000 16:00:00 GMT</pubDate>
      <category>networking</category>
      <description><![CDATA[Cutting the Cat5 umbilical cord in the 2.4GHz ISM band &#8212; plus why WEP needs SSH tunnels on top for anything sensitive.]]></description>
    </item>
    <item>
      <title>Symmetric Multiprocessing on a Budget: Dual Celeron BP6 Legends</title>
      <link>http://arstechnica.com/tweak/smp/smp-1.html</link>
      <guid>urn:ars:2000:707</guid>
      <dc:creator>Ars Staff</dc:creator>
      <pubDate>Sat, 21 Oct 2000 13:20:00 GMT</pubDate>
      <category>smp</category>
      <description><![CDATA[Why the ABIT BP6 dual-Socket-370 motherboard turned $180 worth of Mendocino Celerons into the ultimate Linux kernel-compile rig.]]></description>
    </item>
    <item>
      <title>DVD-R, CD-RW, and 7200RPM IDE Drives: Storage Hits 40GB</title>
      <link>http://arstechnica.com/reviews/4q00/storage/ibm-75gxp.html</link>
      <guid>urn:ars:2000:708</guid>
      <dc:creator>Ars Staff</dc:creator>
      <pubDate>Mon, 16 Oct 2000 10:10:00 GMT</pubDate>
      <category>storage</category>
      <description><![CDATA[ATA/100 controllers and glass-platter Deskstar drives slash cost-per-gigabyte below $5 for home MP3 and video archives.]]></description>
    </item>
  </channel>
</rss>
XML_ARS
        },

        # 8. Lambda the Ultimate (Atom 1.0)
        {
            slug     => 'lambda-the-ultimate',
            feed_url => 'http://lambda.weblogs.com/atom.xml',
            xml      => <<'XML_LTU',
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Lambda the Ultimate</title>
  <subtitle>The Programming Languages Weblog</subtitle>
  <link rel="alternate" href="http://lambda.weblogs.com/"/>
  <link rel="self" href="http://lambda.weblogs.com/atom.xml"/>
  <updated>2000-11-16T08:00:00Z</updated>
  <entry>
    <id>urn:ltu:2000:801</id>
    <title>Haskell 98, Monads, and Hughes&apos;s Generalising Monads to Arrows</title>
    <link rel="alternate" href="http://lambda.weblogs.com/discuss/msgReader$801"/>
    <author><name>Ehud Lamm</name></author>
    <published>2000-11-16T08:00:00Z</published>
    <category term="haskell"/>
    <summary>John Hughes introduces Arrows as a static-structure-preserving abstraction for parsers, stream processors, and reactive circuits.</summary>
    <content><![CDATA[While monads excel at sequential effectful composition, Arrows expose static input/output wiring so streaming parsers can optimize lookahead tables before consuming a single byte.]]></content>
  </entry>
  <entry>
    <id>urn:ltu:2000:802</id>
    <title>Objective Caml 3.00: Labeled Arguments &amp; Polymorphic Variants</title>
    <link rel="alternate" href="http://lambda.weblogs.com/discuss/msgReader$802"/>
    <author><name>Xavier Leroy</name></author>
    <published>2000-11-12T10:20:00Z</published>
    <category term="ocaml"/>
    <summary>INRIA ships OCaml 3.00 with native-code performance rivaling C, optional parameters, and extensible polymorphic variant types.</summary>
  </entry>
  <entry>
    <id>urn:ltu:2000:803</id>
    <title>Erlang/OTP: Let It Crash &amp; Supervision Trees for Nine-Nines Telecom</title>
    <link rel="alternate" href="http://lambda.weblogs.com/discuss/msgReader$803"/>
    <author><name>Joe Armstrong</name></author>
    <published>2000-11-08T15:10:00Z</published>
    <category term="concurrency"/>
    <summary>Share-nothing lightweight processes, asynchronous mailboxes, and hot code swapping keep Ericsson AXD301 switches running through hardware faults.</summary>
  </entry>
  <entry>
    <id>urn:ltu:2000:804</id>
    <title>Scheme R5RS Hygienic Macros &amp; First-Class Continuations</title>
    <link rel="alternate" href="http://lambda.weblogs.com/discuss/msgReader$804"/>
    <author><name>Ehud Lamm</name></author>
    <published>2000-11-03T12:00:00Z</published>
    <category term="scheme"/>
    <summary>Exploring how <code>syntax-rules</code> prevents accidental variable capture and how <code>call/cc</code> models cooperative green threads cleanly.</summary>
  </entry>
  <entry>
    <id>urn:ltu:2000:805</id>
    <title>ML Module Systems: Signatures, Functors, and Sealing</title>
    <link rel="alternate" href="http://lambda.weblogs.com/discuss/msgReader$805"/>
    <author><name>Robert Harper</name></author>
    <published>2000-10-29T14:40:00Z</published>
    <category term="type-systems"/>
    <summary>Separating interface signatures from parameterized functor implementations enables zero-overhead abstraction across data structures.</summary>
  </entry>
  <entry>
    <id>urn:ltu:2000:806</id>
    <title>Continuation-Passing Style &amp; Non-Blocking Web Servers</title>
    <link rel="alternate" href="http://lambda.weblogs.com/discuss/msgReader$806"/>
    <author><name>Christian Queinnec</name></author>
    <published>2000-10-24T17:15:00Z</published>
    <category term="web"/>
    <summary>Inverting control flow between stateless HTTP requests and interactive workflows &#8212; plus why explicit state machines stay compact in memory.</summary>
  </entry>
  <entry>
    <id>urn:ltu:2000:807</id>
    <title>Bacon-Rajan Concurrent Cycle Collection in Reference-Counted VMs</title>
    <link rel="alternate" href="http://lambda.weblogs.com/discuss/msgReader$807"/>
    <author><name>PL Digest</name></author>
    <published>2000-10-20T09:30:00Z</published>
    <category term="gc"/>
    <summary>Combining immediate reference-counting reclamation with localized trial-deletion cycle detection eliminates stop-the-world GC pauses.</summary>
  </entry>
  <entry>
    <id>urn:ltu:2000:808</id>
    <title>Hindley-Milner Type Inference in 60 Lines of Code</title>
    <link rel="alternate" href="http://lambda.weblogs.com/discuss/msgReader$808"/>
    <author><name>Luca Cardelli</name></author>
    <published>2000-10-15T16:20:00Z</published>
    <category term="type-systems"/>
    <summary>Walkthrough of Algorithm W, unification with occurs-check, and let-polymorphism for compact statically typed scripting languages.</summary>
  </entry>
</feed>
XML_LTU
        },
    ];
}

1;
