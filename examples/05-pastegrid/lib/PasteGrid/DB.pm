package PasteGrid::DB;

use strict;
use warnings;

use Fcntl qw(O_RDWR O_CREAT O_APPEND O_TRUNC SEEK_SET SEEK_END);
use File::Path qw(make_path);
use JSON::PP qw(encode_json decode_json);

use PasteGrid::HTTP;
use PasteGrid::Highlight;

use constant {
    SLAB_MAGIC    => 'PGS1',
    HEADER_BYTES  => 24,
    START_ID      => 1000,   # 1000 -> base36 "rs"
};

# Base36 alphabet & lookup table
my @B36_CHARS = ('0'..'9', 'a'..'z');
my %B36_VAL   = map { $B36_CHARS[$_] => $_ } (0 .. 35);

# Precomputed IEEE 802.3 CRC32 lookup table (pure Perl, unsigned 32-bit safe)
my @CRC32_TABLE;
for my $n (0 .. 255) {
    my $c = $n;
    for (1 .. 8) {
        if ($c & 1) {
            $c = (0xedb88320 ^ (($c >> 1) & 0x7fffffff)) & 0xffffffff;
        } else {
            $c = ($c >> 1) & 0x7fffffff;
        }
    }
    $CRC32_TABLE[$n] = $c;
}

sub crc32 {
    my ($data) = @_;
    $data = '' unless defined $data;
    my $crc = 0xffffffff;
    for my $byte (unpack('C*', $data)) {
        $crc = ($CRC32_TABLE[($crc ^ $byte) & 0xff] ^ (($crc >> 8) & 0x00ffffff)) & 0xffffffff;
    }
    return ($crc ^ 0xffffffff) & 0xffffffff;
}

sub id_to_slug {
    my ($id) = @_;
    return '0' unless defined $id && $id > 0;
    my $n = int($id);
    my $out = '';
    while ($n > 0) {
        $out = $B36_CHARS[$n % 36] . $out;
        $n = int($n / 36);
    }
    return $out;
}

sub slug_to_id {
    my ($slug) = @_;
    return undef unless defined $slug && length($slug) > 0;
    return undef if ($slug =~ tr/0-9a-zA-Z//c);
    my $s = lc($slug);
    my $n = 0;
    my $len = length($s);
    for (my $i = 0; $i < $len; $i++) {
        my $v = $B36_VAL{substr($s, $i, 1)};
        return undef unless defined $v;
        $n = $n * 36 + $v;
    }
    return $n;
}

sub new {
    my ($class, %args) = @_;
    my $data_dir = $args{data_dir} || './data';
    make_path($data_dir) unless -d $data_dir;

    my $slab_path = "$data_dir/pastes.slab";
    my $self = bless {
        data_dir          => $data_dir,
        slab_path         => $slab_path,
        fh                => undef,
        pastes            => {},        # id => record hashref
        order             => [],        # ids in insertion order
        burned_ids        => {},        # id => 1 (track burned/expired for 410 Gone)
        next_id           => START_ID,
        next_slug         => id_to_slug(START_ID),
        epoch             => 1,         # monotonic write/mutation epoch for response cache
        live_count        => 0,
        has_expiring      => 0,
        next_expiry       => 0,
        total_records     => 0,         # physical records currently in slab
        corrupt_records   => 0,
        slab_bytes        => 0,
        compactions       => 0,
        last_compacted_at => 0,
        reclaimed_bytes   => 0,
        expired_purged    => 0,
    }, $class;

    $self->_load_or_init($args{no_seed});
    return $self;
}

sub epoch {
    my ($self) = @_;
    if ($self->{next_expiry} > 0 && time() >= $self->{next_expiry}) {
        $self->_refresh_expiry(int(time()));
    }
    return $self->{epoch};
}

sub _refresh_expiry {
    my ($self, $now) = @_;
    my $min_exp = 0;
    for my $rec (values %{ $self->{pastes} }) {
        my $ex = $rec->{expires_at};
        if ($ex > $now && ($min_exp == 0 || $ex < $min_exp)) {
            $min_exp = $ex;
        }
    }
    $self->{next_expiry} = $min_exp;
    $self->{epoch}++;
}

sub close_db {
    my ($self) = @_;
    if (defined $self->{fh}) {
        close($self->{fh});
        $self->{fh} = undef;
    }
}

sub _open_slab_append {
    my ($self) = @_;
    $self->close_db();
    sysopen(my $fh, $self->{slab_path}, O_RDWR | O_CREAT | O_APPEND)
        or die "PasteGrid::DB cannot open $self->{slab_path}: $!\n";
    binmode($fh);
    $self->{fh} = $fh;
    my $end = sysseek($fh, 0, SEEK_END);
    $self->{slab_bytes} = defined($end) ? $end : 0;
}

sub _load_or_init {
    my ($self, $no_seed) = @_;
    my $existed = (-f $self->{slab_path} && (-s $self->{slab_path}) > 0);

    if ($existed) {
        $self->_load_slab();
    }
    $self->_open_slab_append();

    if (!$existed && !$no_seed && scalar(keys %{ $self->{pastes} }) == 0) {
        $self->_seed_initial_pastes();
    }
}

sub _load_slab {
    my ($self) = @_;
    sysopen(my $fh, $self->{slab_path}, O_RDWR)
        or die "PasteGrid::DB cannot read $self->{slab_path}: $!\n";
    binmode($fh);
    sysseek($fh, 0, SEEK_SET);

    my $offset = 0;
    my $seen_id = {};
    my @order;

    while (1) {
        my $hdr = '';
        my $r = _read_exact($fh, \$hdr, HEADER_BYTES);
        last if $r == 0;
        if ($r < HEADER_BYTES) {
            $self->{corrupt_records}++;
            last;
        }

        my ($magic, $id, $created_ts, $expires_ts, $stored_crc, $len)
            = unpack('a4 N N N N N', $hdr);

        if ($magic ne SLAB_MAGIC || $len > 4 * 1024 * 1024) {
            $self->{corrupt_records}++;
            last;
        }

        my $payload = '';
        my $pr = _read_exact($fh, \$payload, $len);
        if ($pr < $len) {
            $self->{corrupt_records}++;
            last;
        }

        my $calc_crc = crc32($payload);
        if ($calc_crc != $stored_crc) {
            $self->{corrupt_records}++;
            $offset += HEADER_BYTES + $len;
            next;
        }

        my $meta = eval { decode_json($payload) };
        if (!defined $meta || ref($meta) ne 'HASH') {
            $self->{corrupt_records}++;
            $offset += HEADER_BYTES + $len;
            next;
        }

        $self->{total_records}++;
        $offset += HEADER_BYTES + $len;

        if ($id >= $self->{next_id}) {
            $self->{next_id} = $id + 1;
        }

        if ($meta->{deleted}) {
            delete $self->{pastes}{$id};
            $self->{burned_ids}{$id} = 1;
            next;
        }

        my $code = defined $meta->{code} ? $meta->{code} : '';
        my $rec = {
            id              => $id,
            slug            => id_to_slug($id),
            created_at      => $created_ts,
            expires_at      => $expires_ts,
            created_utc_str => PasteGrid::HTTP::format_utc($created_ts),
            created_iso_str => PasteGrid::HTTP::format_iso_utc($created_ts),
            expires_utc_str => ($expires_ts ? PasteGrid::HTTP::format_utc($expires_ts) : 'never'),
            crc32           => $stored_crc,
            crc32_hex       => sprintf('%08x', $stored_crc),
            payload_len     => $len,
            title           => defined $meta->{title} ? $meta->{title} : 'Untitled',
            lang            => PasteGrid::Highlight::normalize_lang($meta->{lang}),
            author          => defined $meta->{author} ? $meta->{author} : 'anonymous',
            burn            => $meta->{burn} ? 1 : 0,
            parent_slug     => defined $meta->{parent_slug} ? $meta->{parent_slug} : '',
            code            => $code,
            lines           => _count_lines($code),
            bytes           => length($code),
        };

        $self->{pastes}{$id} = $rec;
        delete $self->{burned_ids}{$id};
        if (!$seen_id->{$id}) {
            $seen_id->{$id} = 1;
            push @order, $id;
        }
    }

    close($fh);
    $self->{order}      = \@order;
    $self->{slab_bytes} = $offset;
    $self->{live_count} = scalar(keys %{ $self->{pastes} });
    $self->{next_slug}  = id_to_slug($self->{next_id});

    my $now_ts  = int(time());
    my $has_exp = 0;
    my $min_exp = 0;
    for my $r (values %{ $self->{pastes} }) {
        my $ex = $r->{expires_at};
        if ($ex > 0) {
            $has_exp = 1;
            if ($ex > $now_ts && ($min_exp == 0 || $ex < $min_exp)) {
                $min_exp = $ex;
            }
        }
    }
    $self->{has_expiring} = $has_exp;
    $self->{next_expiry}  = $min_exp;
}

sub _read_exact {
    my ($fh, $buf_ref, $want) = @_;
    $$buf_ref = '';
    return 0 if $want <= 0;
    my $got = 0;
    while ($got < $want) {
        my $chunk = '';
        my $n = sysread($fh, $chunk, $want - $got);
        last if !defined($n) || $n <= 0;
        $$buf_ref .= $chunk;
        $got += $n;
    }
    return $got;
}

sub _write_all {
    my ($fh, $data) = @_;
    my $len = length($data);
    my $off = 0;
    while ($off < $len) {
        my $w = syswrite($fh, $data, $len - $off, $off);
        die "PasteGrid::DB syswrite failed: $!\n" unless defined $w && $w > 0;
        $off += $w;
    }
    return $off;
}

my $CANON_JSON = JSON::PP->new->canonical(1);

sub _encode_record {
    my ($id, $created_ts, $expires_ts, $payload_hash) = @_;
    my $payload = $CANON_JSON->encode($payload_hash);
    my $crc     = crc32($payload);
    my $len     = length($payload);
    my $frame   = pack('a4 N N N N N a*',
        SLAB_MAGIC, $id, $created_ts, $expires_ts, $crc, $len, $payload);
    return ($frame, $crc, $len);
}

sub _count_lines {
    my ($s) = @_;
    return 0 unless defined $s && length($s) > 0;
    my $n = ($s =~ tr/\n//);
    $n++ unless substr($s, -1) eq "\n";
    return $n;
}

sub create_paste {
    my ($self, %args) = @_;
    my $now  = defined $args{now} ? int($args{now}) : int(time());
    my $code = defined $args{code} ? $args{code} : '';
    $code =~ s/\r\n/\n/g;
    $code =~ s/\r/\n/g;

    my $title = defined $args{title} ? $args{title} : '';
    $title =~ s/^\s+|\s+$//g;
    $title = 'Untitled snippet' if $title eq '';
    $title = substr($title, 0, 120) if length($title) > 120;

    my $author = defined $args{author} ? $args{author} : '';
    $author =~ s/^\s+|\s+$//g;
    $author = 'anonymous' if $author eq '';
    $author = substr($author, 0, 48) if length($author) > 48;

    my $lang = PasteGrid::Highlight::normalize_lang($args{lang});
    my $burn = $args{burn} ? 1 : 0;
    my $parent_slug = defined $args{parent_slug} ? $args{parent_slug} : '';

    my $expires_ts = 0;
    if (defined $args{expires_at} && $args{expires_at} =~ /^\d+$/ && $args{expires_at} > 0) {
        $expires_ts = int($args{expires_at});
    } elsif (defined $args{ttl} && $args{ttl} =~ /^\d+$/ && $args{ttl} > 0) {
        $expires_ts = $now + int($args{ttl});
    }

    my $id = $self->{next_id}++;
    my $payload_hash = {
        title       => $title,
        lang        => $lang,
        author      => $author,
        burn        => $burn,
        parent_slug => $parent_slug,
        code        => $code,
    };

    my ($frame, $crc, $plen) = _encode_record($id, $now, $expires_ts, $payload_hash);
    my $written = _write_all($self->{fh}, $frame);

    $self->{slab_bytes} += $written;
    $self->{total_records}++;

    my $rec = {
        id              => $id,
        slug            => id_to_slug($id),
        created_at      => $now,
        expires_at      => $expires_ts,
        created_utc_str => PasteGrid::HTTP::format_utc($now),
        created_iso_str => PasteGrid::HTTP::format_iso_utc($now),
        expires_utc_str => ($expires_ts ? PasteGrid::HTTP::format_utc($expires_ts) : 'never'),
        crc32           => $crc,
        crc32_hex       => sprintf('%08x', $crc),
        payload_len     => $plen,
        title           => $title,
        lang            => $lang,
        author          => $author,
        burn            => $burn,
        parent_slug     => $parent_slug,
        code            => $code,
        lines           => _count_lines($code),
        bytes           => length($code),
    };

    $self->{pastes}{$id} = $rec;
    push @{ $self->{order} }, $id;
    $self->{live_count}++;
    $self->{next_slug} = id_to_slug($self->{next_id});
    if ($expires_ts > 0) {
        $self->{has_expiring} = 1;
        if ($self->{next_expiry} == 0 || $expires_ts < $self->{next_expiry}) {
            $self->{next_expiry} = $expires_ts;
        }
    }
    $self->{epoch}++;
    return $rec;
}

# Fetch paste by slug. Returns ($rec, $state) where $state is 'ok', 'burned_now', 'gone', or 'not_found'.
sub get_by_slug {
    my ($self, $slug, %opts) = @_;
    my $now     = defined $opts{now} ? int($opts{now}) : int(time());
    my $consume = exists $opts{consume} ? $opts{consume} : 1;

    my $id = slug_to_id($slug);
    return (undef, 'not_found') unless defined $id;

    if (!exists $self->{pastes}{$id}) {
        return (undef, $self->{burned_ids}{$id} ? 'gone' : 'not_found');
    }

    my $rec = $self->{pastes}{$id};
    if ($rec->{expires_at} > 0 && $rec->{expires_at} <= $now) {
        $self->{burned_ids}{$id} = 1;
        $self->{epoch}++;
        return (undef, 'gone');
    }

    if ($rec->{burn} && $consume) {
        # Append tombstone record to slab and remove from live map
        my ($frame) = _encode_record($id, $now, 1, { deleted => 1 });
        my $written = _write_all($self->{fh}, $frame);
        $self->{slab_bytes} += $written;
        $self->{total_records}++;
        delete $self->{pastes}{$id};
        $self->{burned_ids}{$id} = 1;
        $self->{live_count}-- if $self->{live_count} > 0;
        $self->{epoch}++;
        return ($rec, 'burned_now');
    }

    return ($rec, 'ok');
}

sub list_pastes {
    my ($self, %opts) = @_;
    my $now   = defined $opts{now} ? int($opts{now}) : int(time());
    my $lang  = defined $opts{lang} && $opts{lang} ne ''
        ? PasteGrid::Highlight::normalize_lang($opts{lang})
        : '';
    my $limit = $opts{limit} || 50;

    my @res;
    my $order = $self->{order};
    for (my $i = $#$order; $i >= 0; $i--) {
        my $id = $order->[$i];
        my $rec = $self->{pastes}{$id};
        next unless defined $rec;
        next if $rec->{expires_at} > 0 && $rec->{expires_at} <= $now;
        next if $lang ne '' && $rec->{lang} ne $lang;
        push @res, $rec;
        last if scalar(@res) >= $limit;
    }
    return \@res;
}

sub lang_counts {
    my ($self, $now) = @_;
    $now = int(time()) unless defined $now;
    my %counts = (all => 0, perl => 0, rust => 0, c => 0, js => 0, sql => 0, plain => 0);
    for my $id (keys %{ $self->{pastes} }) {
        my $rec = $self->{pastes}{$id};
        next if $rec->{expires_at} > 0 && $rec->{expires_at} <= $now;
        $counts{all}++;
        $counts{$rec->{lang}}++;
    }
    return \%counts;
}

sub active_count {
    my ($self, $now) = @_;
    return $self->{live_count} unless $self->{has_expiring};
    $now = int(time()) unless defined $now;
    my $n = 0;
    for my $rec (values %{ $self->{pastes} }) {
        next if $rec->{expires_at} > 0 && $rec->{expires_at} <= $now;
        $n++;
    }
    return $n;
}

# Rewrites live non-expired pastes into a fresh temporary slab + atomic rename()
sub compact {
    my ($self, $now) = @_;
    $now = int(time()) unless defined $now;

    my $before_bytes   = $self->{slab_bytes};
    my $before_records = $self->{total_records};
    my $tmp_path       = $self->{slab_path} . ".compact.$$.tmp";

    sysopen(my $tfh, $tmp_path, O_RDWR | O_CREAT | O_TRUNC)
        or die "PasteGrid::DB cannot create temp slab $tmp_path: $!\n";
    binmode($tfh);

    my @new_order;
    my %new_pastes;
    my @purged_ids;
    my $after_bytes  = 0;
    my $live_written = 0;
    my $expired_cnt  = 0;

    for my $id (@{ $self->{order} }) {
        my $rec = $self->{pastes}{$id};
        if (!defined $rec) {
            $expired_cnt++;
            next;
        }
        if ($rec->{expires_at} > 0 && $rec->{expires_at} <= $now) {
            $expired_cnt++;
            $self->{burned_ids}{$id} = 1;
            push @purged_ids, $id;
            next;
        }

        my $payload_hash = {
            title       => $rec->{title},
            lang        => $rec->{lang},
            author      => $rec->{author},
            burn        => $rec->{burn},
            parent_slug => $rec->{parent_slug},
            code        => $rec->{code},
        };
        my ($frame) = _encode_record($id, $rec->{created_at}, $rec->{expires_at}, $payload_hash);
        $after_bytes += _write_all($tfh, $frame);
        $live_written++;
        push @new_order, $id;
        $new_pastes{$id} = $rec;
    }

    close($tfh);
    $self->close_db();

    rename($tmp_path, $self->{slab_path})
        or die "PasteGrid::DB atomic rename failed ($tmp_path -> $self->{slab_path}): $!\n";

    $self->{pastes}        = \%new_pastes;
    $self->{order}         = \@new_order;
    $self->{total_records} = $live_written;
    $self->{live_count}    = $live_written;
    $self->{slab_bytes}    = $after_bytes;

    my $has_exp = 0;
    my $min_exp = 0;
    for my $r (values %new_pastes) {
        my $ex = $r->{expires_at};
        if ($ex > 0) {
            $has_exp = 1;
            if ($ex > $now && ($min_exp == 0 || $ex < $min_exp)) {
                $min_exp = $ex;
            }
        }
    }
    $self->{has_expiring} = $has_exp;
    $self->{next_expiry}  = $min_exp;
    $self->{epoch}++;

    my $reclaimed = $before_bytes - $after_bytes;
    $reclaimed = 0 if $reclaimed < 0;
    $self->{compactions}++;
    $self->{last_compacted_at} = $now;
    $self->{reclaimed_bytes}  += $reclaimed;
    $self->{expired_purged}   += $expired_cnt;

    $self->_open_slab_append();

    return {
        ok                 => 1,
        compacted_at       => $now,
        before_bytes       => $before_bytes,
        after_bytes        => $after_bytes,
        reclaimed_bytes    => $reclaimed,
        before_records     => $before_records,
        live_records       => $live_written,
        expired_purged     => $expired_cnt,
        purged_ids         => \@purged_ids,
        total_compactions  => $self->{compactions},
        total_reclaimed    => $self->{reclaimed_bytes},
    };
}

sub slab_stats {
    my ($self, $now) = @_;
    my $live = $self->{has_expiring}
        ? $self->active_count(defined($now) ? $now : int(time()))
        : $self->{live_count};
    my $dead = $self->{total_records} - $live;
    $dead = 0 if $dead < 0;
    return {
        slab_path         => $self->{slab_path},
        slab_bytes        => $self->{slab_bytes},
        total_records     => $self->{total_records},
        live_pastes       => $live,
        dead_records      => $dead,
        corrupt_records   => $self->{corrupt_records},
        compactions       => $self->{compactions},
        last_compacted_at => $self->{last_compacted_at},
        reclaimed_bytes   => $self->{reclaimed_bytes},
        expired_purged    => $self->{expired_purged},
        next_id           => $self->{next_id},
        next_slug         => $self->{next_slug},
    };
}

# ---------------------------------------------------------------------------
# Pre-Seed 20 Classic Year-2000 / Systems Snippets across Perl/Rust/C/JS/SQL
# ---------------------------------------------------------------------------

sub _seed_initial_pastes {
    my ($self) = @_;
    my $base_ts = 954547200;    # 2000-04-01 00:00:00 UTC (deterministic Y2K seed)
    my $step    = 300;

    my @seeds = (
        {
            title  => 'Non-blocking select() TCP Echo Server',
            lang   => 'perl',
            author => 'larry',
            code   => <<'END_CODE',
use strict;
use warnings;
use IO::Socket::INET;
use POSIX qw(EAGAIN EINTR);

# Classic single-process select() reactor (circa 2000, still flies in 2030)
my $srv = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1',
    LocalPort => 9000,
    Proto     => 'tcp',
    Listen    => 128,
    ReuseAddr => 1,
) or die "bind failed: $!\n";
$srv->blocking(0);

my $rbits = '';
vec($rbits, fileno($srv), 1) = 1;
my %clients;

while (1) {
    my $rin = $rbits;
    my $n = select($rin, undef, undef, 1.0);
    next if !defined($n) || $n <= 0;

    if (vec($rin, fileno($srv), 1)) {
        while (my $cli = $srv->accept()) {
            $cli->blocking(0);
            my $fd = fileno($cli);
            $clients{$fd} = $cli;
            vec($rbits, $fd, 1) = 1;
        }
    }

    for my $fd (keys %clients) {
        next unless vec($rin, $fd, 1);
        my $buf = '';
        my $r = sysread($clients{$fd}, $buf, 4096);
        if (!defined($r) && ($! == EAGAIN || $! == EINTR)) {
            next;
        }
        if (!$r) {
            vec($rbits, $fd, 1) = 0;
            close(delete $clients{$fd});
            next;
        }
        syswrite($clients{$fd}, $buf);
    }
}
END_CODE
        },
        {
            title  => 'Apache Access Log Top-10 Status & URI Histogram',
            lang   => 'perl',
            author => 'merlyn',
            code   => <<'END_CODE',
use strict;
use warnings;

# One-pass classic Perl log analyzer with ASCII histogram bars
my (%hits, %codes);
while (my $line = <STDIN>) {
    next unless $line =~ m{"(?:GET|POST)\s+(\S+)\s+HTTP/1\.\d"\s+(\d{3})};
    my ($uri, $code) = ($1, $2);
    $uri =~ s/\?.*$//;
    $hits{$uri}++;
    $codes{$code}++;
}

my @top = (sort { $hits{$b} <=> $hits{$a} } keys %hits)[0 .. 9];
my $max = @top ? $hits{$top[0]} : 1;

for my $uri (@top) {
    next unless defined $uri;
    my $w = int(($hits{$uri} / $max) * 32);
    printf "%-28s %6d |%s\n", $uri, $hits{$uri}, '#' x $w;
}
END_CODE
        },
        {
            title  => 'Binary PGS1 Frame Pack/Unpack Inspector',
            lang   => 'perl',
            author => 'gisle',
            code   => <<'END_CODE',
use strict;
use warnings;
use Fcntl qw(O_RDWR SEEK_SET);

# Inspect 24-byte big-endian PasteGrid slab frames directly from disk
my $path = $ARGV[0] || 'data/pastes.slab';
sysopen(my $fh, $path, O_RDWR) or die "open $path: $!\n";
sysseek($fh, 0, SEEK_SET);

my $offset = 0;
while (1) {
    my $hdr = '';
    my $n = sysread($fh, $hdr, 24);
    last unless defined($n) && $n == 24;
    my ($magic, $id, $created, $expires, $crc, $len) = unpack('a4 N N N N N', $hdr);
    die "bad magic $magic at $offset\n" unless $magic eq 'PGS1';
    my $payload = '';
    sysread($fh, $payload, $len);
    printf "off=%06d id=%d created=%d exp=%d crc=%08x len=%d\n",
        $offset, $id, $created, $expires, $crc, $len;
    $offset += 24 + $len;
}
close($fh);
END_CODE
        },
        {
            title  => 'Schwartzian Transform Multi-Key Table Sorter',
            lang   => 'perl',
            author => 'chromatic',
            code   => <<'END_CODE',
use strict;
use warnings;

# Map-Sort-Map idiom avoiding repeated expensive key extraction
my @rows = (
    'rust:120:0.42',
    'perl:450:0.31',
    'c:88:0.19',
    'sql:210:0.55',
    'js:190:0.64',
);

my @sorted = map  { $_->[0] }
             sort { $b->[2] <=> $a->[2] || $a->[1] cmp $b->[1] }
             map  { my @f = split /:/; [$_, $f[0], $f[1] + 0] }
             @rows;

print join("\n", @sorted), "\n";
END_CODE
        },
        {
            title  => 'Fixed-Capacity Ring Buffer & EWMA Latency Tracker',
            lang   => 'perl',
            author => 'mjd',
            code   => <<'END_CODE',
package RingLatency;
use strict;
use warnings;

sub new {
    my ($class, $cap) = @_;
    return bless {
        cap    => $cap || 256,
        head   => 0,
        filled => 0,
        ewma   => 0.0,
        buf    => [],
    }, $class;
}

sub push_sample {
    my ($self, $ms) = @_;
    $self->{buf}[$self->{head}] = $ms;
    $self->{head} = ($self->{head} + 1) % $self->{cap};
    $self->{filled}++ if $self->{filled} < $self->{cap};
    $self->{ewma} = $self->{filled} == 1 ? $ms : (0.2 * $ms + 0.8 * $self->{ewma});
}

sub p95 {
    my ($self) = @_;
    return 0 unless $self->{filled};
    my @s = sort { $a <=> $b } @{ $self->{buf} }[0 .. $self->{filled} - 1];
    return $s[int(($#s) * 0.95)];
}
1;
END_CODE
        },
        {
            title  => 'Bytecode VM Hot-Loop Register Dispatch',
            lang   => 'rust',
            author => 'graydon',
            code   => <<'END_CODE',
#[derive(Clone, Copy, Debug)]
pub enum Op {
    LoadImm(u8, i64),
    Add(u8, u8, u8),
    Sub(u8, u8, u8),
    Jnz(u8, isize),
    Halt(u8),
}

pub fn exec(code: &[Op], regs: &mut [i64; 16]) -> i64 {
    let mut pc: usize = 0;
    loop {
        match code[pc] {
            Op::LoadImm(dst, imm) => regs[dst as usize] = imm,
            Op::Add(dst, a, b) => {
                regs[dst as usize] = regs[a as usize].wrapping_add(regs[b as usize]);
            }
            Op::Sub(dst, a, b) => {
                regs[dst as usize] = regs[a as usize].wrapping_sub(regs[b as usize]);
            }
            Op::Jnz(cond, rel) => {
                if regs[cond as usize] != 0 {
                    pc = (pc as isize + rel) as usize;
                    continue;
                }
            }
            Op::Halt(r) => return regs[r as usize],
        }
        pc += 1;
    }
}
END_CODE
        },
        {
            title  => 'Generational Slab Allocator for Connection Slots',
            lang   => 'rust',
            author => 'matklad',
            code   => <<'END_CODE',
pub struct Handle {
    pub index: u32,
    pub gen: u32,
}

enum Slot<T> {
    Occupied { gen: u32, val: T },
    Vacant { gen: u32, next_free: Option<u32> },
}

pub struct Slab<T> {
    slots: Vec<Slot<T>>,
    free_head: Option<u32>,
}

impl<T> Slab<T> {
    pub fn new() -> Self {
        Self { slots: Vec::with_capacity(64), free_head: None }
    }

    pub fn insert(&mut self, val: T) -> Handle {
        if let Some(idx) = self.free_head {
            let (gen, next) = match self.slots[idx as usize] {
                Slot::Vacant { gen, next_free } => (gen, next_free),
                Slot::Occupied { .. } => unreachable!(),
            };
            self.free_head = next;
            self.slots[idx as usize] = Slot::Occupied { gen, val };
            return Handle { index: idx, gen };
        }
        let idx = self.slots.len() as u32;
        self.slots.push(Slot::Occupied { gen: 1, val });
        Handle { index: idx, gen: 1 }
    }
}
END_CODE
        },
        {
            title  => 'Zero-Allocation Fixed SPSC Ring Queue',
            lang   => 'rust',
            author => 'burnt',
            code   => <<'END_CODE',
pub struct Ring<T, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
}

impl<T: Copy, const N: usize> Ring<T, N> {
    pub const fn new() -> Self {
        Self { buf: [None; N], head: 0, tail: 0 }
    }

    pub fn push(&mut self, item: T) -> Result<(), T> {
        let next = (self.head + 1) % N;
        if next == self.tail {
            return Err(item);
        }
        self.buf[self.head] = Some(item);
        self.head = next;
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        if self.tail == self.head {
            return None;
        }
        let val = self.buf[self.tail].take();
        self.tail = (self.tail + 1) % N;
        val
    }
}
END_CODE
        },
        {
            title  => 'FNV-1a 64-bit Symbol Interner Table',
            lang   => 'rust',
            author => 'dtolnay',
            code   => <<'END_CODE',
use std::collections::HashMap;

const FNV_OFFSET: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x00000100000001b3;

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub struct Interner {
    map: HashMap<u64, u32>,
    strings: Vec<String>,
}

impl Interner {
    pub fn intern(&mut self, s: &str) -> u32 {
        let h = fnv1a_64(s.as_bytes());
        if let Some(&id) = self.map.get(&h) {
            return id;
        }
        let id = self.strings.len() as u32;
        self.strings.push(s.to_owned());
        self.map.insert(h, id);
        id
    }
}
END_CODE
        },
        {
            title  => 'IEEE 802.3 Table-Driven CRC32 in ANSI C',
            lang   => 'c',
            author => 'dmr',
            code   => <<'END_CODE',
#include <stddef.h>
#include <stdint.h>

static uint32_t crc_table[256];
static int table_ready = 0;

void crc32_init(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) {
            c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
        }
        crc_table[i] = c;
    }
    table_ready = 1;
}

uint32_t crc32_compute(const uint8_t *buf, size_t len) {
    if (!table_ready) crc32_init();
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc = crc_table[(crc ^ buf[i]) & 0xFFU] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFU;
}
END_CODE
        },
        {
            title  => 'Linear Bump Arena Allocator with 8-Byte Alignment',
            lang   => 'c',
            author => 'bwk',
            code   => <<'END_CODE',
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *base;
    size_t   cap;
    size_t   used;
} Arena;

static inline size_t align8(size_t n) {
    return (n + 7U) & ~((size_t)7U);
}

void *arena_alloc(Arena *a, size_t bytes) {
    size_t off = align8(a->used);
    if (off + bytes > a->cap) {
        return NULL;
    }
    a->used = off + bytes;
    return a->base + off;
}

void arena_reset(Arena *a) {
    a->used = 0;
}
END_CODE
        },
        {
            title  => 'Non-Blocking POSIX select() Write Drain Loop',
            lang   => 'c',
            author => 'stevens',
            code   => <<'END_CODE',
#include <errno.h>
#include <stddef.h>
#include <unistd.h>

/* Drain a coalesced HTTP response buffer without blocking */
ssize_t drain_nonblocking(int fd, const char *buf, size_t len, size_t *off) {
    while (*off < len) {
        ssize_t n = write(fd, buf + *off, len - *off);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
            return -1;
        }
        if (n == 0) break;
        *off += (size_t)n;
    }
    return (*off == len) ? 1 : 0;
}
END_CODE
        },
        {
            title  => 'Intrusive Doubly-Linked LRU Cache Node Promotion',
            lang   => 'c',
            author => 'torvalds',
            code   => <<'END_CODE',
#include <stddef.h>

typedef struct LruNode {
    struct LruNode *prev;
    struct LruNode *next;
    unsigned int    key;
} LruNode;

void lru_move_front(LruNode **head, LruNode **tail, LruNode *n) {
    if (*head == n) return;
    if (n->prev) n->prev->next = n->next;
    if (n->next) n->next->prev = n->prev;
    if (*tail == n) *tail = n->prev;

    n->prev = NULL;
    n->next = *head;
    if (*head) (*head)->prev = n;
    *head = n;
    if (*tail == NULL) *tail = n;
}
END_CODE
        },
        {
            title  => 'PasteGrid Append-Log & TTL Partition Schema',
            lang   => 'sql',
            author => 'stonebraker',
            code   => <<'END_CODE',
-- Normalized relational mirror of the PasteGrid binary slab store
CREATE TABLE pastes (
    id          BIGINT PRIMARY KEY,
    slug        VARCHAR(16) NOT NULL UNIQUE,
    title       VARCHAR(120) NOT NULL,
    lang        VARCHAR(16) NOT NULL DEFAULT 'plain',
    author      VARCHAR(48) NOT NULL DEFAULT 'anonymous',
    crc32       BIGINT NOT NULL,
    burn_flag   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMP NOT NULL,
    expires_at  TIMESTAMP NULL,
    code_body   TEXT NOT NULL
);

CREATE INDEX idx_pastes_lang_created
    ON pastes (lang, created_at DESC);

-- Reap expired entries prior to slab compaction
DELETE FROM pastes
WHERE expires_at IS NOT NULL
  AND expires_at <= NOW();
END_CODE
        },
        {
            title  => 'Window-Function p50/p95 Route Latency Rollup',
            lang   => 'sql',
            author => 'postgres',
            code   => <<'END_CODE',
/* Summarize route throughput and tail latency over the past hour */
SELECT
    route_key,
    COUNT(*) AS total_hits,
    ROUND(AVG(latency_ms), 3) AS avg_ms,
    PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY latency_ms) AS p50_ms,
    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95_ms,
    SUM(response_bytes) AS bytes_served
FROM access_ring_archive
WHERE recorded_at >= NOW() - INTERVAL '1 hour'
GROUP BY route_key
HAVING COUNT(*) >= 10
ORDER BY total_hits DESC
LIMIT 20;
END_CODE
        },
        {
            title  => 'Recursive CTE Paste Fork Lineage Tree',
            lang   => 'sql',
            author => 'codd',
            code   => <<'END_CODE',
-- Walk parent_slug ancestry from any forked snippet back to its root
WITH RECURSIVE lineage AS (
    SELECT id, slug, parent_slug, title, 0 AS depth
    FROM pastes
    WHERE slug = 'rs'
    UNION ALL
    SELECT p.id, p.slug, p.parent_slug, p.title, l.depth + 1
    FROM pastes p
    INNER JOIN lineage l ON p.parent_slug = l.slug
    WHERE l.depth < 16
)
SELECT depth, slug, parent_slug, title
FROM lineage
ORDER BY depth ASC, id ASC;
END_CODE
        },
        {
            title  => 'Hourly HTTP Status Code Breakdown View',
            lang   => 'sql',
            author => 'hipp',
            code   => <<'END_CODE',
CREATE VIEW v_hourly_status_summary AS
SELECT
    EXTRACT(HOUR FROM recorded_at) AS utc_hour,
    SUM(CASE WHEN status_code BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS ok_2xx,
    SUM(CASE WHEN status_code BETWEEN 300 AND 399 THEN 1 ELSE 0 END) AS redir_3xx,
    SUM(CASE WHEN status_code BETWEEN 400 AND 499 THEN 1 ELSE 0 END) AS err_4xx,
    SUM(CASE WHEN status_code >= 500 THEN 1 ELSE 0 END) AS err_5xx
FROM access_ring_archive
GROUP BY EXTRACT(HOUR FROM recorded_at)
ORDER BY utc_hour ASC;
END_CODE
        },
        {
            title  => 'Zero-Dependency Bounded Event Bus with Backpressure',
            lang   => 'js',
            author => 'brendan',
            code   => <<'END_CODE',
// Minimal synchronous event dispatcher with bounded queue depth
export class BoundedBus {
  constructor(maxDepth = 256) {
    this.maxDepth = maxDepth;
    this.handlers = new Map();
    this.dropped = 0;
  }

  on(topic, fn) {
    const list = this.handlers.get(topic) || [];
    list.push(fn);
    this.handlers.set(topic, list);
  }

  emit(topic, payload) {
    const list = this.handlers.get(topic);
    if (!list || list.length === 0) return false;
    for (const fn of list) {
      fn(payload);
    }
    return true;
  }
}
END_CODE
        },
        {
            title  => 'Incremental HTTP/1.1 Keep-Alive Response Framer',
            lang   => 'js',
            author => 'ry',
            code   => <<'END_CODE',
/* Parses length-delimited HTTP/1.1 responses across arbitrary TCP chunks */
export function parseResponses(buffer) {
  const frames = [];
  let offset = 0;
  while (offset < buffer.length) {
    const sep = buffer.indexOf("\r\n\r\n", offset);
    if (sep < 0) break;
    const head = buffer.slice(offset, sep);
    const match = /content-length:\s*(\d+)/i.exec(head);
    const len = match ? Number(match[1]) : 0;
    const end = sep + 4 + len;
    if (end > buffer.length) break;
    frames.push({ head, body: buffer.slice(sep + 4, end) });
    offset = end;
  }
  return { frames, rest: buffer.slice(offset) };
}
END_CODE
        },
        {
            title  => 'Deterministic Xorshift128+ PRNG for Bench Workloads',
            lang   => 'js',
            author => 'vigna',
            code   => <<'END_CODE',
// Fast deterministic 64-bit PRNG for repeatable HTTP load profiles
export function makeRng(seedA = 0x12345678n, seedB = 0x9abcdef0n) {
  let s0 = BigInt.asUintN(64, seedA);
  let s1 = BigInt.asUintN(64, seedB);
  return function nextUint64() {
    let x = s0;
    const y = s1;
    s0 = y;
    x ^= BigInt.asUintN(64, x << 23n);
    x ^= x >> 17n;
    x ^= y ^ (y >> 26n);
    s1 = x;
    return BigInt.asUintN(64, s1 + y);
  };
}
END_CODE
        },
    );

    my $idx = 0;
    for my $s (@seeds) {
        $self->create_paste(
            title  => $s->{title},
            lang   => $s->{lang},
            author => $s->{author},
            code   => $s->{code},
            ttl    => 0,
            burn   => 0,
            now    => $base_ts + ($idx * $step),
        );
        $idx++;
    }
}

1;
