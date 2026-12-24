package C2Wiki::DB;

use strict;
use warnings;
use Fcntl qw(O_RDWR O_CREAT O_APPEND O_TRUNC SEEK_SET SEEK_END);
use File::Path qw(make_path);
use JSON::PP qw(encode_json decode_json);
use Time::HiRes qw(time);
use C2Wiki::Diff;
use C2Wiki::Index;
use C2Wiki::HTTP;

# Binary append-only revision log ("wiki.revlog"):
#   Header (20 bytes): pack("a4 N N N N", "C2W1", $rev_id, $ts, $crc32, $len)
#   Payload ($len bytes): JSON object describing page title, author, summary,
#   kind ("full" or "delta"), and either body or line-delta patch + body_crc.

my $MAGIC             = 'C2W1';
my $HEADER_BYTES      = 20;
my $CHECKPOINT_EVERY  = 10;

# Pure-Perl IEEE 802.3 CRC32 lookup table (initialized lazily for universal runtime safety)
my @CRC32_TABLE;

sub _init_crc32_table {
    for my $n (0 .. 255) {
        my $c = $n;
        for (1 .. 8) {
            if ($c & 1) {
                $c = 0xEDB88320 ^ (($c >> 1) & 0x7FFFFFFF);
            } else {
                $c = ($c >> 1) & 0x7FFFFFFF;
            }
        }
        $CRC32_TABLE[$n] = $c;
    }
}

sub crc32 {
    my ($bytes) = @_;
    _init_crc32_table() unless @CRC32_TABLE;
    $bytes = '' unless defined $bytes;
    my $crc = 0xFFFFFFFF;
    my $len = length($bytes);
    for (my $i = 0; $i < $len; $i++) {
        my $b = ord(substr($bytes, $i, 1));
        $crc = $CRC32_TABLE[($crc ^ $b) & 0xFF] ^ (($crc >> 8) & 0x00FFFFFF);
    }
    return ($crc ^ 0xFFFFFFFF) & 0xFFFFFFFF;
}

sub new {
    my ($class, %opts) = @_;
    my $data_dir = $opts{data_dir} || 'data';
    make_path($data_dir) unless -d $data_dir;

    my $self = {
        data_dir          => $data_dir,
        revlog_path       => "$data_dir/wiki.revlog",
        fh                => undef,
        index             => C2Wiki::Index->new(),
        pages             => {},     # title => { title, revisions => [...], bodies => [...], current_body, ... }
        recent_changes    => [],     # newest first
        next_rev_id        => 1,
        total_revisions    => 0,
        corrupt_tail_bytes => 0,
        epoch              => 1,
        _stats             => undef,
    };
    bless $self, $class;

    $self->_open_and_replay();
    if ($self->{total_revisions} == 0 && !$opts{no_seed}) {
        $self->_seed_initial_pages();
    }
    return $self;
}

sub index              { return $_[0]->{index}; }
sub revlog_path        { return $_[0]->{revlog_path}; }
sub corrupt_tail_bytes { return $_[0]->{corrupt_tail_bytes}; }
sub epoch              { return $_[0]->{epoch}; }

sub stats {
    my ($self) = @_;
    return $self->{_stats} if defined $self->{_stats};
    my $st = {
        pages     => scalar(keys %{ $self->{pages} }),
        revisions => $self->{total_revisions},
        terms     => $self->{index}->term_count(),
    };
    $self->{_stats} = $st;
    return $st;
}

sub close {
    my ($self) = @_;
    if ($self->{fh}) {
        CORE::close($self->{fh});
        $self->{fh} = undef;
    }
}

sub page_exists {
    my ($self, $title) = @_;
    return (defined $title && exists $self->{pages}{$title}) ? 1 : 0;
}

sub list_pages {
    my ($self) = @_;
    my @titles = sort keys %{ $self->{pages} };
    return \@titles;
}

sub get_page {
    my ($self, $title) = @_;
    return undef unless defined $title && exists $self->{pages}{$title};
    my $p = $self->{pages}{$title};
    my $latest = $p->{revisions}[-1];
    return {
        title          => $title,
        body           => $p->{current_body},
        version        => scalar(@{ $p->{revisions} }),
        rev_id         => $latest->{rev_id},
        ts             => $latest->{ts},
        updated_utc    => C2Wiki::HTTP::format_utc($latest->{ts}),
        author         => $latest->{author},
        summary        => $latest->{summary},
        revision_count => scalar(@{ $p->{revisions} }),
        revisions      => $p->{revisions},
    };
}

sub get_revision {
    my ($self, $title, $version) = @_;
    return undef unless defined $title && exists $self->{pages}{$title};
    my $p = $self->{pages}{$title};
    my $revs = $p->{revisions};
    return undef unless defined $version && $version =~ /^\d+$/;
    my $idx = $version - 1;
    return undef if $idx < 0 || $idx >= @$revs;
    my $meta = $revs->[$idx];
    return {
        %$meta,
        body        => $p->{bodies}[$idx],
        updated_utc => C2Wiki::HTTP::format_utc($meta->{ts}),
    };
}

sub recent_changes {
    my ($self, $limit) = @_;
    $limit = 50 unless defined $limit && $limit > 0;
    my $rc = $self->{recent_changes};
    return [] unless @$rc;
    my $end = $limit - 1;
    $end = $#$rc if $end > $#$rc;
    my @slice = @{$rc}[0 .. $end];
    return \@slice;
}

sub _open_and_replay {
    my ($self) = @_;
    my $path = $self->{revlog_path};

    sysopen(my $fh, $path, O_RDWR | O_CREAT)
        or die "Cannot open revlog $path: $!\n";
    $self->{fh} = $fh;

    my $file_size = sysseek($fh, 0, SEEK_END);
    $file_size = 0 unless defined $file_size;
    sysseek($fh, 0, SEEK_SET);

    my $offset = 0;
    while ($offset < $file_size) {
        if ($file_size - $offset < $HEADER_BYTES) {
            # Truncated header at tail
            $self->{corrupt_tail_bytes} = $file_size - $offset;
            last;
        }

        my $hdr = '';
        my $nr = _read_exact($fh, \$hdr, $HEADER_BYTES);
        if ($nr < $HEADER_BYTES) {
            $self->{corrupt_tail_bytes} = $file_size - $offset;
            last;
        }

        my ($magic, $rev_id, $ts, $expected_crc, $len) = unpack('a4 N N N N', $hdr);
        if ($magic ne $MAGIC || $offset + $HEADER_BYTES + $len > $file_size) {
            $self->{corrupt_tail_bytes} = $file_size - $offset;
            last;
        }

        my $payload = '';
        my $pr = _read_exact($fh, \$payload, $len);
        if ($pr < $len) {
            $self->{corrupt_tail_bytes} = $file_size - $offset;
            last;
        }

        my $actual_crc = crc32($payload);
        if ($actual_crc != $expected_crc) {
            $self->{corrupt_tail_bytes} = $file_size - $offset;
            last;
        }

        my $rec = eval { decode_json($payload) };
        if ($@ || ref($rec) ne 'HASH' || !defined $rec->{title}) {
            $self->{corrupt_tail_bytes} = $file_size - $offset;
            last;
        }

        $self->_apply_record($rev_id, $ts, $len, $rec);
        $offset += $HEADER_BYTES + $len;
    }

    # Position file descriptor right at last valid record boundary (crash-safe tail recovery)
    if ($self->{corrupt_tail_bytes} > 0) {
        my $valid_prefix = '';
        if ($offset > 0) {
            sysseek($fh, 0, SEEK_SET);
            _read_exact($fh, \$valid_prefix, $offset);
        }
        CORE::close($fh);
        sysopen($fh, $path, O_RDWR | O_CREAT | O_TRUNC)
            or die "Cannot compact revlog $path: $!\n";
        my $written = 0;
        while ($written < length($valid_prefix)) {
            my $n = syswrite($fh, substr($valid_prefix, $written));
            die "Failed compacting revlog $path: $!\n" if !defined $n || $n <= 0;
            $written += $n;
        }
        $self->{fh} = $fh;
    }
    sysseek($fh, $offset, SEEK_SET);

    # Build BM25 index & backlinks from latest bodies
    for my $title (sort keys %{ $self->{pages} }) {
        $self->{index}->index_page($title, $self->{pages}{$title}{current_body});
    }
}

sub _read_exact {
    my ($fh, $buf_ref, $want) = @_;
    $$buf_ref = '';
    my $got = 0;
    while ($got < $want) {
        my $chunk = '';
        my $n = sysread($fh, $chunk, $want - $got);
        last if !defined $n || $n == 0;
        $$buf_ref .= $chunk;
        $got += $n;
    }
    return $got;
}

sub _apply_record {
    my ($self, $rev_id, $ts, $payload_bytes, $rec) = @_;
    my $title   = $rec->{title};
    my $author  = defined $rec->{author}  ? $rec->{author}  : 'AnonymousCoward';
    my $summary = defined $rec->{summary} ? $rec->{summary} : '';
    my $kind    = $rec->{kind} || 'full';

    my $page = $self->{pages}{$title};
    if (!$page) {
        $page = {
            title        => $title,
            revisions    => [],
            bodies       => [],
            current_body => '',
        };
        $self->{pages}{$title} = $page;
    }

    my $body;
    if ($kind eq 'full') {
        $body = defined $rec->{body} ? $rec->{body} : '';
    } elsif ($kind eq 'delta') {
        my $prev_body = $page->{current_body};
        $body = C2Wiki::Diff::apply_delta($prev_body, $rec->{delta});
        if (defined $rec->{body_crc}) {
            my $got_crc = crc32($body);
            if ($got_crc != $rec->{body_crc}) {
                die "CRC mismatch reconstructing $title rev $rev_id\n";
            }
        }
    } else {
        die "Unknown revision record kind: $kind\n";
    }

    my $version = scalar(@{ $page->{revisions} }) + 1;
    my $meta = {
        rev_id        => $rev_id,
        version       => $version,
        ts            => $ts,
        updated_utc   => C2Wiki::HTTP::format_utc($ts),
        author        => $author,
        summary       => $summary,
        kind          => $kind,
        payload_bytes => $payload_bytes,
        body_bytes    => length($body),
    };

    push @{ $page->{revisions} }, $meta;
    push @{ $page->{bodies} }, $body;
    $page->{current_body} = $body;

    unshift @{ $self->{recent_changes} }, {
        title       => $title,
        rev_id      => $rev_id,
        version     => $version,
        prev_ver    => $version > 1 ? $version - 1 : undef,
        ts          => $ts,
        updated_utc => $meta->{updated_utc},
        author      => $author,
        summary     => $summary,
        kind        => $kind,
        body_bytes  => length($body),
    };

    $self->{total_revisions}++;
    if ($rev_id >= $self->{next_rev_id}) {
        $self->{next_rev_id} = $rev_id + 1;
    }
}

sub save_page {
    my ($self, %args) = @_;
    my $title   = $args{title};
    my $body    = defined $args{body} ? $args{body} : '';
    my $author  = (defined $args{author} && $args{author} =~ /\S/) ? $args{author} : 'AnonymousCoward';
    my $summary = defined $args{summary} ? $args{summary} : '';
    my $ts      = defined $args{ts} ? int($args{ts}) : int(time());

    # Normalize CRLF to LF for clean diffs
    $body =~ s/\r\n/\n/g;
    $author  =~ s/^\s+|\s+$//g;
    $summary =~ s/^\s+|\s+$//g;
    $author = 'AnonymousCoward' unless length($author) > 0;

    my $rev_id = $self->{next_rev_id};
    my $existing = $self->{pages}{$title};
    my $next_ver = $existing ? scalar(@{ $existing->{revisions} }) + 1 : 1;

    my $rec;
    if (!$existing || ($next_ver % $CHECKPOINT_EVERY) == 1) {
        $rec = {
            title   => $title,
            author  => $author,
            summary => $summary,
            kind    => 'full',
            body    => $body,
        };
    } else {
        my $delta = C2Wiki::Diff::compute_delta($existing->{current_body}, $body);
        $rec = {
            title    => $title,
            author   => $author,
            summary  => $summary,
            kind     => 'delta',
            delta    => $delta,
            body_crc => crc32($body),
        };
    }

    my $payload = encode_json($rec);
    my $len     = length($payload);
    my $crc     = crc32($payload);
    my $frame   = pack('a4 N N N N a*', $MAGIC, $rev_id, $ts, $crc, $len, $payload);

    my $fh = $self->{fh};
    sysseek($fh, 0, SEEK_END);
    my $written = 0;
    my $total = length($frame);
    while ($written < $total) {
        my $n = syswrite($fh, substr($frame, $written));
        die "Failed writing wiki.revlog: $!\n" if !defined $n || $n <= 0;
        $written += $n;
    }

    $self->_apply_record($rev_id, $ts, $len, $rec);
    $self->{index}->index_page($title, $body);
    $self->{epoch}++;
    $self->{_stats} = undef;

    return $self->get_page($title);
}

sub _seed_initial_pages {
    my ($self) = @_;
    my $base_ts = 954547200; # 2000-04-01 00:00:00 UTC (Year-2000 golden era)
    my $step = 3600 * 6;
    my $i = 0;

    my @seed_events = (
        # 1. FrontPage (rev 1)
        [ 'FrontPage', 'WardCunningham', 'Initial welcome page', <<'WIKI' ],
Welcome to '''C2Wiki''', a Portland Pattern Repository inspired knowledge base written in zero-dependency PerlFive.

== Start Exploring ==

* WikiWikiWeb -- the origin of editable hypertext and WikiNature
* RecentChanges -- track every edit across the repository
* ExtremeProgramming -- disciplined simplicity, UnitTesting, and PairProgramming
* DesignPatterns -- reusable vocabularies for software structure
* UnixPhilosophy -- small sharp tools, plain TextDatabases, and WorseIsBetter
* SelectEventLoop -- non-blocking KeepAliveHttp inside a single process
* InvertedIndex -- real-time OkapiScoring full-text search without external daemons
* LongestCommonSubsequence -- line diffs and compact delta storage in AppendOnlyLog

----
Visit the SandBox to experiment with WikiMarkup, CamelCase links, and revision diffs.
WIKI

        # 2. WikiWikiWeb (rev 1)
        [ 'WikiWikiWeb', 'WardCunningham', 'Origin of WikiWikiWeb', <<'WIKI' ],
The '''WikiWikiWeb''' was created by WardCunningham in 1995 as an addendum to the Portland Pattern Repository. Named after the ''Wiki Wiki'' shuttle bus at Honolulu International Airport, it introduced instant collaborative editing through plain web browsers.

== Core Ideas ==

* Any reader can become an editor with a single click.
* Page titles are written as CamelCase words (called ''WikiWords''), automatically forming hyperlinks.
* Uncreated pages appear with a subtle question mark (such as WikiEngines or SmallTalk) inviting contribution.
* Every page tracks its BackLinks so knowledge forms a two-way associative web.

See also WikiNature, UseModWiki, and CgiScripts.
WIKI

        # 3. WikiNature (rev 1)
        [ 'WikiNature', 'WardCunningham', 'Describe organic wiki culture', <<'WIKI' ],
'''WikiNature''' describes the emergent social and technical properties of an open, editable hypertext space.

When friction to edit drops near zero, communities self-organize around shared vocabulary:

* ''ThreadMode'' discussions gradually condense into ''DocumentMode'' essays via RefactoringCode habits applied to prose.
* Pages evolve incrementally rather than waiting for committees.
* RecentChanges acts as the village square where stewards spot vandalism and nurture new ideas.

Related: WikiWikiWeb, WardCunningham, OnceAndOnlyOnce.
WIKI

        # 4. WardCunningham (rev 1)
        [ 'WardCunningham', 'KentBeck', 'Bio note on Ward', <<'WIKI' ],
'''WardCunningham''' invented the WikiWikiWeb in PerlFive and co-pioneered CRC cards, DesignPatterns, and ExtremeProgramming.

He famously asked: ''What is the simplest thing that could possibly work?'' -- a principle captured in DoTheSimplestThingThatCouldPossiblyWork.

His original wiki script stored pages in simple TextDatabases (DBM files) and proved that small, legible code can outlast far heavier systems.
WIKI

        # 5. PerlFive (rev 1)
        [ 'PerlFive', 'LarryWall', 'Perl 5 overview', <<'WIKI' ],
'''PerlFive''' (Perl 5) is the Swiss Army chainsaw of Unix systems programming and early web architecture.

== Why Perl 5 Powered the Early Web ==

* Built-in RegularExpressions as first-class syntax, ideal for parsing WikiMarkup and HTTP headers.
* Native hashes and arrays make an InvertedIndex or backlink graph effortless.
* Direct POSIX syscalls (`sysopen`, `sysread`, `syswrite`, `select`, `pack`) allow serious systems engineering with ZeroDependencies.

{{{
my $frame = pack("a4 N N N N a*", "C2W1", $rev_id, $ts, $crc32, $len, $payload);
syswrite($fh, $frame);
}}}

See also CgiScripts, UseModWiki, and SelectEventLoop.
WIKI

        # 6. ExtremeProgramming (rev 1)
        [ 'ExtremeProgramming', 'KentBeck', 'Initial XP summary', <<'WIKI' ],
'''ExtremeProgramming''' (XP) turns software engineering dials all the way up to ten:

* If code review is good, review continuously via PairProgramming.
* If testing is good, write automated UnitTesting suites before production code (see TestFirstDesign).
* If design is good, refine structure daily through RefactoringCode.
* If simplicity is good, follow DoTheSimplestThingThatCouldPossiblyWork and YouArentGonnaNeedIt.

XP grew alongside the Portland Pattern Repository on the original WikiWikiWeb.
WIKI

        # 7. DesignPatterns (rev 1)
        [ 'DesignPatterns', 'RalphJohnson', 'Pattern language notes', <<'WIKI' ],
'''DesignPatterns''' give programmers a shared vocabulary for recurring architectural solutions, inspired by Christopher Alexander's architectural patterns.

== Classic Structural & Behavioral Patterns ==

* ''Reactor'' -- demultiplexing sockets via SelectEventLoop.
* ''Command / Event Log'' -- persisting state transitions in an AppendOnlyLog.
* ''Strategy'' -- swapping scoring heuristics in an InvertedIndex such as OkapiScoring.
* ''Composite'' -- representing nested WikiMarkup document blocks.

Patterns are discovered in real working systems, never invented in a vacuum. Compare with WorseIsBetter and RefactoringCode.
WIKI

        # 8. UnixPhilosophy (rev 1)
        [ 'UnixPhilosophy', 'DougMcIlroy', 'Core Unix tenets', <<'WIKI' ],
The '''UnixPhilosophy''' favors small, composable programs that do one thing well and communicate via simple byte streams or plain TextDatabases.

> Write programs that do one thing and do it well. Write programs to work together. Write programs to handle text streams, because that is a universal interface.

== Relevance in Modern Web Servers ==

* Store durable state in inspectable files like AppendOnlyLog rather than opaque daemons.
* Prefer ZeroDependencies so deployments work a decade later without package rot.
* Pair with ServerSideRendering for sub-millisecond HTML responses.

See also WorseIsBetter and PerlFive.
WIKI

        # 9. TextDatabases (rev 1)
        [ 'TextDatabases', 'WardCunningham', 'Plain file storage', <<'WIKI' ],
'''TextDatabases''' trade complex relational query planners for transparency, portability, and operational simplicity.

Early wikis like UseModWiki stored each page as a flat file on disk. Modern single-binary tools often blend the readability of JSON payloads with binary framing in an AppendOnlyLog.

== Advantages ==

* Trivial backups with `cp`, `tar`, or `rsync`.
* Zero external database server to configure or monitor.
* Fast startup replay directly into an in-memory InvertedIndex.

Compare with AppendOnlyLog and ZeroDependencies.
WIKI

        # 10. SelectEventLoop (rev 1)
        [ 'SelectEventLoop', 'WStevens', 'Single-process select reactor', <<'WIKI' ],
A '''SelectEventLoop''' multiplexes dozens or hundreds of non-blocking TCP sockets inside a single process without threads or fork overhead.

== Mechanics in PerlFive ==

1. Put the listening socket and every accepted client into non-blocking mode (`blocking(0)`).
2. Build read and write bitmasks using `vec($bits, $fd, 1) = 1`.
3. Wait with `select($rout, $wout, undef, $timeout)`.
4. Drain `sysread` and coalesced `syswrite` buffers while gracefully handling `EAGAIN` and `EINTR`.

This architecture powers KeepAliveHttp with tiny memory footprint and deterministic latency.
WIKI

        # 11. GarbageCollection (rev 1)
        [ 'GarbageCollection', 'HenryBaker', 'Memory management trade-offs', <<'WIKI' ],
'''GarbageCollection''' automates memory reclamation so programmers can focus on domain logic instead of manual `free()` calls.

== Classic Strategies ==

* ''Reference Counting'' (used by PerlFive) -- deterministic destruction as soon as reference count drops to zero, though cyclic graphs require weak references or explicit breaking.
* ''Tracing Mark-and-Sweep'' -- handles cycles naturally at the cost of periodic collection pauses.
* ''Generational Copying'' -- exploits the infant mortality hypothesis for short-lived allocations.

In a long-running SelectEventLoop, predictable memory bounds matter as much as peak throughput.
WIKI

        # 12. WorseIsBetter (rev 1)
        [ 'WorseIsBetter', 'RichardGabriel', 'New Jersey style vs MIT', <<'WIKI' ],
'''WorseIsBetter''' (coined by Richard Gabriel) observes that simpler implementations often spread faster and evolve further than "The Right Thing."

== The Four Traits ==

* ''Simplicity'' of implementation beats simplicity of interface.
* ''Correctness'' is important, yet slightly less sacred than simplicity.
* ''Consistency'' can be traded away to avoid bloated edge-case machinery.
* ''Completeness'' yields to shipping something useful today.

Unix, C, PerlFive, and the WikiWikiWeb all succeeded by embracing this pragmatism. See also UnixPhilosophy and DoTheSimplestThingThatCouldPossiblyWork.
WIKI

        # 13. RefactoringCode (rev 1)
        [ 'RefactoringCode', 'MartinFowler', 'Improving design without changing behavior', <<'WIKI' ],
'''RefactoringCode''' is the disciplined practice of restructuring existing software without altering its external behavior.

== Prerequisites ==

* A fast, trustworthy UnitTesting safety net.
* Small, atomic commits checked with a crisp LongestCommonSubsequence diff.
* Relentless pursuit of OnceAndOnlyOnce so duplication never rots into divergence.

Closely linked to ExtremeProgramming and DesignPatterns.
WIKI

        # 14. UnitTesting (rev 1)
        [ 'UnitTesting', 'KentBeck', 'Automated verification', <<'WIKI' ],
'''UnitTesting''' verifies individual modules in isolation so developers can refactor fearlessly.

In C2Wiki itself, running `--self-test` verifies:

* LongestCommonSubsequence diff hunks and delta round-trip reconstruction
* AppendOnlyLog CRC32 verification and crash-safe tail replay
* OkapiScoring BM25 ranking and WikiWord BackLinks
* Live KeepAliveHttp routing across every HTML and JSON endpoint

See ExtremeProgramming and RefactoringCode.
WIKI

        # 15. PairProgramming (rev 1)
        [ 'PairProgramming', 'LaurieWilliams', 'Two minds, one keyboard', <<'WIKI' ],
'''PairProgramming''' places two engineers at one workstation: the ''driver'' types tactical code while the ''navigator'' reviews strategic direction, edge cases, and naming in real time.

Pairs rotate frequently, spreading tacit knowledge across the team and catching subtle bugs before they ever reach the revision log. Part of ExtremeProgramming.
WIKI

        # 16. YouArentGonnaNeedIt (rev 1)
        [ 'YouArentGonnaNeedIt', 'RonJeffries', 'YAGNI principle', <<'WIKI' ],
'''YouArentGonnaNeedIt''' (YAGNI) warns against building speculative abstractions for hypothetical future requirements.

Always implement things when you actually need them, never when you merely foresee that you might need them. Speculative code adds maintenance drag, slows UnitTesting, and frequently guesses wrong about future constraints.

Pair with DoTheSimplestThingThatCouldPossiblyWork and ZeroDependencies.
WIKI

        # 17. DoTheSimplestThingThatCouldPossiblyWork (rev 1)
        [ 'DoTheSimplestThingThatCouldPossiblyWork', 'WardCunningham', 'Simplicity heuristic', <<'WIKI' ],
'''DoTheSimplestThingThatCouldPossiblyWork''' (DTSTTCPW) is a question, not an excuse for sloppiness.

Before reaching for a heavyweight framework or distributed cluster, ask whether a single PerlFive process with a SelectEventLoop, an AppendOnlyLog, and ServerSideRendering solves the problem faster and more reliably.

See WardCunningham, ExtremeProgramming, and WorseIsBetter.
WIKI

        # 18. OnceAndOnlyOnce (rev 1)
        [ 'OnceAndOnlyOnce', 'KentBeck', 'Eliminate duplication', <<'WIKI' ],
'''OnceAndOnlyOnce''' states that every piece of domain knowledge should have a single, unambiguous, authoritative representation in a system.

When logic is duplicated, bug fixes inevitably miss one copy. On WikiWikiWeb, RefactoringCode applies equally to prose: merge redundant pages and link to the canonical title.
WIKI

        # 19. InvertedIndex (rev 1)
        [ 'InvertedIndex', 'GerardSalton', 'Full-text inverted index design', <<'WIKI' ],
An '''InvertedIndex''' maps each normalized term to the list of documents (postings) containing that term, along with term frequency counts.

== How C2Wiki Indexes Pages ==

* Tokenizes prose and splits CamelCase WikiWords into searchable components.
* Applies lowercase folding, lightweight ASCII stemming, and stopword filtering.
* Updates postings incrementally on every edit without rebuilding the full corpus.
* Scores candidate pages using OkapiScoring (BM25) with a 3x title boost.

See also PerlFive and TextDatabases.
WIKI

        # 20. OkapiScoring (rev 1)
        [ 'OkapiScoring', 'StephenRobertson', 'Okapi BM25 ranking formula', <<'WIKI' ],
'''OkapiScoring''' (Okapi BM25) is a probabilistic ranking function used by search engines to estimate the relevance of documents to a query.

== Formula Parameters ==

* Inverse Document Frequency: `IDF(q) = log((N - df + 0.5) / (df + 0.5) + 1)`
* Term saturation parameter `k1 = 1.5` prevents keyword stuffing from dominating results.
* Length normalization parameter `b = 0.75` penalizes overly verbose pages relative to average document length (`avgdl`).

Combined with an in-memory InvertedIndex, BM25 delivers instant, high-precision search across thousands of wiki pages.
WIKI

        # 21. LongestCommonSubsequence (rev 1)
        [ 'LongestCommonSubsequence', 'EugeneMyers', 'LCS and Patience diffing', <<'WIKI' ],
'''LongestCommonSubsequence''' (LCS) finds the longest sequence of lines preserved in order between two revisions of a document.

== Making Diffs Fast and Readable ==

1. Strip identical prefix and suffix lines in linear time.
2. Identify unique anchor lines (Patience diff heuristic) and solve their Longest Increasing Subsequence to split the file into tiny sub-regions.
3. Run dynamic programming LCS only on the remaining changed blocks.

C2Wiki uses this exact engine both to display side-by-side HTML diffs and to store compact line deltas inside AppendOnlyLog.
WIKI

        # 22. AppendOnlyLog (rev 1)
        [ 'AppendOnlyLog', 'JimGray', 'Crash-safe binary revision log', <<'WIKI' ],
An '''AppendOnlyLog''' persists every mutation by appending an immutable framed record to the end of a single file rather than mutating pages in place.

== C2Wiki Binary Record Format ==

{{{
Magic  : 4 bytes  ("C2W1")
RevID  : 4 bytes  (uint32 big-endian)
Time   : 4 bytes  (uint32 UTC epoch)
CRC32  : 4 bytes  (IEEE 802.3 checksum over payload)
Length : 4 bytes  (uint32 payload byte length)
Payload: N bytes  (JSON revision metadata + full text or line delta)
}}}

On startup, replay verifies every CRC32 checksum. Any partial trailing write caused by a sudden crash is cleanly truncated at the last valid record boundary. See TextDatabases and LongestCommonSubsequence.
WIKI

        # 23. KeepAliveHttp (rev 1)
        [ 'KeepAliveHttp', 'RoyFielding', 'HTTP/1.1 persistent connections', <<'WIKI' ],
'''KeepAliveHttp''' (HTTP/1.1 persistent connections) reuses a single TCP connection across multiple sequential requests and responses.

== Benefits ==

* Eliminates repeated TCP three-way handshakes and slow-start warmups.
* Pairs naturally with a SelectEventLoop that tracks per-socket read/write buffers.
* Coalesces status line, headers, and body into a single `syswrite` call to minimize syscalls and Nagle stalls.

See SelectEventLoop and ServerSideRendering.
WIKI

        # 24. ServerSideRendering (rev 1)
        [ 'ServerSideRendering', 'TimBernersLee', 'Direct HTML delivery', <<'WIKI' ],
'''ServerSideRendering''' (SSR) delivers complete, semantic HTML directly from the server on the very first HTTP response.

Pages render immediately in any browser from Lynx to modern engines, require zero client-side JavaScript bundles, and feel instantaneous over KeepAliveHttp. Compare with CgiScripts and UseModWiki.
WIKI

        # 25. CgiScripts (rev 1)
        [ 'CgiScripts', 'RobMcCool', 'Classic CGI gateway history', <<'WIKI' ],
'''CgiScripts''' (Common Gateway Interface) launched the dynamic web in the 1990s by spawning a fresh process per HTTP request -- most famously written in PerlFive.

While simple and isolated, process-per-request fork overhead limits throughput. Moving the same clean PerlFive wiki code into a persistent SelectEventLoop keeps the Year-2000 simplicity while delivering modern microsecond response times.
WIKI

        # 26. UseModWiki (rev 1)
        [ 'UseModWiki', 'CliffordAdams', 'Classic Perl wiki lineage', <<'WIKI' ],
'''UseModWiki''' was an influential single-file PerlFive wiki engine written by Clifford Adams in 1999-2000, powering early Wikipedia before MediaWiki.

Its clean markup (`== Headings ==`, `'''bold'''`, `''italic''`, `* lists`, `----` rules), flat-file TextDatabases, and minimalist warm-paper aesthetics directly inspire C2Wiki. See also WikiWikiWeb.
WIKI

        # 27. RegularExpressions (rev 1)
        [ 'RegularExpressions', 'KenThompson', 'Pattern matching power', <<'WIKI' ],
'''RegularExpressions''' provide a concise algebra for scanning, validating, and transforming text streams.

In PerlFive, regexes power WikiMarkup translation, CamelCase WikiWord detection, HTTP request line parsing, and InvertedIndex tokenization without pulling in external parser generators.

Keep patterns legible and anchor boundaries tightly so linear-time matching is preserved.
WIKI

        # 28. ZeroDependencies (rev 1)
        [ 'ZeroDependencies', 'UnixSteward', 'Self-contained software', <<'WIKI' ],
'''ZeroDependencies''' software relies exclusively on the language runtime and core standard library -- no external package manager downloads, no native build toolchains, and no supply-chain churn.

A program with zero external dependencies runs identically on day one and ten years later. See UnixPhilosophy, TextDatabases, and YouArentGonnaNeedIt.
WIKI

        # 29. RecentChanges (rev 1)
        [ 'RecentChanges', 'WardCunningham', 'Guide to tracking edits', <<'WIKI' ],
'''RecentChanges''' is the heartbeat of every WikiWikiWeb community.

To view the live chronological revision ledger across all pages (with instant side-by-side diff links), visit the dynamic RecentChanges log in the top navigation bar (`/recent`).

Every edit recorded in AppendOnlyLog immediately appears there alongside its author, timestamp, and edit summary. See WikiNature.
WIKI

        # 30. SandBox (rev 1)
        [ 'SandBox', 'NewVisitor', 'Initial sandbox', <<'WIKI' ],
Welcome to the '''SandBox'''! Edit this page freely to try out WikiMarkup formatting.

== Formatting Cheat Sheet ==

* `'''bold text'''` becomes '''bold text'''
* `''italic text''` becomes ''italic text''
* `== Section Heading ==` creates a section header
* `----` draws a crisp horizontal rule
* CamelCase words like FrontPage link automatically, while UnwrittenPage shows a `?` create link.
WIKI

        # --- Second & third revisions across key pages so history & diffs shine! ---
        [ 'FrontPage', 'CliffordAdams', 'Add architecture notes and quick search tip', <<'WIKI' ],
Welcome to '''C2Wiki''', a Portland Pattern Repository inspired knowledge base written in zero-dependency PerlFive -- Year-2000 taste with 2030 performance.

== Start Exploring ==

* WikiWikiWeb -- the origin of editable hypertext and WikiNature
* RecentChanges -- track every edit across the repository
* ExtremeProgramming -- disciplined simplicity, UnitTesting, and PairProgramming
* DesignPatterns -- reusable vocabularies for software structure
* UnixPhilosophy -- small sharp tools, plain TextDatabases, and WorseIsBetter
* SelectEventLoop -- non-blocking KeepAliveHttp inside a single process
* InvertedIndex -- real-time OkapiScoring full-text search without external daemons
* LongestCommonSubsequence -- line diffs and compact delta storage in AppendOnlyLog

== Under the Hood ==

Every page edit appends a CRC32-verified binary record to `wiki.revlog`, updates the in-memory BM25 InvertedIndex, refreshes the CamelCase BackLinks graph, and serves crisp ServerSideRendering HTML over persistent KeepAliveHttp.

----
Visit the SandBox to experiment with WikiMarkup, CamelCase links, and revision diffs.
WIKI

        [ 'PerlFive', 'WardCunningham', 'Add wiki markup example and strict/warnings note', <<'WIKI' ],
'''PerlFive''' (Perl 5) is the Swiss Army chainsaw of Unix systems programming and early web architecture.

== Why Perl 5 Powered the Early Web ==

* Built-in RegularExpressions as first-class syntax, ideal for parsing WikiMarkup and HTTP headers.
* Native hashes and arrays make an InvertedIndex or backlink graph effortless.
* Direct POSIX syscalls (`sysopen`, `sysread`, `syswrite`, `select`, `pack`) allow serious systems engineering with ZeroDependencies.
* `use strict; use warnings;` keeps medium-to-large modular codebases clean and maintainable.

{{{
my $frame = pack("a4 N N N N a*", "C2W1", $rev_id, $ts, $crc32, $len, $payload);
syswrite($fh, $frame);
}}}

See also CgiScripts, UseModWiki, GarbageCollection, and SelectEventLoop.
WIKI

        [ 'PerlFive', 'LarryWall', 'Clarify Perl 5 classic compatibility across interpreters', <<'WIKI' ],
'''PerlFive''' (Perl 5) is the Swiss Army chainsaw of Unix systems programming and early web architecture.

== Why Perl 5 Powered the Early Web ==

* Built-in RegularExpressions as first-class syntax, ideal for parsing WikiMarkup and HTTP headers.
* Native hashes and arrays make an InvertedIndex or backlink graph effortless.
* Direct POSIX syscalls (`sysopen`, `sysread`, `syswrite`, `select`, `pack`) allow serious systems engineering with ZeroDependencies.
* `use strict; use warnings;` keeps modular codebases clean, portable, and fast across both classic `perl` and modern JIT runtimes.

{{{
my $frame = pack("a4 N N N N a*", "C2W1", $rev_id, $ts, $crc32, $len, $payload);
syswrite($fh, $frame);
}}}

== Classic Motto ==

> Easy things should be easy, and hard things should be possible.

See also CgiScripts, UseModWiki, GarbageCollection, and SelectEventLoop.
WIKI

        [ 'ExtremeProgramming', 'WardCunningham', 'Add continuous integration and small releases', <<'WIKI' ],
'''ExtremeProgramming''' (XP) turns software engineering dials all the way up to ten:

* If code review is good, review continuously via PairProgramming.
* If testing is good, write automated UnitTesting suites before production code (see TestFirstDesign).
* If design is good, refine structure daily through RefactoringCode.
* If simplicity is good, follow DoTheSimplestThingThatCouldPossiblyWork and YouArentGonnaNeedIt.
* If integration is painful, integrate and release in small, frequent increments.

XP grew alongside the Portland Pattern Repository on the original WikiWikiWeb.
WIKI

        [ 'ExtremeProgramming', 'RonJeffries', 'Link OnceAndOnlyOnce and add feedback loop note', <<'WIKI' ],
'''ExtremeProgramming''' (XP) turns software engineering dials all the way up to ten:

* If code review is good, review continuously via PairProgramming.
* If testing is good, write automated UnitTesting suites before production code (see TestFirstDesign).
* If design is good, refine structure daily through RefactoringCode and OnceAndOnlyOnce.
* If simplicity is good, follow DoTheSimplestThingThatCouldPossiblyWork and YouArentGonnaNeedIt.
* If integration is painful, integrate and release in small, frequent increments.

== Short Feedback Loops ==

Every practice in XP shortens the time between making a decision and seeing its real-world consequences. XP grew alongside the Portland Pattern Repository on the original WikiWikiWeb.
WIKI

        [ 'SelectEventLoop', 'DanKegel', 'Add C10K context and coalesced syswrite note', <<'WIKI' ],
A '''SelectEventLoop''' multiplexes dozens or hundreds of non-blocking TCP sockets inside a single process without threads or fork overhead.

== Mechanics in PerlFive ==

1. Put the listening socket and every accepted client into non-blocking mode (`blocking(0)`).
2. Build read and write bitmasks using `vec($bits, $fd, 1) = 1`.
3. Wait with `select($rout, $wout, undef, $timeout)`.
4. Drain `sysread` and single-buffer coalesced `syswrite` buffers while gracefully handling `EAGAIN` and `EINTR`.
5. Ignore `SIGPIPE` so abruptly disconnected peers never terminate the daemon.

This architecture powers KeepAliveHttp with tiny memory footprint, predictable GarbageCollection behavior, and deterministic latency.
WIKI

        [ 'SelectEventLoop', 'WStevens', 'Document idle connection sweeping', <<'WIKI' ],
A '''SelectEventLoop''' multiplexes dozens or hundreds of non-blocking TCP sockets inside a single process without threads or fork overhead.

== Mechanics in PerlFive ==

1. Put the listening socket and every accepted client into non-blocking mode (`blocking(0)`).
2. Build read and write bitmasks using `vec($bits, $fd, 1) = 1`.
3. Wait with `select($rout, $wout, undef, $timeout)`.
4. Drain `sysread` and single-buffer coalesced `syswrite` buffers while gracefully handling `EAGAIN` and `EINTR`.
5. Ignore `SIGPIPE` so abruptly disconnected peers never terminate the daemon.
6. Periodically sweep idle KeepAliveHttp connections so file descriptors stay bounded.

This architecture powers KeepAliveHttp with tiny memory footprint, predictable GarbageCollection behavior, and deterministic latency.
WIKI

        [ 'WikiWikiWeb', 'CliffordAdams', 'Note revision diffs and backlink discovery', <<'WIKI' ],
The '''WikiWikiWeb''' was created by WardCunningham in 1995 as an addendum to the Portland Pattern Repository. Named after the ''Wiki Wiki'' shuttle bus at Honolulu International Airport, it introduced instant collaborative editing through plain web browsers.

== Core Ideas ==

* Any reader can become an editor with a single click.
* Page titles are written as CamelCase words (called ''WikiWords''), automatically forming hyperlinks.
* Uncreated pages appear with a subtle question mark (such as WikiEngines or SmallTalk) inviting contribution.
* Every page tracks its BackLinks so knowledge forms a two-way associative web.
* Line-by-line diffs (LongestCommonSubsequence) make every change transparent and reversible.

See also WikiNature, UseModWiki, and CgiScripts.
WIKI

        [ 'WikiNature', 'MartinFowler', 'Add note on gentle stewardship', <<'WIKI' ],
'''WikiNature''' describes the emergent social and technical properties of an open, editable hypertext space.

When friction to edit drops near zero, communities self-organize around shared vocabulary:

* ''ThreadMode'' discussions gradually condense into ''DocumentMode'' essays via RefactoringCode habits applied to prose.
* Pages evolve incrementally rather than waiting for committees.
* RecentChanges acts as the village square where stewards spot vandalism and nurture new ideas.
* Trust precedes control: soft security works because recovery via AppendOnlyLog history is effortless.

Related: WikiWikiWeb, WardCunningham, OnceAndOnlyOnce.
WIKI

        [ 'WardCunningham', 'MartinFowler', 'Mention RefactoringCode and technical debt metaphor', <<'WIKI' ],
'''WardCunningham''' invented the WikiWikiWeb in PerlFive and co-pioneered CRC cards, DesignPatterns, technical debt, and ExtremeProgramming.

He famously asked: ''What is the simplest thing that could possibly work?'' -- a principle captured in DoTheSimplestThingThatCouldPossiblyWork.

His original wiki script stored pages in simple TextDatabases (DBM files) and proved that small, legible code can outlast far heavier systems. See also RefactoringCode.
WIKI

        [ 'DesignPatterns', 'WardCunningham', 'Add warning against over-engineering', <<'WIKI' ],
'''DesignPatterns''' give programmers a shared vocabulary for recurring architectural solutions, inspired by Christopher Alexander's architectural patterns.

== Classic Structural & Behavioral Patterns ==

* ''Reactor'' -- demultiplexing sockets via SelectEventLoop.
* ''Command / Event Log'' -- persisting state transitions in an AppendOnlyLog.
* ''Strategy'' -- swapping scoring heuristics in an InvertedIndex such as OkapiScoring.
* ''Composite'' -- representing nested WikiMarkup document blocks.

Patterns are discovered in real working systems, never invented in a vacuum. Balance them with YouArentGonnaNeedIt, WorseIsBetter, and RefactoringCode.
WIKI

        [ 'UnixPhilosophy', 'RobPike', 'Add rule of simplicity and clarity', <<'WIKI' ],
The '''UnixPhilosophy''' favors small, composable programs that do one thing well and communicate via simple byte streams or plain TextDatabases.

> Write programs that do one thing and do it well. Write programs to work together. Write programs to handle text streams, because that is a universal interface.

== Relevance in Modern Web Servers ==

* Store durable state in inspectable files like AppendOnlyLog rather than opaque daemons.
* Prefer ZeroDependencies so deployments work a decade later without package rot.
* Pair with ServerSideRendering for sub-millisecond HTML responses.
* Fancy algorithms are slow when `n` is small, and `n` is usually small -- measure first.

See also WorseIsBetter and PerlFive.
WIKI

        [ 'TextDatabases', 'CliffordAdams', 'Note delta compression in revlog', <<'WIKI' ],
'''TextDatabases''' trade complex relational query planners for transparency, portability, and operational simplicity.

Early wikis like UseModWiki stored each page as a flat file on disk. Modern single-binary tools often blend the readability of JSON payloads with binary framing and line-delta patches in an AppendOnlyLog.

== Advantages ==

* Trivial backups with `cp`, `tar`, or `rsync`.
* Zero external database server to configure or monitor.
* Fast startup replay directly into an in-memory InvertedIndex.
* Compact delta storage powered by LongestCommonSubsequence.

Compare with AppendOnlyLog and ZeroDependencies.
WIKI

        [ 'GarbageCollection', 'LarryWall', 'Clarify Perl 5 reference counting cycles', <<'WIKI' ],
'''GarbageCollection''' automates memory reclamation so programmers can focus on domain logic instead of manual `free()` calls.

== Classic Strategies ==

* ''Reference Counting'' (used by PerlFive) -- deterministic destruction as soon as reference count drops to zero; avoid accidental circular references in connection tables.
* ''Tracing Mark-and-Sweep'' -- handles cycles naturally at the cost of periodic collection pauses.
* ''Generational Copying'' -- exploits the infant mortality hypothesis for short-lived allocations.

In a long-running SelectEventLoop, predictable memory bounds matter as much as peak throughput.
WIKI

        [ 'WorseIsBetter', 'JamieZawinski', 'Note iterative evolution advantage', <<'WIKI' ],
'''WorseIsBetter''' (coined by Richard Gabriel) observes that simpler implementations often spread faster and evolve further than "The Right Thing."

== The Four Traits ==

* ''Simplicity'' of implementation beats simplicity of interface.
* ''Correctness'' is important, yet slightly less sacred than simplicity.
* ''Consistency'' can be traded away to avoid bloated edge-case machinery.
* ''Completeness'' yields to shipping something useful today, then refining via RefactoringCode.

Unix, C, PerlFive, and the WikiWikiWeb all succeeded by embracing this pragmatism. See also UnixPhilosophy and DoTheSimplestThingThatCouldPossiblyWork.
WIKI

        [ 'RefactoringCode', 'KentBeck', 'Add two-hats metaphor', <<'WIKI' ],
'''RefactoringCode''' is the disciplined practice of restructuring existing software without altering its external behavior.

== The Two Hats ==

When working on a codebase, wear only one hat at a time: either add new behavior, or refactor existing structure -- never mix both in one tangled step.

== Prerequisites ==

* A fast, trustworthy UnitTesting safety net.
* Small, atomic commits checked with a crisp LongestCommonSubsequence diff.
* Relentless pursuit of OnceAndOnlyOnce so duplication never rots into divergence.

Closely linked to ExtremeProgramming and DesignPatterns.
WIKI

        [ 'UnitTesting', 'WardCunningham', 'Add deterministic temp dir note', <<'WIKI' ],
'''UnitTesting''' verifies individual modules in isolation so developers can refactor fearlessly.

In C2Wiki itself, running `--self-test` executes inside a clean temporary directory and verifies:

* LongestCommonSubsequence diff hunks and delta round-trip reconstruction
* AppendOnlyLog CRC32 verification and crash-safe tail replay
* OkapiScoring BM25 ranking and WikiWord BackLinks
* Live KeepAliveHttp routing across every HTML and JSON endpoint

See ExtremeProgramming and RefactoringCode.
WIKI

        [ 'DoTheSimplestThingThatCouldPossiblyWork', 'KentBeck', 'Clarify simplicity means clean design', <<'WIKI' ],
'''DoTheSimplestThingThatCouldPossiblyWork''' (DTSTTCPW) is a question, not an excuse for sloppiness.

Before reaching for a heavyweight framework or distributed cluster, ask whether a single PerlFive process with a SelectEventLoop, an AppendOnlyLog, and ServerSideRendering solves the problem faster and more reliably.

Once it works and UnitTesting passes, apply RefactoringCode to keep it crystal clear. See WardCunningham, ExtremeProgramming, and WorseIsBetter.
WIKI

        [ 'InvertedIndex', 'StephenRobertson', 'Add snippet extraction and backlinks note', <<'WIKI' ],
An '''InvertedIndex''' maps each normalized term to the list of documents (postings) containing that term, along with term frequency counts.

== How C2Wiki Indexes Pages ==

* Tokenizes prose and splits CamelCase WikiWords into searchable components.
* Applies lowercase folding, lightweight ASCII stemming, and stopword filtering.
* Updates postings and the BackLinks graph incrementally on every edit without rebuilding the full corpus.
* Scores candidate pages using OkapiScoring (BM25) with a 3.0x title boost and extracts highlighted context snippets.

See also PerlFive and TextDatabases.
WIKI

        [ 'OkapiScoring', 'GerardSalton', 'Add title boost explanation', <<'WIKI' ],
'''OkapiScoring''' (Okapi BM25) is a probabilistic ranking function used by search engines to estimate the relevance of documents to a query.

== Formula Parameters ==

* Inverse Document Frequency: `IDF(q) = log((N - df + 0.5) / (df + 0.5) + 1)`
* Term saturation parameter `k1 = 1.5` prevents keyword stuffing from dominating results.
* Length normalization parameter `b = 0.75` penalizes overly verbose pages relative to average document length (`avgdl`).
* Field weighting applies a `3.0x` boost when query terms match the page's CamelCase title.

Combined with an in-memory InvertedIndex, BM25 delivers instant, high-precision search across thousands of wiki pages.
WIKI

        [ 'LongestCommonSubsequence', 'BramCohen', 'Explain Patience anchor intuition', <<'WIKI' ],
'''LongestCommonSubsequence''' (LCS) finds the longest sequence of lines preserved in order between two revisions of a document.

== Making Diffs Fast and Readable ==

1. Strip identical prefix and suffix lines in linear time.
2. Identify unique anchor lines (Patience diff heuristic) and solve their Longest Increasing Subsequence to align headings and function boundaries naturally.
3. Run dynamic programming LCS only on the remaining changed blocks.

C2Wiki uses this exact engine both to display side-by-side HTML diffs and to store compact line deltas inside AppendOnlyLog.
WIKI

        [ 'AppendOnlyLog', 'WardCunningham', 'Note periodic full checkpoints', <<'WIKI' ],
An '''AppendOnlyLog''' persists every mutation by appending an immutable framed record to the end of a single file rather than mutating pages in place.

== C2Wiki Binary Record Format ==

{{{
Magic  : 4 bytes  ("C2W1")
RevID  : 4 bytes  (uint32 big-endian)
Time   : 4 bytes  (uint32 UTC epoch)
CRC32  : 4 bytes  (IEEE 802.3 checksum over payload)
Length : 4 bytes  (uint32 payload byte length)
Payload: N bytes  (JSON revision metadata + full text or line delta)
}}}

Every 10th revision of a page writes a full checkpoint so reconstruction remains fast and bounded. On startup, replay verifies every CRC32 checksum and cleanly truncates any partial trailing write at the last valid record boundary. See TextDatabases and LongestCommonSubsequence.
WIKI

        [ 'KeepAliveHttp', 'WStevens', 'Add HTTP/1.0 fallback note', <<'WIKI' ],
'''KeepAliveHttp''' (HTTP/1.1 persistent connections) reuses a single TCP connection across multiple sequential requests and responses.

== Benefits ==

* Eliminates repeated TCP three-way handshakes and slow-start warmups.
* Pairs naturally with a SelectEventLoop that tracks per-socket read/write buffers.
* Coalesces status line, headers, and body into a single `syswrite` call to minimize syscalls and Nagle stalls.
* Gracefully honors `Connection: close` and HTTP/1.0 semantics when legacy clients connect.

See SelectEventLoop and ServerSideRendering.
WIKI

        [ 'RegularExpressions', 'LarryWall', 'Note safe HTML escaping order', <<'WIKI' ],
'''RegularExpressions''' provide a concise algebra for scanning, validating, and transforming text streams.

In PerlFive, regexes power WikiMarkup translation, CamelCase WikiWord detection, HTTP request line parsing, and InvertedIndex tokenization without pulling in external parser generators.

In a wiki renderer, always HTML-escape untrusted user input ''before'' expanding bold, italic, and WikiWord patterns so cross-site scripting stays impossible.
WIKI

        [ 'ZeroDependencies', 'WardCunningham', 'Note dual perl and perlrs runtime portability', <<'WIKI' ],
'''ZeroDependencies''' software relies exclusively on the language runtime and core standard library -- no external package manager downloads, no native build toolchains, and no supply-chain churn.

C2Wiki runs unmodified on standard PerlFive and modern Rust-powered Perl interpreters alike, proving that disciplined minimal engineering ages gracefully. See UnixPhilosophy, TextDatabases, and YouArentGonnaNeedIt.
WIKI

        [ 'SandBox', 'CuriousReader', 'Added sample code block', <<'WIKI' ],
Welcome to the '''SandBox'''! Edit this page freely to try out WikiMarkup formatting.

== Formatting Cheat Sheet ==

* `'''bold text'''` becomes '''bold text'''
* `''italic text''` becomes ''italic text''
* `== Section Heading ==` creates a section header
* `----` draws a crisp horizontal rule
* CamelCase words like FrontPage link automatically, while UnwrittenPage shows a `?` create link.

== Sample Code Block ==

{{{
# Pure Perl 5 -- still crisp after twenty-five years
my @pages = qw(FrontPage PerlFive ExtremeProgramming);
print join(" -> ", @pages), "\n";
}}}
WIKI
    );

    for my $ev (@seed_events) {
        my ($title, $author, $summary, $body) = @$ev;
        $self->save_page(
            title   => $title,
            author  => $author,
            summary => $summary,
            body    => $body,
            ts      => $base_ts + ($i * $step),
        );
        $i++;
    }
}

1;
