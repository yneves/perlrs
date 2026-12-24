package BugMill::Query;

use strict;
use warnings;
use Time::HiRes qw(time);
use BugMill::DB;

my %FIELD_ALIAS = (
    status    => 'status',
    st        => 'status',
    priority  => 'priority',
    prio      => 'priority',
    severity  => 'severity',
    sev       => 'severity',
    component => 'component',
    comp      => 'component',
    assignee  => 'assignee',
    owner     => 'assignee',
    milestone => 'milestone',
    ms        => 'milestone',
    tag       => 'tag',
    tags      => 'tag',
    id        => 'id',
    is        => 'is',
    sort      => 'sort',
);

my %VALID_SORT = (
    id        => 1,
    priority  => 1,
    prio      => 1,
    severity  => 1,
    sev       => 1,
    updated   => 1,
    created   => 1,
    component => 1,
    status    => 1,
);

my %COMP_LC_MAP = map { lc($_) => $_ } BugMill::DB::components();

sub _is_ws {
    my ($ch) = @_;
    return ($ch eq ' ' || $ch eq "\t" || $ch eq "\n" || $ch eq "\r") ? 1 : 0;
}

# Tokenize Query DSL supporting quoted phrases, negation, and field:v1,v2 clauses
sub parse {
    my ($raw) = @_;
    $raw = '' unless defined $raw;

    my @tokens;
    my $len = length($raw);
    my $i   = 0;

    while ($i < $len) {
        # Skip whitespace without per-char regex
        while ($i < $len) {
            my $c = substr($raw, $i, 1);
            last unless ($c eq ' ' || $c eq "\t" || $c eq "\n" || $c eq "\r");
            $i++;
        }
        last if $i >= $len;

        my $neg = 0;
        my $c0  = substr($raw, $i, 1);
        if ($c0 eq '-' && $i + 1 < $len) {
            my $c1 = substr($raw, $i + 1, 1);
            if ($c1 ne ' ' && $c1 ne "\t" && $c1 ne "\n" && $c1 ne "\r") {
                $neg = 1;
                $i++;
                $c0 = $c1;
            }
        }

        if ($c0 eq '"') {
            $i++;
            my $qend = index($raw, '"', $i);
            my $phrase;
            if ($qend >= 0) {
                $phrase = substr($raw, $i, $qend - $i);
                $i = $qend + 1;
            } else {
                $phrase = substr($raw, $i);
                $i = $len;
            }
            push @tokens, { neg => $neg, quoted => 1, text => $phrase } if length($phrase);
        } else {
            my $start = $i;
            while ($i < $len) {
                my $c = substr($raw, $i, 1);
                last if ($c eq ' ' || $c eq "\t" || $c eq "\n" || $c eq "\r");
                if ($c eq '"') {
                    # Allow field:"quoted value"
                    my $qend = index($raw, '"', $i + 1);
                    $i = ($qend >= 0) ? ($qend + 1) : $len;
                } else {
                    $i++;
                }
            }
            my $tok = substr($raw, $start, $i - $start);
            push @tokens, { neg => $neg, quoted => 0, text => $tok } if length($tok);
        }
    }

    my $ast = {
        raw      => $raw,
        pos      => [],
        neg      => [],
        phrases  => [],
        nphrases => [],
        words    => [],
        nwords   => [],
        sort     => undef,
        sort_dir => 'asc',
    };

    for my $t (@tokens) {
        my $neg  = $t->{neg};
        my $text = $t->{text};

        if (!$t->{quoted} && $text =~ /^([A-Za-z_]+):(.+)$/) {
            my ($f_raw, $val_raw) = (lc($1), $2);
            $val_raw =~ s/^"//;
            $val_raw =~ s/"$//;
            my $field = $FIELD_ALIAS{$f_raw};
            if ($field) {
                if ($field eq 'sort') {
                    my $dir = 'asc';
                    my $skey = lc($val_raw);
                    if ($skey =~ s/^-//) {
                        $dir = 'desc';
                    } elsif ($skey =~ s/^\+//) {
                        $dir = 'asc';
                    }
                    if ($VALID_SORT{$skey}) {
                        $skey = 'priority' if $skey eq 'prio';
                        $skey = 'severity' if $skey eq 'sev';
                        $ast->{sort}     = $skey;
                        $ast->{sort_dir} = $dir;
                    }
                    next;
                }
                my @vals = grep { length($_) } split /,/, $val_raw;
                next unless @vals;
                my $clause = { field => $field, values => \@vals };
                if ($neg) {
                    push @{ $ast->{neg} }, $clause;
                } else {
                    push @{ $ast->{pos} }, $clause;
                }
                next;
            }
        }

        if ($t->{quoted}) {
            if ($neg) {
                push @{ $ast->{nphrases} }, lc($text);
            } else {
                push @{ $ast->{phrases} }, lc($text);
            }
        } else {
            my $w = lc($text);
            if ($neg) {
                push @{ $ast->{nwords} }, $w;
            } else {
                push @{ $ast->{words} }, $w;
            }
        }
    }

    return $ast;
}

sub _normalize_clause_values {
    my ($field, $vals) = @_;
    my @out;
    if ($field eq 'status') {
        for my $v (@$vals) { push @out, uc($v); }
    } elsif ($field eq 'priority') {
        for my $v (@$vals) { push @out, uc($v); }
    } elsif ($field eq 'severity') {
        for my $v (@$vals) { push @out, lc($v); }
    } elsif ($field eq 'component') {
        # Case-insensitive match against canonical component names
        for my $v (@$vals) {
            my $lv = lc($v);
            push @out, exists $COMP_LC_MAP{$lv} ? $COMP_LC_MAP{$lv} : $v;
        }
    } elsif ($field eq 'is') {
        for my $v (@$vals) { push @out, lc($v); }
    } else {
        for my $v (@$vals) { push @out, lc($v); }
    }
    return \@out;
}

sub _resolve_clause_set {
    my ($db, $clause) = @_;
    my $field = $clause->{field};
    my $vals  = _normalize_clause_values($field, $clause->{values});
    my $idx   = $db->{idx};

    if ($field eq 'is') {
        my %union;
        for my $v (@$vals) {
            my @sts = ($v eq 'open')
                ? ('NEW', 'ASSIGNED', 'REOPENED')
                : ($v eq 'closed')
                    ? ('RESOLVED', 'VERIFIED', 'CLOSED')
                    : ();
            for my $st (@sts) {
                my $s = $idx->{status}{$st};
                if ($s) {
                    $union{$_} = 1 for keys %$s;
                }
            }
        }
        return \%union;
    }

    if ($field eq 'id') {
        my %union;
        for my $v (@$vals) {
            if ($v =~ /^(\d+)\.\.(\d+)$/) {
                my ($a, $b) = (int($1), int($2));
                ($a, $b) = ($b, $a) if $a > $b;
                for my $id ($a .. $b) {
                    $union{$id} = 1 if exists $db->{bugs}{$id};
                }
            } elsif ($v =~ /^\d+$/) {
                my $id = int($v);
                $union{$id} = 1 if exists $db->{bugs}{$id};
            }
        }
        return \%union;
    }

    # Single value fast path: return direct reference to secondary index posting hash!
    if (scalar(@$vals) == 1) {
        return $idx->{$field}{ $vals->[0] } || {};
    }

    # Multi-value OR clause: union posting sets
    my %union;
    for my $v (@$vals) {
        my $s = $idx->{$field}{$v};
        if ($s) {
            $union{$_} = 1 for keys %$s;
        }
    }
    return \%union;
}

sub _extract_word_tokens {
    my ($text) = @_;
    my @toks;
    my %seen;
    while ($text =~ /([a-z0-9_]{2,})/g) {
        push @toks, $1 unless $seen{$1}++;
    }
    return @toks;
}

sub execute {
    my ($db, $query_str, $opts) = @_;
    $opts ||= {};
    my $t0 = time();

    my $ast = parse($query_str);
    my $idx = $db->{idx};

    # 1. Build positive posting sets from secondary indexes + inverted keyword index
    my @posting_steps;
    for my $clause (@{ $ast->{pos} }) {
        my $set = _resolve_clause_set($db, $clause);
        my $label = $clause->{field} . ':' . join(',', @{ $clause->{values} });
        push @posting_steps, {
            clause      => $label,
            cardinality => scalar(keys %$set),
            set         => $set,
        };
    }

    for my $w (@{ $ast->{words} }) {
        for my $tok (_extract_word_tokens($w)) {
            my $set = $idx->{word}{$tok} || {};
            push @posting_steps, {
                clause      => "word:$tok",
                cardinality => scalar(keys %$set),
                set         => $set,
            };
        }
    }

    for my $ph (@{ $ast->{phrases} }) {
        for my $tok (_extract_word_tokens($ph)) {
            my $set = $idx->{word}{$tok} || {};
            push @posting_steps, {
                clause      => "phrase_tok:$tok",
                cardinality => scalar(keys %$set),
                set         => $set,
            };
        }
    }

    # 2. Cost-ordered index intersection: smallest posting set FIRST!
    @posting_steps = sort {
        $a->{cardinality} <=> $b->{cardinality} || $a->{clause} cmp $b->{clause}
    } @posting_steps;

    my @plan_summary = map {
        { clause => $_->{clause}, cardinality => $_->{cardinality} }
    } @posting_steps;

    my @candidate_ids;
    my $candidates_scanned = 0;

    if (@posting_steps) {
        if ($posting_steps[0]{cardinality} == 0) {
            @candidate_ids = ();
        } else {
            my $first = $posting_steps[0]{set};
            @candidate_ids = keys %$first;
            $candidates_scanned = scalar(@candidate_ids);

            for (my $s = 1; $s < scalar(@posting_steps); $s++) {
                my $next_set = $posting_steps[$s]{set};
                @candidate_ids = grep { exists $next_set->{$_} } @candidate_ids;
                last unless @candidate_ids;
            }
        }
    } else {
        @candidate_ids = keys %{ $db->{bugs} };
        $candidates_scanned = scalar(@candidate_ids);
    }

    # 3. Apply negated indexed clauses via O(1) index lookup
    if (@candidate_ids && @{ $ast->{neg} }) {
        for my $clause (@{ $ast->{neg} }) {
            my $excl = _resolve_clause_set($db, $clause);
            next unless scalar(keys %$excl);
            @candidate_ids = grep { !exists $excl->{$_} } @candidate_ids;
            last unless @candidate_ids;
        }
    }

    # 4. Exact phrase / negative text post-filtering (only over tiny intersected set)
    my $need_text_check = (
        @{ $ast->{phrases} } || @{ $ast->{nphrases} } || @{ $ast->{nwords} }
    ) ? 1 : 0;

    my @matched;
    my $bugs_map = $db->{bugs};
    if ($need_text_check) {
        CAND: for my $id (@candidate_ids) {
            my $b = $bugs_map->{$id};
            my $hay = lc($b->{title} . ' ' . join(' ', @{ $b->{tags} || [] }));
            for my $ph (@{ $ast->{phrases} }) {
                next CAND if index($hay, $ph) < 0;
            }
            for my $nph (@{ $ast->{nphrases} }) {
                next CAND if index($hay, $nph) >= 0;
            }
            for my $nw (@{ $ast->{nwords} }) {
                next CAND if index($hay, $nw) >= 0;
            }
            push @matched, $b;
        }
    } else {
        @matched = map { $bugs_map->{$_} } @candidate_ids;
    }

    # 5. Compute live facets over matched set
    my %facets = (
        status    => { map { $_ => 0 } BugMill::DB::statuses() },
        priority  => { map { $_ => 0 } BugMill::DB::priorities() },
        severity  => { map { $_ => 0 } BugMill::DB::severities() },
        component => { map { $_ => 0 } BugMill::DB::components() },
    );
    for my $b (@matched) {
        $facets{status}{ $b->{status} }++;
        $facets{priority}{ $b->{priority} }++;
        $facets{severity}{ $b->{severity} }++;
        $facets{component}{ $b->{component} }++;
    }

    # 6. Deterministic multi-key sorting
    my $sort_key = defined $opts->{sort} && length($opts->{sort}) ? lc($opts->{sort}) : ($ast->{sort} || 'priority');
    my $sort_dir = $ast->{sort_dir} || 'asc';
    if ($sort_key =~ s/^-//) {
        $sort_dir = 'desc';
    }
    $sort_key = 'priority' if $sort_key eq 'prio';
    $sort_key = 'severity' if $sort_key eq 'sev';
    $sort_key = 'priority' unless $VALID_SORT{$sort_key};

    my $dir_mul = ($sort_dir eq 'desc') ? -1 : 1;

    if ($sort_key eq 'id') {
        @matched = sort { ($dir_mul * ($a->{id} <=> $b->{id})) } @matched;
    } elsif ($sort_key eq 'priority') {
        @matched = sort {
            ($dir_mul * ($a->{priority_code} <=> $b->{priority_code}))
            || ($a->{severity_code} <=> $b->{severity_code})
            || ($a->{id} <=> $b->{id})
        } @matched;
    } elsif ($sort_key eq 'severity') {
        @matched = sort {
            ($dir_mul * ($a->{severity_code} <=> $b->{severity_code}))
            || ($a->{priority_code} <=> $b->{priority_code})
            || ($a->{id} <=> $b->{id})
        } @matched;
    } elsif ($sort_key eq 'updated') {
        @matched = sort {
            ($dir_mul * ($b->{updated_ts} <=> $a->{updated_ts}))
            || ($a->{id} <=> $b->{id})
        } @matched;
    } elsif ($sort_key eq 'created') {
        @matched = sort {
            ($dir_mul * ($b->{created_ts} <=> $a->{created_ts}))
            || ($a->{id} <=> $b->{id})
        } @matched;
    } elsif ($sort_key eq 'component') {
        @matched = sort {
            ($dir_mul * ($a->{component} cmp $b->{component}))
            || ($a->{priority_code} <=> $b->{priority_code})
            || ($a->{id} <=> $b->{id})
        } @matched;
    } elsif ($sort_key eq 'status') {
        @matched = sort {
            ($dir_mul * ($a->{status_code} <=> $b->{status_code}))
            || ($a->{priority_code} <=> $b->{priority_code})
            || ($a->{id} <=> $b->{id})
        } @matched;
    }

    my $total = scalar(@matched);
    my $offset = (defined $opts->{offset} && $opts->{offset} =~ /^\d+$/) ? int($opts->{offset}) : 0;
    my $limit  = (defined $opts->{limit}  && $opts->{limit}  =~ /^\d+$/) ? int($opts->{limit})  : 0;

    my $slice = \@matched;
    if ($offset > 0 || ($limit > 0 && $total > $limit)) {
        my $end = $limit > 0 ? $offset + $limit - 1 : $total - 1;
        $end = $total - 1 if $end >= $total;
        if ($offset >= $total) {
            $slice = [];
        } else {
            $slice = [ @matched[$offset .. $end] ];
        }
    }

    my $elapsed_us = int((time() - $t0) * 1_000_000);
    $elapsed_us = 0 if $elapsed_us < 0;

    return {
        query              => $ast->{raw},
        sort               => $sort_key,
        sort_dir           => $sort_dir,
        total              => $total,
        returned           => scalar(@$slice),
        offset             => $offset,
        limit              => $limit,
        elapsed_us         => $elapsed_us,
        candidates_scanned => $candidates_scanned,
        plan               => \@plan_summary,
        facets             => \%facets,
        bugs               => $slice,
    };
}

1;
