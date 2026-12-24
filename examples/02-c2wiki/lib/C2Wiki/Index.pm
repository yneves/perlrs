package C2Wiki::Index;

use strict;
use warnings;

# Real-time zero-dependency Okapi BM25 full-text inverted index + WikiWord backlink graph.

my $BM25_K1     = 1.5;
my $BM25_B      = 0.75;
my $TITLE_BOOST = 3.0;

my %STOPWORDS = map { $_ => 1 } qw(
    a an and are as at be been being but by can could did do does doing
    for from had has have having he her here hers him his how i if in into
    is it its itself just me more most my no nor not of off on once only
    or other our out over own same she should so some such than that the
    their them then there these they this those through to too under until
    up very was we were what when where which while who whom why will with
    would you your
);

sub new {
    my ($class) = @_;
    my $self = {
        docs      => {},    # title => { title, body, len, body_tf, title_tf }
        postings  => {},    # term  => { title => { body => N, title => N } }
        outlinks  => {},    # from_title => { to_title => 1 }
        backlinks => {},    # to_title   => { from_title => 1 }
        total_len => 0,
        doc_count => 0,
    };
    return bless $self, $class;
}

sub stem_token {
    my ($w) = @_;
    return $w if length($w) <= 3;
    if    (length($w) > 5 && $w =~ /ations$/) { $w =~ s/ations$/ate/; }
    elsif (length($w) > 5 && $w =~ /ation$/)  { $w =~ s/ation$/ate/; }
    elsif (length($w) > 5 && $w =~ /ings$/)   { $w =~ s/ings$//; }
    elsif (length($w) > 4 && $w =~ /ing$/)    { $w =~ s/ing$//; }
    elsif (length($w) > 4 && $w =~ /ies$/)    { $w =~ s/ies$/y/; }
    elsif (length($w) > 4 && $w =~ /ied$/)    { $w =~ s/ied$/y/; }
    elsif (length($w) > 4 && $w =~ /ers$/)    { $w =~ s/ers$/er/; }
    elsif (length($w) > 4 && $w =~ /ed$/)     { $w =~ s/ed$//; }
    elsif (length($w) > 4 && $w =~ /es$/)     { $w =~ s/es$//; }
    elsif (length($w) > 3 && $w =~ /s$/ && $w !~ /ss$/) { $w =~ s/s$//; }
    elsif (length($w) > 5 && $w =~ /ly$/)     { $w =~ s/ly$//; }
    return $w;
}

sub tokenize {
    my ($text) = @_;
    return () unless defined $text && length($text) > 0;
    my @tokens;

    while ($text =~ /([A-Za-z][A-Za-z0-9_]*|[0-9]+[A-Za-z]+[A-Za-z0-9]*)/g) {
        my $raw = $1;
        my $lc = lc($raw);
        if (length($lc) >= 2 && !$STOPWORDS{$lc}) {
            push @tokens, stem_token($lc);
        }

        # Also split CamelCase WikiWords into sub-terms so "extreme programming"
        # matches "ExtremeProgramming" naturally.
        if ($raw =~ /[a-z][A-Z]/) {
            my $split = $raw;
            $split =~ s/([a-z0-9])([A-Z])/$1 $2/g;
            $split =~ s/([A-Z]+)([A-Z][a-z])/$1 $2/g;
            for my $part (split /[\s_]+/, $split) {
                my $p = lc($part);
                next if length($p) < 2 || $STOPWORDS{$p};
                my $st = stem_token($p);
                push @tokens, $st if $st ne stem_token($lc);
            }
        }
    }
    return @tokens;
}

sub extract_wikiwords {
    my ($text) = @_;
    return () unless defined $text && length($text) > 0;

    # Strip fenced code blocks and URLs before scanning WikiWords
    my $clean = $text;
    $clean =~ s/\{\{\{.*?\}\}\}/ /gs;
    $clean =~ s{\bhttps?://\S+}{ }g;

    my %seen;
    my @words;
    for my $line (split /\n/, $clean) {
        next if $line =~ /^  +/;    # skip indented code lines
        while ($line =~ /(?<![A-Za-z0-9_\/])([A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*)(?![A-Za-z0-9_])/g) {
            my $w = $1;
            if (!$seen{$w}++) {
                push @words, $w;
            }
        }
    }
    return @words;
}

sub remove_page {
    my ($self, $title) = @_;
    my $doc = delete $self->{docs}{$title};
    if ($doc) {
        $self->{total_len} -= $doc->{len};
        $self->{doc_count}--;

        my %terms;
        $terms{$_} = 1 for keys %{ $doc->{body_tf} };
        $terms{$_} = 1 for keys %{ $doc->{title_tf} };
        for my $term (keys %terms) {
            my $plist = $self->{postings}{$term};
            next unless $plist;
            delete $plist->{$title};
            delete $self->{postings}{$term} unless %$plist;
        }
    }

    my $old_links = delete $self->{outlinks}{$title};
    if ($old_links) {
        for my $target (keys %$old_links) {
            if ($self->{backlinks}{$target}) {
                delete $self->{backlinks}{$target}{$title};
                delete $self->{backlinks}{$target} unless %{ $self->{backlinks}{$target} };
            }
        }
    }
}

sub index_page {
    my ($self, $title, $body) = @_;
    $body = '' unless defined $body;

    $self->remove_page($title) if exists $self->{docs}{$title};

    my @body_tokens  = tokenize($body);
    my @title_tokens = tokenize($title);

    my (%body_tf, %title_tf);
    $body_tf{$_}++  for @body_tokens;
    $title_tf{$_}++ for @title_tokens;

    my $dl = scalar(@body_tokens);
    my $flat = _flatten_body($body);
    $self->{docs}{$title} = {
        title    => $title,
        body     => $body,
        flat     => $flat,
        lc_flat  => lc($flat),
        len      => $dl,
        body_tf  => \%body_tf,
        title_tf => \%title_tf,
    };
    $self->{total_len} += $dl;
    $self->{doc_count}++;

    my %all_terms;
    $all_terms{$_} = 1 for keys %body_tf;
    $all_terms{$_} = 1 for keys %title_tf;

    for my $term (keys %all_terms) {
        $self->{postings}{$term}{$title} = {
            body  => $body_tf{$term}  || 0,
            title => $title_tf{$term} || 0,
        };
    }

    my @links = extract_wikiwords($body);
    my %out;
    for my $target (@links) {
        next if $target eq $title;
        $out{$target} = 1;
        $self->{backlinks}{$target}{$title} = 1;
    }
    $self->{outlinks}{$title} = \%out;
}

sub backlinks {
    my ($self, $title) = @_;
    my $bl = $self->{backlinks}{$title};
    return [] unless $bl;
    my @sorted = sort keys %$bl;
    return \@sorted;
}

sub outlinks {
    my ($self, $title) = @_;
    my $ol = $self->{outlinks}{$title};
    return [] unless $ol;
    my @sorted = sort keys %$ol;
    return \@sorted;
}

sub term_count {
    my ($self) = @_;
    return scalar(keys %{ $self->{postings} });
}

sub doc_count {
    my ($self) = @_;
    return $self->{doc_count};
}

sub avgdl {
    my ($self) = @_;
    return $self->{doc_count} > 0 ? ($self->{total_len} / $self->{doc_count}) : 1.0;
}

sub search {
    my ($self, $query, $limit) = @_;
    $limit = 25 unless defined $limit && $limit > 0;
    return [] unless defined $query && length($query) > 0;

    my @raw_words = ($query =~ /([A-Za-z0-9_]+)/g);
    my @q_terms = tokenize($query);
    return [] unless @q_terms;

    my %unique_terms;
    my @terms;
    for my $t (@q_terms) {
        if (!$unique_terms{$t}++) {
            push @terms, $t;
        }
    }

    my $N = $self->{doc_count};
    return [] if $N == 0;
    my $avgdl = $self->avgdl();
    $avgdl = 1.0 if $avgdl <= 0;

    my %scores;
    my %matched;

    for my $term (@terms) {
        my $plist = $self->{postings}{$term};
        next unless $plist;
        my $df  = scalar(keys %$plist);
        my $idf = log(($N - $df + 0.5) / ($df + 0.5) + 1.0);

        for my $title (keys %$plist) {
            my $entry = $plist->{$title};
            my $doc   = $self->{docs}{$title};
            my $dl    = $doc->{len} || 1;
            my $score = 0.0;

            if ($entry->{body} > 0) {
                my $tf = $entry->{body};
                my $denom = $tf + $BM25_K1 * (1.0 - $BM25_B + $BM25_B * ($dl / $avgdl));
                $score += $idf * (($tf * ($BM25_K1 + 1.0)) / $denom);
            }
            if ($entry->{title} > 0) {
                my $ttf = $entry->{title};
                $score += $TITLE_BOOST * $idf * (($ttf * ($BM25_K1 + 1.0)) / ($ttf + $BM25_K1));
            }

            $scores{$title} += $score;
            $matched{$title}{$term} = 1;
        }
    }

    # Exact title match bonus for direct WikiWord lookup feel
    my $lc_query = lc($query);
    $lc_query =~ s/^\s+|\s+$//g;
    for my $title (keys %scores) {
        if (lc($title) eq $lc_query) {
            $scores{$title} += 5.0;
        }
    }

    my @ranked = sort {
        $scores{$b} <=> $scores{$a} || $a cmp $b
    } keys %scores;

    if (@ranked > $limit) {
        @ranked = @ranked[0 .. $limit - 1];
    }

    my @results;
    for my $title (@ranked) {
        my $doc = $self->{docs}{$title};
        my @mterms = sort keys %{ $matched{$title} };
        my $snippet = _extract_snippet_flat($doc->{flat}, $doc->{lc_flat}, \@raw_words, \@mterms);
        my $bl = $self->{backlinks}{$title};
        push @results, {
            title         => $title,
            score         => sprintf('%.4f', $scores{$title}) + 0.0,
            snippet       => $snippet,
            matched_terms => \@mterms,
            backlinks     => $bl ? scalar(keys %$bl) : 0,
        };
    }

    return \@results;
}

sub _flatten_body {
    my ($body) = @_;
    return '' unless defined $body && length($body) > 0;
    my $flat = $body;
    $flat =~ s/\{\{\{.*?\}\}\}/ [code] /gs;
    $flat =~ s/'''//g;
    $flat =~ s/''//g;
    $flat =~ s/^=+\s*|\s*=+$//gm;
    $flat =~ s/^----+$//gm;
    $flat =~ s/\s+/ /g;
    $flat =~ s/^\s+|\s+$//g;
    return $flat;
}

sub _extract_snippet_flat {
    my ($flat, $lc_flat, $raw_words, $stems) = @_;
    return '' unless defined $flat && length($flat) > 0;

    my $len = length($flat);
    return $flat if $len <= 190;

    # Find first position matching any raw query word or stem prefix
    my @needles;
    for my $w (@$raw_words) {
        my $lw = lc($w);
        push @needles, $lw if length($lw) >= 2 && !$STOPWORDS{$lw};
    }
    push @needles, @$stems unless @needles;

    my $best_pos = -1;
    for my $needle (@needles) {
        my $idx = index($lc_flat, $needle);
        if ($idx >= 0 && ($best_pos < 0 || $idx < $best_pos)) {
            $best_pos = $idx;
        }
    }

    my $win = 180;
    my $start = 0;
    if ($best_pos > 50) {
        $start = $best_pos - 50;
        # Snap to word boundary
        my $sp = index($flat, ' ', $start);
        $start = $sp + 1 if $sp >= 0 && $sp - $start < 20;
    }

    my $slice = substr($flat, $start, $win);
    if ($start + $win < $len) {
        $slice =~ s/\s+\S*$//;
        $slice .= '...';
    }
    if ($start > 0) {
        $slice = '...' . $slice;
    }
    return $slice;
}

sub _extract_snippet {
    my ($body, $raw_words, $stems) = @_;
    my $flat = _flatten_body($body);
    return _extract_snippet_flat($flat, lc($flat), $raw_words, $stems);
}

1;
