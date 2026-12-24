package C2Wiki::Diff;

use strict;
use warnings;
use List::Util qw(min max);

# Pure-Perl line-oriented Patience + LCS diff engine and compact line-delta codec.

sub split_lines {
    my ($text) = @_;
    return [] unless defined $text && length($text) > 0;
    # Normalize CRLF to LF for deterministic wiki line comparisons
    $text =~ s/\r\n/\n/g;
    my @lines = split /\n/, $text, -1;
    # If text ended with a single trailing newline, keep exact representation
    # by storing the trailing empty element only when needed; simpler and exact:
    # keep raw line strings WITH their trailing "\n" via split /(?<=\n)/!
    return _split_preserving_newlines($text);
}

sub _split_preserving_newlines {
    my ($text) = @_;
    return [] unless defined $text && length($text) > 0;
    my @out;
    my $pos = 0;
    my $len = length($text);
    while ($pos < $len) {
        my $nl = index($text, "\n", $pos);
        if ($nl < 0) {
            push @out, substr($text, $pos);
            last;
        }
        push @out, substr($text, $pos, $nl - $pos + 1);
        $pos = $nl + 1;
    }
    return \@out;
}

sub _display_line {
    my ($line) = @_;
    return '' unless defined $line;
    my $s = $line;
    $s =~ s/\r?\n\z//;
    return $s;
}

sub _strip_ends {
    my ($a, $a0, $a1, $b, $b0, $b1) = @_;
    my $pre = 0;
    while ($a0 + $pre < $a1 && $b0 + $pre < $b1 && $a->[$a0 + $pre] eq $b->[$b0 + $pre]) {
        $pre++;
    }
    my $suf = 0;
    while ($a0 + $pre < $a1 - $suf && $b0 + $pre < $b1 - $suf
        && $a->[$a1 - 1 - $suf] eq $b->[$b1 - 1 - $suf]) {
        $suf++;
    }
    return ($pre, $suf);
}

# Patience unique-line anchors + LIS to subdivide large diffs cleanly.
sub _patience_anchors {
    my ($a, $a0, $a1, $b, $b0, $b1) = @_;
    my (%ca, %pos_a, %cb, %pos_b);
    for (my $i = $a0; $i < $a1; $i++) {
        my $line = $a->[$i];
        $ca{$line}++;
        $pos_a{$line} = $i;
    }
    for (my $j = $b0; $j < $b1; $j++) {
        my $line = $b->[$j];
        $cb{$line}++;
        $pos_b{$line} = $j;
    }

    my @pairs;
    for (my $i = $a0; $i < $a1; $i++) {
        my $line = $a->[$i];
        if ($ca{$line} == 1 && ($cb{$line} || 0) == 1) {
            push @pairs, [ $i, $pos_b{$line} ];
        }
    }
    return [] unless @pairs;

    # Longest Increasing Subsequence over b-index using patience piles
    my @pile_tops;   # b-index of top of each pile
    my @pile_idx;    # index in @pairs of top of each pile
    my @prev = (-1) x scalar(@pairs);

    for (my $k = 0; $k < @pairs; $k++) {
        my $val = $pairs[$k][1];
        my ($lo, $hi) = (0, scalar(@pile_tops));
        while ($lo < $hi) {
            my $mid = int(($lo + $hi) / 2);
            if ($pile_tops[$mid] < $val) {
                $lo = $mid + 1;
            } else {
                $hi = $mid;
            }
        }
        $pile_tops[$lo] = $val;
        $pile_idx[$lo]  = $k;
        $prev[$k]       = $lo > 0 ? $pile_idx[$lo - 1] : -1;
    }

    my @lis;
    my $cur = $pile_idx[-1];
    while ($cur >= 0) {
        unshift @lis, $pairs[$cur];
        $cur = $prev[$cur];
    }
    return \@lis;
}

# Standard DP LCS on a bounded sub-slice.
sub _lcs_slice {
    my ($a, $a0, $a1, $b, $b0, $b1, $out) = @_;
    my $m = $a1 - $a0;
    my $n = $b1 - $b0;

    if ($m == 0) {
        for (my $j = $b0; $j < $b1; $j++) {
            push @$out, { op => 'add', old_line => undef, new_line => $j + 1, text => $b->[$j] };
        }
        return;
    }
    if ($n == 0) {
        for (my $i = $a0; $i < $a1; $i++) {
            push @$out, { op => 'del', old_line => $i + 1, new_line => undef, text => $a->[$i] };
        }
        return;
    }

    # Guard against quadratic explosion on huge dissimilar slices: fall back to del+add
    if ($m * $n > 250_000) {
        for (my $i = $a0; $i < $a1; $i++) {
            push @$out, { op => 'del', old_line => $i + 1, new_line => undef, text => $a->[$i] };
        }
        for (my $j = $b0; $j < $b1; $j++) {
            push @$out, { op => 'add', old_line => undef, new_line => $j + 1, text => $b->[$j] };
        }
        return;
    }

    my @dp;
    for (my $i = 0; $i <= $m; $i++) {
        $dp[$i] = [ (0) x ($n + 1) ];
    }
    for (my $i = $m - 1; $i >= 0; $i--) {
        my $ai = $a->[$a0 + $i];
        my $row = $dp[$i];
        my $next_row = $dp[$i + 1];
        for (my $j = $n - 1; $j >= 0; $j--) {
            if ($ai eq $b->[$b0 + $j]) {
                $row->[$j] = $next_row->[$j + 1] + 1;
            } else {
                my $down  = $next_row->[$j];
                my $right = $row->[$j + 1];
                $row->[$j] = $down >= $right ? $down : $right;
            }
        }
    }

    my ($i, $j) = (0, 0);
    while ($i < $m && $j < $n) {
        if ($a->[$a0 + $i] eq $b->[$b0 + $j]) {
            push @$out, {
                op       => 'eq',
                old_line => $a0 + $i + 1,
                new_line => $b0 + $j + 1,
                text     => $a->[$a0 + $i],
            };
            $i++;
            $j++;
        } elsif ($dp[$i + 1][$j] >= $dp[$i][$j + 1]) {
            push @$out, {
                op       => 'del',
                old_line => $a0 + $i + 1,
                new_line => undef,
                text     => $a->[$a0 + $i],
            };
            $i++;
        } else {
            push @$out, {
                op       => 'add',
                old_line => undef,
                new_line => $b0 + $j + 1,
                text     => $b->[$b0 + $j],
            };
            $j++;
        }
    }
    while ($i < $m) {
        push @$out, { op => 'del', old_line => $a0 + $i + 1, new_line => undef, text => $a->[$a0 + $i] };
        $i++;
    }
    while ($j < $n) {
        push @$out, { op => 'add', old_line => undef, new_line => $b0 + $j + 1, text => $b->[$b0 + $j] };
        $j++;
    }
}

sub _diff_range {
    my ($a, $a0, $a1, $b, $b0, $b1, $out) = @_;
    my ($pre, $suf) = _strip_ends($a, $a0, $a1, $b, $b0, $b1);

    for (my $k = 0; $k < $pre; $k++) {
        push @$out, {
            op       => 'eq',
            old_line => $a0 + $k + 1,
            new_line => $b0 + $k + 1,
            text     => $a->[$a0 + $k],
        };
    }

    my $ma0 = $a0 + $pre;
    my $ma1 = $a1 - $suf;
    my $mb0 = $b0 + $pre;
    my $mb1 = $b1 - $suf;

    if ($ma0 < $ma1 || $mb0 < $mb1) {
        my $anchors = ($ma0 < $ma1 && $mb0 < $mb1)
            ? _patience_anchors($a, $ma0, $ma1, $b, $mb0, $mb1)
            : [];

        if (@$anchors) {
            my ($ca, $cb) = ($ma0, $mb0);
            for my $anc (@$anchors) {
                my ($ia, $ib) = @$anc;
                _diff_range($a, $ca, $ia, $b, $cb, $ib, $out);
                push @$out, {
                    op       => 'eq',
                    old_line => $ia + 1,
                    new_line => $ib + 1,
                    text     => $a->[$ia],
                };
                $ca = $ia + 1;
                $cb = $ib + 1;
            }
            _diff_range($a, $ca, $ma1, $b, $cb, $mb1, $out);
        } else {
            _lcs_slice($a, $ma0, $ma1, $b, $mb0, $mb1, $out);
        }
    }

    for (my $k = 0; $k < $suf; $k++) {
        push @$out, {
            op       => 'eq',
            old_line => $ma1 + $k + 1,
            new_line => $mb1 + $k + 1,
            text     => $a->[$ma1 + $k],
        };
    }
}

sub diff_ops {
    my ($old_text, $new_text) = @_;
    my $a = ref($old_text) eq 'ARRAY' ? $old_text : split_lines($old_text);
    my $b = ref($new_text) eq 'ARRAY' ? $new_text : split_lines($new_text);
    my @ops;
    _diff_range($a, 0, scalar(@$a), $b, 0, scalar(@$b), \@ops);
    return \@ops;
}

sub diff_stats {
    my ($ops) = @_;
    my ($added, $deleted, $unchanged) = (0, 0, 0);
    for my $op (@$ops) {
        if    ($op->{op} eq 'add') { $added++; }
        elsif ($op->{op} eq 'del') { $deleted++; }
        else                       { $unchanged++; }
    }
    return {
        added     => $added,
        deleted   => $deleted,
        unchanged => $unchanged,
    };
}

sub unified_hunks {
    my ($old_text, $new_text, $context) = @_;
    $context = 3 unless defined $context;
    my $ops = ref($old_text) eq 'ARRAY' && @$old_text && ref($old_text->[0]) eq 'HASH'
        ? $old_text
        : diff_ops($old_text, $new_text);

    my $n = scalar(@$ops);
    return [] if $n == 0;

    my @changed_idx;
    for (my $i = 0; $i < $n; $i++) {
        push @changed_idx, $i if $ops->[$i]{op} ne 'eq';
    }
    return [] unless @changed_idx;

    # Merge contiguous hunk index ranges with context padding
    my @ranges;
    for my $idx (@changed_idx) {
        my $s = max(0, $idx - $context);
        my $e = min($n - 1, $idx + $context);
        if (@ranges && $s <= $ranges[-1][1] + 1) {
            $ranges[-1][1] = $e if $e > $ranges[-1][1];
        } else {
            push @ranges, [ $s, $e ];
        }
    }

    my @hunks;
    for my $r (@ranges) {
        my ($s, $e) = @$r;
        my @lines;
        my ($old_start, $new_start);
        my ($old_count, $new_count) = (0, 0);

        for (my $i = $s; $i <= $e; $i++) {
            my $op = $ops->[$i];
            my $kind = $op->{op} eq 'eq' ? 'ctx' : $op->{op};
            if (defined $op->{old_line}) {
                $old_start = $op->{old_line} unless defined $old_start;
                $old_count++;
            }
            if (defined $op->{new_line}) {
                $new_start = $op->{new_line} unless defined $new_start;
                $new_count++;
            }
            push @lines, {
                kind   => $kind,
                old_no => $op->{old_line},
                new_no => $op->{new_line},
                text   => _display_line($op->{text}),
            };
        }
        $old_start = 0 unless defined $old_start;
        $new_start = 0 unless defined $new_start;

        push @hunks, {
            old_start => $old_start,
            old_count => $old_count,
            new_start => $new_start,
            new_count => $new_count,
            header    => sprintf('@@ -%d,%d +%d,%d @@', $old_start, $old_count, $new_start, $new_count),
            lines     => \@lines,
        };
    }
    return \@hunks;
}

sub side_by_side {
    my ($old_text, $new_text, $context) = @_;
    $context = 3 unless defined $context;
    my $ops = diff_ops($old_text, $new_text);
    my $hunks = unified_hunks($ops, undef, $context);
    my @rows;

    for (my $h = 0; $h < @$hunks; $h++) {
        my $hunk = $hunks->[$h];
        if ($h > 0) {
            push @rows, {
                kind     => 'skip',
                old_no   => undef,
                old_text => $hunk->{header},
                new_no   => undef,
                new_text => $hunk->{header},
            };
        }

        my $lines = $hunk->{lines};
        my $i = 0;
        my $len = scalar(@$lines);
        while ($i < $len) {
            my $cur = $lines->[$i];
            if ($cur->{kind} eq 'ctx') {
                push @rows, {
                    kind     => 'ctx',
                    old_no   => $cur->{old_no},
                    old_text => $cur->{text},
                    new_no   => $cur->{new_no},
                    new_text => $cur->{text},
                };
                $i++;
            } else {
                my (@dels, @adds);
                while ($i < $len && $lines->[$i]{kind} ne 'ctx') {
                    if ($lines->[$i]{kind} eq 'del') {
                        push @dels, $lines->[$i];
                    } else {
                        push @adds, $lines->[$i];
                    }
                    $i++;
                }
                my $pairs = max(scalar(@dels), scalar(@adds));
                for (my $k = 0; $k < $pairs; $k++) {
                    my $d = $k < @dels ? $dels[$k] : undef;
                    my $a = $k < @adds ? $adds[$k] : undef;
                    my $kind = ($d && $a) ? 'change' : ($d ? 'del' : 'add');
                    push @rows, {
                        kind     => $kind,
                        old_no   => $d ? $d->{old_no} : undef,
                        old_text => $d ? $d->{text}   : '',
                        new_no   => $a ? $a->{new_no} : undef,
                        new_text => $a ? $a->{text}   : '',
                    };
                }
            }
        }
    }

    return \@rows;
}

# Compact line-delta encoding for revision log storage.
# Ops are arrays:
#   [ 'k', $old_zero_idx, $count ]  -> copy $count lines from old text starting at $old_zero_idx
#   [ 'i', [ $line1, $line2, ... ] ] -> insert literal lines (with preserved newlines)
sub compute_delta {
    my ($old_text, $new_text) = @_;
    my $a = split_lines($old_text);
    my $b = split_lines($new_text);
    my $ops = diff_ops($a, $b);

    my @delta_ops;
    for my $op (@$ops) {
        if ($op->{op} eq 'eq') {
            my $idx = $op->{old_line} - 1;
            if (@delta_ops && $delta_ops[-1][0] eq 'k'
                && ($delta_ops[-1][1] + $delta_ops[-1][2]) == $idx) {
                $delta_ops[-1][2]++;
            } else {
                push @delta_ops, [ 'k', $idx, 1 ];
            }
        } elsif ($op->{op} eq 'add') {
            if (@delta_ops && $delta_ops[-1][0] eq 'i') {
                push @{ $delta_ops[-1][1] }, $op->{text};
            } else {
                push @delta_ops, [ 'i', [ $op->{text} ] ];
            }
        }
        # 'del' is implicitly omitted
    }

    return {
        base_lines => scalar(@$a),
        new_lines  => scalar(@$b),
        ops        => \@delta_ops,
    };
}

sub apply_delta {
    my ($old_text, $delta) = @_;
    my $a = split_lines($old_text);
    my @out;
    for my $op (@{ $delta->{ops} || [] }) {
        if ($op->[0] eq 'k') {
            my ($start, $count) = ($op->[1], $op->[2]);
            for (my $k = 0; $k < $count; $k++) {
                push @out, $a->[$start + $k];
            }
        } elsif ($op->[0] eq 'i') {
            push @out, @{ $op->[1] };
        } else {
            die "Unknown delta op: $op->[0]\n";
        }
    }
    return join('', @out);
}

1;
