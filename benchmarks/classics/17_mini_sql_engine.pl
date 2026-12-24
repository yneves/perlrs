use strict;
use warnings;

# Classic 17 — Pure Perl 5 In-Memory SQL Query Engine
# Builds a 25,000-row orders table, compiles simple SQL-like SELECT queries
# (WHERE predicates, GROUP BY aggregation, ORDER BY), and executes 4 queries.

my @regions  = qw(us-east us-west eu-west ap-south);
my @segments = qw(enterprise startup smb consumer);
my @statuses = qw(paid paid paid refunded pending);

my @orders;
for (my $i = 1; $i <= 25_000; $i++) {
    push @orders, {
        id      => $i,
        region  => $regions[$i % 4],
        segment => $segments[($i * 3) % 4],
        status  => $statuses[($i * 7) % 5],
        amount  => 25 + (($i * 19) % 500),
        qty     => 1 + ($i % 12),
    };
}

sub run_sql {
    my ($sql, $rows) = @_;
    $sql =~ /^\s*SELECT\s+(\w+)\s*,\s*SUM\((\w+)\)\s*,\s*COUNT\(\*\)\s+FROM\s+orders(?:\s+WHERE\s+(.+?))?\s+GROUP\s+BY\s+(\w+)\s+ORDER\s+BY\s+(SUM|COUNT)\s+(ASC|DESC)\s*$/i
        or die "unsupported SQL: $sql";
    my ($gcol, $scol, $where, $gby, $oby, $odir) = ($1, $2, $3, $4, uc($5), uc($6));

    my @preds;
    if (defined $where) {
        for my $clause (split /\s+AND\s+/i, $where) {
            if ($clause =~ /^\s*(\w+)\s*(=|!=|>|<|>=|<=)\s*'([^']*)'\s*$/) {
                push @preds, [$1, $2, $3, 1];
            } elsif ($clause =~ /^\s*(\w+)\s*(=|!=|>|<|>=|<=)\s*(\d+)\s*$/) {
                push @preds, [$1, $2, int($3), 0];
            } else {
                die "bad WHERE clause: $clause";
            }
        }
    }

    my (%sum, %cnt);
    ROW: for my $r (@$rows) {
        for my $p (@preds) {
            my ($col, $op, $val, $is_str) = @$p;
            my $rv = $r->{$col};
            if ($is_str) {
                next ROW if ($op eq '='  && $rv ne $val) || ($op eq '!=' && $rv eq $val);
            } else {
                next ROW if ($op eq '='  && $rv != $val)
                         || ($op eq '!=' && $rv == $val)
                         || ($op eq '>'  && $rv <= $val)
                         || ($op eq '<'  && $rv >= $val)
                         || ($op eq '>=' && $rv <  $val)
                         || ($op eq '<=' && $rv >  $val);
            }
        }
        my $k = $r->{$gby};
        $sum{$k} += $r->{$scol};
        $cnt{$k}++;
    }

    my @res = map { [$_, $sum{$_}, $cnt{$_}] } keys %cnt;
    my $idx = ($oby eq 'SUM') ? 1 : 2;
    @res = sort {
        my $c = ($odir eq 'DESC') ? ($b->[$idx] <=> $a->[$idx]) : ($a->[$idx] <=> $b->[$idx]);
        $c || ($a->[0] cmp $b->[0]);
    } @res;
    return \@res;
}

my $q1 = run_sql("SELECT region, SUM(amount), COUNT(*) FROM orders WHERE status = 'paid' AND amount >= 100 GROUP BY region ORDER BY SUM DESC", \@orders);
my $q2 = run_sql("SELECT segment, SUM(qty), COUNT(*) FROM orders WHERE status != 'refunded' AND qty > 3 GROUP BY segment ORDER BY COUNT DESC", \@orders);
my $q3 = run_sql("SELECT status, SUM(amount), COUNT(*) FROM orders WHERE amount > 200 GROUP BY status ORDER BY SUM ASC", \@orders);

print "sql rows=25000 q1=", $q1->[0][0], ":", $q1->[0][1], ":", $q1->[0][2],
      " q2=", $q2->[0][0], ":", $q2->[0][1], ":", $q2->[0][2],
      " q3=", $q3->[0][0], ":", $q3->[0][1], "\n";
