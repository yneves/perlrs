use strict;
use warnings;

# Deterministic LCG PRNG
my $seed = 0x12345678;
sub next_rand {
    $seed = ($seed * 1103515245 + 12345) & 0x7fffffff;
    return $seed;
}

my @regions  = qw(us-east us-west eu-west ap-south);
my @services = qw(auth billing search edge ingest);
my @statuses = (200, 200, 200, 201, 304, 400, 404, 500, 503);

# Generate 25,000 structured log lines in memory & parse/aggregate them
my %agg;
my @latencies;
my $parsed = 0;
my $bad = 0;

for my $i (1 .. 25000) {
    my $reg = $regions[next_rand() % scalar(@regions)];
    my $svc = $services[next_rand() % scalar(@services)];
    my $st  = $statuses[next_rand() % scalar(@statuses)];
    my $lat = (next_rand() % 900) + 10;
    my $line = "ts=$i region=$reg service=$svc status=$st latency=${lat}ms user=u" . ($i % 400);

    if ($line =~ /region=([\w-]+) service=(\w+) status=(\d+) latency=(\d+)ms/) {
        my ($r, $s, $code, $ms) = ($1, $2, $3, $4);
        my $bucket = int($code / 100) . "xx";
        $agg{$r}{$s}{$bucket}{cnt}++;
        $agg{$r}{$s}{$bucket}{sum} += $ms;
        if (!defined $agg{$r}{$s}{$bucket}{max} || $ms > $agg{$r}{$s}{$bucket}{max}) {
            $agg{$r}{$s}{$bucket}{max} = $ms;
        }
        push @latencies, $ms if ($i % 5 == 0);
        $parsed++;
    } else {
        $bad++;
    }
}

# Flatten and rank via multi-key Schwartzian transform
my @rows;
for my $r (keys %agg) {
    for my $s (keys %{$agg{$r}}) {
        my $err = ($agg{$r}{$s}{"5xx"}{cnt} // 0);
        my $ok  = ($agg{$r}{$s}{"2xx"}{cnt} // 0);
        my $tot = $ok + ($agg{$r}{$s}{"3xx"}{cnt} // 0) + ($agg{$r}{$s}{"4xx"}{cnt} // 0) + $err;
        my $ms_sum = ($agg{$r}{$s}{"2xx"}{sum} // 0)
                   + ($agg{$r}{$s}{"3xx"}{sum} // 0)
                   + ($agg{$r}{$s}{"4xx"}{sum} // 0)
                   + ($agg{$r}{$s}{"5xx"}{sum} // 0);
        push @rows, "$r:$s:$tot:$err:$ms_sum";
    }
}

my @ranked = map  { $_->[0] }
             sort { $b->[1] <=> $a->[1] || $b->[2] <=> $a->[2] || $a->[3] cmp $b->[3] }
             map  {
                 my ($r, $s, $tot, $err, $ms_sum) = split /:/, $_;
                 [ $_, $err, $tot, "$r:$s", $ms_sum ];
             } @rows;

my @slat = sort { $a <=> $b } @latencies;
my $n = scalar @slat;
my $p50 = $slat[int($n * 0.50)];
my $p95 = $slat[int($n * 0.95)];
my $p99 = $slat[int($n * 0.99)];

print "parsed=$parsed bad=$bad groups=", scalar(@ranked), "\n";
print "top5=", join(";", @ranked[0 .. 4]), "\n";
print "lat=n:$n:p50:$p50:p95:$p95:p99:$p99\n";
