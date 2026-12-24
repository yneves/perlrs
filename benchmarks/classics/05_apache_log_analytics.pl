use strict;
use warnings;

# Classic 05 — Sysadmin Apache Combined Log Analytics
# Synthesizes and parses 100,000 Apache-style HTTP log lines with regex
# captures, aggregates status classes, computes per-endpoint traffic, and
# ranks top endpoints via a classic Schwartzian transform.

my @ips = map { "10.0." . int($_ / 50) . "." . (($_ % 50) + 1) } (0 .. 199);
my @paths = (
    "/api/v1/users", "/api/v1/orders", "/api/v1/search", "/static/app.js",
    "/healthz", "/metrics", "/api/v1/checkout", "/docs/perl",
);
my @methods = qw(GET GET GET POST PUT DELETE);
my @codes   = (200, 200, 200, 200, 201, 204, 301, 304, 400, 404, 500, 503);

my %status_class;
my %path_bytes;
my %ip_hits;
my @latencies;
my $parsed = 0;

for (my $i = 0; $i < 100_000; $i++) {
    my $ip   = $ips[($i * 37) % @ips];
    my $meth = $methods[$i % @methods];
    my $path = $paths[($i * 13 + ($i >> 4)) % @paths];
    my $code = $codes[($i * 7 + ($i >> 3)) % @codes];
    my $sz   = 128 + (($i * 97) % 16384);
    my $ms   = 1 + (($i * 29) % 400);

    my $line = qq{$ip - - [24/Dec/2026:12:00:00 +0000] "$meth $path HTTP/1.1" $code $sz ${ms}ms};
    if ($line =~ /^(\S+) - - \[[^\]]+\] "([A-Z]+) (\S+) HTTP\/1\.1" (\d{3}) (\d+) (\d+)ms$/) {
        $parsed++;
        $ip_hits{$1}++;
        $path_bytes{$3} += $5;
        my $cls = int($4 / 100) . "xx";
        $status_class{$cls}++;
        push @latencies, $6 if ($i % 5 == 0);
    }
}

# Schwartzian transform for top 3 endpoints by total bytes
my @top_paths =
    map  { $_->[0] . ":" . $_->[1] }
    sort { $b->[1] <=> $a->[1] || $a->[0] cmp $b->[0] }
    map  { [$_, $path_bytes{$_}] }
    keys %path_bytes;

my @sorted_lat = sort { $a <=> $b } @latencies;
my $p95 = $sorted_lat[int(@sorted_lat * 0.95)];
my $top_ip = (sort { $ip_hits{$b} <=> $ip_hits{$a} || $a cmp $b } keys %ip_hits)[0];

my $cls_str = join(",", map { "$_=$status_class{$_}" } sort keys %status_class);
print "apache parsed=$parsed $cls_str p95=${p95}ms top_ip=$top_ip:$ip_hits{$top_ip} top=",
      join(",", @top_paths[0..2]), "\n";
