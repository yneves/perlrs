use strict;
use warnings;

# Classic 24 — Aho-Corasick Multi-Pattern Security Log Automaton
# Builds a full Aho-Corasick trie + BFS failure links for 28 attack/event
# signatures and scans a 204 KB synthetic HTTP/auth log stream in a single O(n) pass.

my @patterns = qw(
    sql_inject union_select drop_table xss_script eval_exec
    root_login brute_force token_leak auth_fail rate_limit
    path_trav etc_passwd cmd_shell reverse_sh heap_spray
    csrf_miss ssrf_meta jwt_forged tls_downg dns_tunnel
    port_scan syn_flood ddos_burst cache_pois zip_slip
    xxe_entity ldap_inj ognl_rce
);

# Trie nodes: each node is { next => {}, fail => 0, out => [] }
my @trie = ({ next => {}, fail => 0, out => [] });

for (my $pid = 0; $pid < @patterns; $pid++) {
    my $cur = 0;
    for my $ch (split //, $patterns[$pid]) {
        if (!exists $trie[$cur]{next}{$ch}) {
            push @trie, { next => {}, fail => 0, out => [] };
            $trie[$cur]{next}{$ch} = $#trie;
        }
        $cur = $trie[$cur]{next}{$ch};
    }
    push @{ $trie[$cur]{out} }, $pid;
}

# Build BFS failure links
my @queue;
for my $ch (sort keys %{ $trie[0]{next} }) {
    my $nxt = $trie[0]{next}{$ch};
    $trie[$nxt]{fail} = 0;
    push @queue, $nxt;
}
my $qh = 0;
while ($qh < @queue) {
    my $u = $queue[$qh++];
    my $unext = $trie[$u]{next};
    for my $ch (sort keys %$unext) {
        my $v = $unext->{$ch};
        my $f = $trie[$u]{fail};
        while ($f != 0 && !exists $trie[$f]{next}{$ch}) {
            $f = $trie[$f]{fail};
        }
        my $target = $trie[$f]{next}{$ch} // 0;
        $trie[$v]{fail} = $target;
        push @{ $trie[$v]{out} }, @{ $trie[$target]{out} };
        push @queue, $v;
    }
}

# Generate deterministic ~204 KB log stream containing interspersed hits
my @lines;
for (my $i = 0; $i < 4000; $i++) {
    my $sig = ($i % 7 == 0) ? $patterns[$i % @patterns] : "normal_req_ok";
    push @lines, "ts=$i svc=edge user=u" . ($i % 50) . " ev=$sig code=200\n";
}
my $stream = join("", @lines);
my $slen = length($stream);

# Scan stream in a single O(n) pass
my $state = 0;
my $matches = 0;
my %per_pat;
for (my $i = 0; $i < $slen; $i++) {
    my $ch = substr($stream, $i, 1);
    while ($state != 0 && !exists $trie[$state]{next}{$ch}) {
        $state = $trie[$state]{fail};
    }
    $state = $trie[$state]{next}{$ch} // 0;
    my $outs = $trie[$state]{out};
    if (@$outs) {
        for my $pid (@$outs) {
            $matches++;
            $per_pat{$pid}++;
        }
    }
}

print "aho_corasick states=", scalar(@trie), " bytes=$slen matches=$matches unique_hits=",
      scalar(keys %per_pat), "\n";
