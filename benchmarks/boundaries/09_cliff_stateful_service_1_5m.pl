use strict;
use warnings;

# Stage 9 (CLIFF #5 — Long-Running Stateful Service Simulation):
# 1,500,000 simulated requests creating cyclic session/request graphs + callback closures + blessed guards.
# Classic Perl 5 leaks > 2.5 GB RSS; perlrs stays flat ~10 MB RSS.
package ReqGuard;
sub new { bless { id => $_[1] }, $_[0] }

package main;
my $ok = 0;
for (my $i = 0; $i < 1_500_000; $i++) {
    my $req  = { id => $i, body => "payload_" . ("a" x 256) };
    my $sess = { user => $i % 1000, last_req => $req, meta => "m" x 256 };
    $req->{session} = $sess;

    my $cb;
    $cb = sub { return $req->{id} if $_[0]; $cb->(1) };
    $sess->{on_close} = $cb;

    my $g = ReqGuard->new($i);
    $req->{guard} = $g;
    $g->{req} = $req;

    $ok++ if ($i & 1) == 0;
}
print "stage=09 requests=1500000 ok=$ok\n";
