use strict;
use warnings;

# Stage 13 — Cliff #8 (Classic Production EventBus / PubSub Closure Leak):
# The quintessential real-world Perl 5 daemon memory leak: an EventBus stores
# callback closures that capture $bus and $ctx (without Scalar::Util::weaken).
# Over 1,000,000 ephemeral request lifecycles, classic Perl 5 leaks > 1 GB.

package EventBus;
sub new {
    my ($class, $id) = @_;
    return bless {
        id       => $id,
        handlers => {},
        payload  => ("event-bus-metadata-block-" x 10),
        fired    => 0,
    }, $class;
}
sub on {
    my ($self, $topic, $cb) = @_;
    push @{ $self->{handlers}{$topic} }, $cb;
}
sub emit {
    my ($self, $topic, $val) = @_;
    my $list = $self->{handlers}{$topic} or return 0;
    my $sum = 0;
    for my $cb (@$list) {
        $sum += $cb->($val);
    }
    return $sum;
}

package main;

my $total_events = 0;
my $total_sum = 0;

for (my $i = 0; $i < 1_000_000; $i++) {
    my $bus = EventBus->new($i);
    my $ctx = { req_id => $i, bus => $bus, scratch => ("x" x 192) };
    $bus->{ctx} = $ctx;

    $bus->on("tick", sub {
        my ($v) = @_;
        $bus->{fired}++;
        return $v + ($ctx->{req_id} % 5);
    });

    $total_sum += $bus->emit("tick", 1);
    $total_events += $bus->{fired};
}

print "stage=13 buses=1000000 events=$total_events sum=$total_sum\n";
