use strict;
use warnings;

# Stage 2 (Heavy OO): 40,000,000 polymorphic OO method calls across 3 classes.
package Alpha;
sub new { bless { n => $_[1] }, $_[0] }
sub step { $_[0]->{n} += 1 }

package Beta;
sub new { bless { n => $_[1] }, $_[0] }
sub step { $_[0]->{n} += 2 }

package Gamma;
sub new { bless { n => $_[1] }, $_[0] }
sub step { $_[0]->{n} += 3 }

package main;
my @objs = (Alpha->new(0), Beta->new(0), Gamma->new(0));
for (my $i = 0; $i < 40_000_000; $i++) {
    $objs[$i % 3]->step();
}
print "stage=02 a=$objs[0]->{n} b=$objs[1]->{n} g=$objs[2]->{n}\n";
