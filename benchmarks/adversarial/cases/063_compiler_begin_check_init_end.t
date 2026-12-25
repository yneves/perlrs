#!/usr/bin/env perl
# META: module=compiler class=parity title=Execution ordering of BEGIN (FIFO), CHECK (LIFO), INIT (FIFO), and END (LIFO)
use strict;
use warnings;

our @ORDER;

BEGIN { push @ORDER, "BEGIN1"; }
CHECK { push @ORDER, "CHECK1"; }
INIT  { push @ORDER, "INIT1"; }
END   {
    push @ORDER, "END1";
    my $exp = "BEGIN1,BEGIN2,CHECK2,CHECK1,INIT1,INIT2,MAIN,END2,END1";
    my $got = join(",", @ORDER);
    if ($got eq $exp) {
        print "ok 4 - full lifecycle including END LIFO order exact\n";
    } else {
        print "not ok 4 - expected $exp got $got\n";
    }
}
BEGIN { push @ORDER, "BEGIN2"; }
CHECK { push @ORDER, "CHECK2"; }
INIT  { push @ORDER, "INIT2"; }
END   { push @ORDER, "END2"; }

push @ORDER, "MAIN";

print "1..4\n";
my $pre = join(",", @ORDER);
print ($ORDER[0] eq "BEGIN1" && $ORDER[1] eq "BEGIN2" ? "ok 1 - BEGIN blocks FIFO\n" : "not ok 1 - BEGIN\n");
print ($ORDER[2] eq "CHECK2" && $ORDER[3] eq "CHECK1" ? "ok 2 - CHECK blocks LIFO\n" : "not ok 2 - CHECK\n");
print ($pre eq "BEGIN1,BEGIN2,CHECK2,CHECK1,INIT1,INIT2,MAIN" ? "ok 3 - INIT FIFO before MAIN\n" : "not ok 3 - INIT ($pre)\n");
