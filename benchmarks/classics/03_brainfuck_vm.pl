use strict;
use warnings;

# Classic 03 — Brainfuck Virtual Machine in Classic Perl 5
# Compiles bracket jump tables and executes:
# 1) Classic "Hello World!" Brainfuck program
# 2) Compute-heavy nested multiply/accumulate loop (120 * 150 * 40 steps)

sub run_bf {
    my ($code) = @_;
    my @ops = grep { /^[\+\-\<\>\.\,\[\]]$/ } split //, $code;
    my (%jump, @stack);
    for (my $i = 0; $i < @ops; $i++) {
        if ($ops[$i] eq '[') {
            push @stack, $i;
        } elsif ($ops[$i] eq ']') {
            my $open = pop @stack;
            $jump{$open} = $i;
            $jump{$i}    = $open;
        }
    }

    my @tape = (0) x 512;
    my ($pc, $dp, $steps) = (0, 0, 0);
    my $out = "";
    my $n = scalar(@ops);

    while ($pc < $n) {
        my $op = $ops[$pc];
        if    ($op eq '+') { $tape[$dp] = ($tape[$dp] + 1) & 255 }
        elsif ($op eq '-') { $tape[$dp] = ($tape[$dp] - 1) & 255 }
        elsif ($op eq '>') { $dp++ }
        elsif ($op eq '<') { $dp-- }
        elsif ($op eq '.') { $out .= chr($tape[$dp]) }
        elsif ($op eq '[') { $pc = $jump{$pc} if $tape[$dp] == 0 }
        elsif ($op eq ']') { $pc = $jump{$pc} if $tape[$dp] != 0 }
        $pc++;
        $steps++;
    }
    return ($out, $steps, $tape[0], $tape[1], $tape[2]);
}

my $hello_bf =
    '++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.';

# Compute program: cell0 = 60; loop cell0 times: cell1 += 50; while cell1: cell2 += 3; cell1--
my $compute_bf =
    ('+' x 60) . '[' . '>' . ('+' x 50) . '[>+++<-]<' . '-]';

my ($msg, $s1) = run_bf($hello_bf);
$msg =~ s/\s+$//;

my ($tot_steps, $c2_sum) = (0, 0);
for (my $r = 0; $r < 12; $r++) {
    my ($o, $st, $c0, $c1, $c2) = run_bf($compute_bf);
    $tot_steps += $st;
    $c2_sum += $c2;
}

print "bf msg=[$msg] hello_steps=$s1 compute_steps=$tot_steps c2_sum=$c2_sum\n";
