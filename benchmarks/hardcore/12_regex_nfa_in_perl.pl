#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 12: Pure-Perl Thompson NFA Regex Compiler & Lockstep Linear-Time Simulator
# Parses regex -> explicit concat -> shunting-yard postfix -> Thompson NFA states ->
# lockstep epsilon-closure simulation (linear-time O(N*M), immune to ReDoS `a?^28 a^28`!).

my $NEXT_ID = 0;
sub new_state {
    my ($type, $ch, $out1, $out2) = @_;
    return { id => $NEXT_ID++, type => $type, ch => $ch, out1 => $out1, out2 => $out2, lastlist => -1 };
}

sub to_postfix {
    my ($re) = @_;
    # Insert explicit '.' concatenation operator
    my @chars = split //, $re;
    my @exp;
    for (my $i = 0; $i < @chars; $i++) {
        my $c = $chars[$i];
        push @exp, $c;
        if ($i + 1 < @chars) {
            my $n = $chars[$i + 1];
            if ($c ne '(' && $c ne '|' && $n ne ')' && $n ne '|' && $n ne '*' && $n ne '+' && $n ne '?') {
                push @exp, "\x01"; # explicit concat sentinel
            }
        }
    }
    my %prec = ('|' => 1, "\x01" => 2, '?' => 3, '*' => 3, '+' => 3);
    my (@out, @ops);
    for my $t (@exp) {
        if ($t eq '(') {
            push @ops, $t;
        } elsif ($t eq ')') {
            while (@ops && $ops[-1] ne '(') { push @out, pop @ops; }
            pop @ops;
        } elsif (exists $prec{$t}) {
            while (@ops && exists($prec{$ops[-1]}) && $prec{$ops[-1]} >= $prec{$t}) {
                push @out, pop @ops;
            }
            push @ops, $t;
        } else {
            push @out, $t;
        }
    }
    while (@ops) { push @out, pop @ops; }
    return \@out;
}

sub patch {
    my ($outs, $target) = @_;
    for my $p (@$outs) {
        $p->[0]{$p->[1]} = $target;
    }
}

sub compile_nfa {
    my ($re) = @_;
    $NEXT_ID = 0;
    my $pf = to_postfix($re);
    my @stk;
    for my $t (@$pf) {
        if ($t eq "\x01") {
            my $f2 = pop @stk;
            my $f1 = pop @stk;
            patch($f1->{outs}, $f2->{start});
            push @stk, { start => $f1->{start}, outs => $f2->{outs} };
        } elsif ($t eq '|') {
            my $f2 = pop @stk;
            my $f1 = pop @stk;
            my $s = new_state('SPLIT', undef, $f1->{start}, $f2->{start});
            push @stk, { start => $s, outs => [@{$f1->{outs}}, @{$f2->{outs}}] };
        } elsif ($t eq '?') {
            my $f = pop @stk;
            my $s = new_state('SPLIT', undef, $f->{start}, undef);
            push @stk, { start => $s, outs => [@{$f->{outs}}, [$s, 'out2']] };
        } elsif ($t eq '*') {
            my $f = pop @stk;
            my $s = new_state('SPLIT', undef, $f->{start}, undef);
            patch($f->{outs}, $s);
            push @stk, { start => $s, outs => [[$s, 'out2']] };
        } elsif ($t eq '+') {
            my $f = pop @stk;
            my $s = new_state('SPLIT', undef, $f->{start}, undef);
            patch($f->{outs}, $s);
            push @stk, { start => $f->{start}, outs => [[$s, 'out2']] };
        } else {
            my $s = new_state($t eq '.' ? 'ANY' : 'CHAR', $t, undef, undef);
            push @stk, { start => $s, outs => [[$s, 'out1']] };
        }
    }
    my $frag = pop @stk;
    my $m = new_state('MATCH', undef, undef, undef);
    patch($frag->{outs}, $m);
    return $frag->{start};
}

my $LIST_ID = 0;
sub add_state {
    my ($list, $s) = @_;
    return unless defined $s;
    return if $s->{lastlist} == $LIST_ID;
    $s->{lastlist} = $LIST_ID;
    if ($s->{type} eq 'SPLIT') {
        add_state($list, $s->{out1});
        add_state($list, $s->{out2});
        return;
    }
    push @$list, $s;
}

sub nfa_match {
    my ($start, $str) = @_;
    $LIST_ID++;
    my @clist;
    add_state(\@clist, $start);
    for my $ch (split //, $str) {
        $LIST_ID++;
        my @nlist;
        for my $s (@clist) {
            if (($s->{type} eq 'CHAR' && $s->{ch} eq $ch) || $s->{type} eq 'ANY') {
                add_state(\@nlist, $s->{out1});
            }
        }
        @clist = @nlist;
        last unless @clist;
    }
    for my $s (@clist) { return 1 if $s->{type} eq 'MATCH'; }
    return 0;
}

# 1. Classic Russ Cox ReDoS torture: `a?^28 a^28` (exponential in backtracking, O(N^2) in NFA!)
my $redos_nfa = compile_nfa(('a?' x 28) . ('a' x 28));
my $r_hit = nfa_match($redos_nfa, 'a' x 28);
my $r_mis = nfa_match($redos_nfa, ('a' x 27) . 'b');

# 2. Batch matching across 6 compiled patterns x 500 synthetic strings
my @pats = map { compile_nfa($_) } (
    '(ab|cd)+e?f*',
    'a(b|c)*d(e|f)+',
    '(0|1)*101(0|1)*',
    'x(y+z|w?q)+k',
    '.*perl.*(5|rs).*',
    '((a|b)(c|d))+',
);
my @corpus;
my $sd = 42;
for my $i (0..499) {
    $sd = ($sd * 1103515245 + 12345) & 0x7FFFFFFF;
    my $m = $i % 6;
    if ($m == 0)    { push @corpus, 'abcdabef' . ('f' x ($sd % 5)); }
    elsif ($m == 1) { push @corpus, 'abcbcd' . ('ef' x (1 + $sd % 4)); }
    elsif ($m == 2) { push @corpus, '0011010110' . ($sd & 1 ? '1' : '0'); }
    elsif ($m == 3) { push @corpus, 'xyyzwqyyzk'; }
    elsif ($m == 4) { push @corpus, 'fast perl5 runtime perlrs'; }
    else            { push @corpus, 'acbdadbc'; }
}

my $hits = 0;
for my $nfa (@pats) {
    for my $s (@corpus) {
        $hits++ if nfa_match($nfa, $s);
    }
}

print "redos_28=($r_hit,$r_mis) corpus_hits=$hits total_checks=", (scalar(@pats) * scalar(@corpus)), "\n";
