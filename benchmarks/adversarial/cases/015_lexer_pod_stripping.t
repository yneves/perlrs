#!/usr/bin/env perl
# META: module=lexer class=parity title=Interleaved POD directives stripped while POD inside strings/heredocs kept
use strict;
use warnings;

our @RESULTS;
sub ok ($;$) {
    my ($cond, $msg) = @_;
    push @RESULTS, [$cond ? 1 : 0, $msg // ''];
}
sub is ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = (!defined($got) && !defined($exp))
          || (defined($got) && defined($exp) && $got eq $exp);
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub is_num ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = defined($got) && defined($exp) && $got == $exp;
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub finish {
    my $n = scalar(@RESULTS);
    print "1..$n\n";
    my $fail = 0;
    for my $i (0 .. $#RESULTS) {
        my $num = $i + 1;
        my ($pass, $msg) = @{$RESULTS[$i]};
        if ($pass) { print "ok $num - $msg\n"; }
        else       { print "not ok $num - $msg\n"; $fail++; }
    }
    exit($fail ? 1 : 0);
}

my $sum = 10;

=pod

This is POD documentation in the middle of code.
It has completely invalid Perl syntax: {{{{ $$$$ >>>

=head1 TITLE

=over 4

=item * bullet

=back

=cut

$sum += 20;

=for comment
Ignored single paragraph comment.

=cut

$sum += 12;
is_num($sum, 42, "code resumes cleanly around multiple POD sections");

my $not_pod = "start\n=head1 FAKE\nbody\n=cut\nend";
ok($not_pod =~ /=head1 FAKE/, "POD-like text inside double-quoted string not stripped");

my $hd = <<'EOF';
=pod
Inside heredoc!
=cut
EOF
ok($hd =~ /=pod/ && $hd =~ /=cut/, "POD-like text inside heredoc not stripped");

my $arr_sum = 0;

=head2 between-statement POD
ignored!
=cut

my @vals = (1, 2, 3);
$arr_sum += $_ for @vals;
is_num($arr_sum, 6, "POD stripped cleanly before list assignment");

finish();
