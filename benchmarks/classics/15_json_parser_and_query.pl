use strict;
use warnings;

# Classic 15 — Pure Perl 5 Recursive-Descent JSON Parser & Query Engine
# Implements a full \G-anchored JSON parser (objects, arrays, escaped strings,
# numbers, booleans, null) and parses + aggregates 2,000 nested API payloads.

my $src;

sub parse_val;

sub parse_str {
    my $out = "";
    while ($src =~ /\G(?:([^"\\]+)|\\(["\\\/bfnrt]))/gc) {
        if (defined $1) {
            $out .= $1;
        } else {
            my $e = $2;
            $out .= ($e eq 'n') ? "\n"
                  : ($e eq 't') ? "\t"
                  : ($e eq 'r') ? "\r"
                  : $e;
        }
    }
    $src =~ /\G"/gc or die "unterminated string";
    return $out;
}

sub parse_array {
    my @arr;
    $src =~ /\G\s*/gc;
    return \@arr if $src =~ /\G\]/gc;
    while (1) {
        push @arr, parse_val();
        $src =~ /\G\s*/gc;
        last if $src =~ /\G\]/gc;
        $src =~ /\G,/gc or die "expected , or ]";
    }
    return \@arr;
}

sub parse_obj {
    my %obj;
    $src =~ /\G\s*/gc;
    return \%obj if $src =~ /\G\}/gc;
    while (1) {
        $src =~ /\G\s*"/gc or die "expected string key";
        my $k = parse_str();
        $src =~ /\G\s*:\s*/gc or die "expected :";
        $obj{$k} = parse_val();
        $src =~ /\G\s*/gc;
        last if $src =~ /\G\}/gc;
        $src =~ /\G,/gc or die "expected , or }";
    }
    return \%obj;
}

sub parse_val {
    $src =~ /\G\s*/gc;
    return parse_obj()   if $src =~ /\G\{/gc;
    return parse_array() if $src =~ /\G\[/gc;
    return parse_str()   if $src =~ /\G"/gc;
    return 1             if $src =~ /\Gtrue\b/gc;
    return 0             if $src =~ /\Gfalse\b/gc;
    return undef         if $src =~ /\Gnull\b/gc;
    return 0 + $1        if $src =~ /\G(-?\d+(?:\.\d+)?)/gc;
    die "unexpected JSON token at pos " . pos($src);
}

my $total_price = 0;
my $active_cnt = 0;
my $tag_cnt = 0;
my $parsed = 0;

for (my $i = 0; $i < 2000; $i++) {
    my $act = ($i % 3 == 0) ? "false" : "true";
    my $p1  = 10 + ($i % 50);
    my $p2  = 25 + (($i * 3) % 40);
    $src = qq{{"id":$i,"user":"alice_\\"$i\\"","active":$act,"meta":{"region":"us-east","note":null},"items":[{"sku":"A1","qty":2,"price":$p1},{"sku":"B2","qty":1,"price":$p2}],"tags":["perl","rust","json"]}};
    pos($src) = 0;
    my $doc = parse_val();
    $parsed++;
    if ($doc->{active}) {
        $active_cnt++;
        for my $it (@{ $doc->{items} }) {
            $total_price += $it->{qty} * $it->{price};
        }
    }
    $tag_cnt += scalar(@{ $doc->{tags} });
}

print "json parsed=$parsed active=$active_cnt total_price=$total_price tags=$tag_cnt\n";
