use strict;
use warnings;
use utf8;
binmode STDOUT, ':utf8';

# 1. Nested lookahead / lookbehind (?=...) (?!...) (?<=...) (?<!...)
my $la_s = "pre_alpha1 pre_alpha2 pre_beta3 bad_alpha4 pre_gamma99";
my @la_hits;
while ($la_s =~ /(?<=pre_)(?=(?:alpha|gamma)(?!2\b))([a-z]+\d+)/g) {
    push @la_hits, $1;
}
my @lb_hits = ("x123 y123 z123" =~ /(?<!x)(?<=y|z)(\d+)/g);
print "look=", join(",", @la_hits), "|", join(",", @lb_hits), "\n";

# 2. Backreferences (\1, \g{1}, \g{-1}, \k<name>) & named captures (%+, %-)
my $br_s = "aa bb xyxy 1212 foo=foo";
my @br1 = ($br_s =~ /\b(\w+)\g{1}\b/g);
my @br2 = ("ab-ba cd-cd ef-fe" =~ /(\w)(\w)-\g{-1}\g{-2}/g);
my @br_pairs;
for (my $i = 0; $i < @br2; $i += 2) {
    push @br_pairs, "$br2[$i]$br2[$i+1]";
}
my $named_s = "k=10; v=abc; k=20; x=99";
my @named_out;
if ($named_s =~ /(?<tag>[a-z]+)=(?<val>\d+).*?(?<tag>[a-z]+)=(?<val>[a-z]+).*?\k<tag>=\d+/) {
    my $plus = "$+{tag}:$+{val}";
    my $mt = join(",", @{$-{tag}});
    my $mv = join(",", @{$-{val}});
    push @named_out, "$plus|tags=$mt|vals=$mv";
}
print "backref=", join(",", @br1), "|", join(",", @br_pairs), "|", join(";", @named_out), "\n";

# 3. Non-greedy quantifiers (*?, +?, ??, {m,n}?)
my $ng = "<tag1>a</tag1><tag2>bb</tag2>";
my @ng_tags = ($ng =~ /<(.*?)>/g);
my $ng_plus = ($ng =~ /<(t.+?)>/) ? $1 : "";
my $ng_opt  = ("ab" =~ /(a??)(ab)/) ? "$1:$2" : "";
my $ng_rng  = ("aaaaa" =~ /(a{2,4}?)/) ? $1 : "";
print "nongreedy=", join(",", @ng_tags), "|$ng_plus|$ng_opt|$ng_rng\n";

# 4. Atomic (?>...) and possessive *+, ++
my $atom_fail = ("aaab" =~ /(?>a+)ab/) ? 1 : 0;
my $atom_ok   = ("aaab" =~ /(?>a+)b/)  ? 1 : 0;
my $poss_fail1 = ("aaab" =~ /a++ab/) ? 1 : 0;
my $poss_fail2 = ("aaab" =~ /a*+ab/) ? 1 : 0;
my $poss_ok    = ("aaab" =~ /a++b/)  ? 1 : 0;
print "atomic=$atom_fail$atom_ok$poss_fail1$poss_fail2$poss_ok\n";

# 5. /x whitespace and comments
my $rx_x = qr/
    ^ \s*
    (?<word>[a-z]+)   # leading word
    \s* \# \s*        # literal hash
    (\d{2,4})         # 2 to 4 digits
    \s* $
/x;
my $x_hit = ("  hello # 2025  " =~ $rx_x) ? "$+{word}:$2" : "miss";
print "xmode=$x_hit\n";

# 6. Unicode properties (\p{Lu}, \p{Ll}, \p{Nd}, \p{Alphabetic}) and \w/\d/\s on UTF-8
my $uni = "Café 42 Αβγ ９";
my @up_lu = ($uni =~ /(\p{Lu})/g);
my @up_ll = ($uni =~ /(\p{Ll})/g);
my @up_nd = ($uni =~ /(\p{Nd})/g);
my @up_al = ($uni =~ /(\p{Alphabetic}+)/g);
my @u_w   = ($uni =~ /(\w+)/g);
my @u_d   = ($uni =~ /(\d+)/g);
my @u_s   = ($uni =~ /(\s+)/g);
print "uni=Lu:" . join("", @up_lu)
    . "|Ll:" . join("", @up_ll)
    . "|Nd:" . join("", @up_nd)
    . "|Al:" . join(",", @up_al)
    . "|w:" . join(",", @u_w)
    . "|d:" . join(",", @u_d)
    . "|scnt:" . scalar(@u_s) . "\n";

# 7. \G + per-scalar pos($s) + /gc alternation across interleaved scalars
my $sa = "a1 b22 c333";
my $sb = "x9 y88 z777";
pos($sa) = 0;
pos($sb) = 0;
my @inter;
for my $step (1 .. 6) {
    my $target = ($step % 2 == 1) ? \$sa : \$sb;
    if ($$target =~ /\G([a-z]+)(\d+)/gc) {
        push @inter, "$1:$2@" . pos($$target);
    } elsif ($$target =~ /\G\s+/gc) {
        $$target =~ /\G([a-z]+)(\d+)/gc;
        push @inter, "$1:$2@" . pos($$target);
    }
}
my $fail_gc = ($sa =~ /\GNOPE/gc) ? 1 : 0;
my $kept_pos = pos($sa);
print "pos=", join(",", @inter), "|keep=$fail_gc:$kept_pos\n";

# 8. s///e and s///ee
my $se_str = "x=3 y=7 z=10";
$se_str =~ s/([a-z])=(\d+)/"$1:" . ($2 * $2)/ge;
my $x_val = 11;
my $y_val = 22;
my $see_str = 'sum=$x_val+$y_val prod=$x_val*2';
$see_str =~ s/(\$[a-z_]+(?:\s*[+*]\s*(?:\$[a-z_]+|\d+)))/$1/gee;
print "eval_s=$se_str|$see_str\n";
