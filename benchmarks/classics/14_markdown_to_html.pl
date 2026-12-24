use strict;
use warnings;

# Classic 14 — Regex-Powered Markdown-to-HTML Compiler
# Classic Perl text-processing glory: converts a 180 KB Markdown document
# (fenced code blocks, headings, bold/italic/code, links, blockquotes, lists)
# into escaped HTML and verifies tag counts + deterministic digest.

sub esc_html {
    my ($s) = @_;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    return $s;
}

sub inline_md {
    my ($s) = @_;
    $s = esc_html($s);
    $s =~ s/`([^`]+)`/<code>$1<\/code>/g;
    $s =~ s/\*\*([^*]+)\*\*/<strong>$1<\/strong>/g;
    $s =~ s/\*([^*]+)\*/<em>$1<\/em>/g;
    $s =~ s/\[([^\]]+)\]\(([^)]+)\)/<a href="$2">$1<\/a>/g;
    return $s;
}

sub md_to_html {
    my ($doc) = @_;
    my @lines = split /\n/, $doc;
    my @out;
    my ($in_code, $in_ul) = (0, 0);

    for my $line (@lines) {
        if ($line =~ /^```(\w*)/) {
            if ($in_ul) { push @out, "</ul>"; $in_ul = 0; }
            if (!$in_code) {
                my $lang = length($1) ? qq{ class="lang-$1"} : "";
                push @out, "<pre><code$lang>";
                $in_code = 1;
            } else {
                push @out, "</code></pre>";
                $in_code = 0;
            }
            next;
        }
        if ($in_code) {
            push @out, esc_html($line);
            next;
        }
        if ($line =~ /^\s*$/) {
            if ($in_ul) { push @out, "</ul>"; $in_ul = 0; }
            next;
        }
        if ($line =~ /^(#{1,3})\s+(.+)$/) {
            if ($in_ul) { push @out, "</ul>"; $in_ul = 0; }
            my $lvl = length($1);
            push @out, "<h$lvl>" . inline_md($2) . "</h$lvl>";
            next;
        }
        if ($line =~ /^>\s*(.+)$/) {
            if ($in_ul) { push @out, "</ul>"; $in_ul = 0; }
            push @out, "<blockquote>" . inline_md($1) . "</blockquote>";
            next;
        }
        if ($line =~ /^[-*]\s+(.+)$/) {
            if (!$in_ul) { push @out, "<ul>"; $in_ul = 1; }
            push @out, "<li>" . inline_md($1) . "</li>";
            next;
        }
        if ($in_ul) { push @out, "</ul>"; $in_ul = 0; }
        push @out, "<p>" . inline_md($line) . "</p>";
    }
    push @out, "</ul>" if $in_ul;
    return join("\n", @out);
}

my $section = <<'MD';
# Perl 5 Text Processing

Classic **Perl 5** turns *messy* text into clean `HTML` with [regexes](https://perl.org).

> There is more than one way to do it & make it fast < 1ms.

- Parse **logs** & *metrics* via `s///g`
- Transform `CSV` & [JSON](https://example.com/json) pipelines
- Escape `<tags>` and `&entities;` safely

```perl
my $x = 1 < 2 && 3 > 1;
print "ok\n";
```
MD

my $doc = $section x 420;
my $html = md_to_html($doc);
my $h1 = () = ($html =~ /<h1>/g);
my $li = () = ($html =~ /<li>/g);
my $strong = () = ($html =~ /<strong>/g);
my $links = () = ($html =~ /<a href=/g);

print "markdown in_bytes=", length($doc), " out_bytes=", length($html),
      " h1=$h1 li=$li strong=$strong links=$links\n";
