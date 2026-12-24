package PlanetWire::XML;

use strict;
use warnings;

my @WDAY = qw(Sun Mon Tue Wed Thu Fri Sat);
my @MON  = qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec);
my %MON_NUM = (
    jan => 1, feb => 2, mar => 3, apr => 4,  may => 5,  jun => 6,
    jul => 7, aug => 8, sep => 9, oct => 10, nov => 11, dec => 12,
);
my %TZ_OFFSETS = (
    UTC => 0,     GMT => 0,     UT  => 0,     Z   => 0,
    EST => -18000, EDT => -14400,
    CST => -21600, CDT => -18000,
    MST => -25200, MDT => -21600,
    PST => -28800, PDT => -25200,
    CET => 3600,   CEST => 7200,
);

# Pure-Perl UTF-8 byte encoder for numeric character references (no Encode module needed)
sub _encode_utf8_cp {
    my ($cp) = @_;
    return '' if !defined $cp || $cp < 0 || $cp > 0x10FFFF;
    if ($cp < 0x80) {
        return chr($cp);
    } elsif ($cp < 0x800) {
        return chr(0xC0 | ($cp >> 6))
             . chr(0x80 | ($cp & 0x3F));
    } elsif ($cp < 0x10000) {
        return chr(0xE0 | ($cp >> 12))
             . chr(0x80 | (($cp >> 6) & 0x3F))
             . chr(0x80 | ($cp & 0x3F));
    } else {
        return chr(0xF0 | ($cp >> 18))
             . chr(0x80 | (($cp >> 12) & 0x3F))
             . chr(0x80 | (($cp >> 6) & 0x3F))
             . chr(0x80 | ($cp & 0x3F));
    }
}

sub _decode_entity {
    my ($ent) = @_;
    my $lc = lc($ent);
    return '&' if $lc eq 'amp';
    return '<' if $lc eq 'lt';
    return '>' if $lc eq 'gt';
    return '"' if $lc eq 'quot';
    return "'" if $lc eq 'apos';
    if ($lc =~ /^#(\d+)$/) {
        return _encode_utf8_cp(int($1));
    }
    if ($lc =~ /^#x([0-9a-f]+)$/) {
        return _encode_utf8_cp(hex($1));
    }
    return "&$ent;";
}

sub unescape_xml {
    my ($str) = @_;
    return '' unless defined $str;
    $str =~ s/&(amp|lt|gt|quot|apos|#\d+|#x[0-9A-Fa-f]+);/_decode_entity($1)/gie;
    return $str;
}

sub escape_xml {
    my ($str) = @_;
    return '' unless defined $str;
    return $str unless $str =~ /[&<>"']/;
    $str =~ s/&/&amp;/g;
    $str =~ s/</&lt;/g;
    $str =~ s/>/&gt;/g;
    $str =~ s/"/&quot;/g;
    $str =~ s/'/&apos;/g;
    return $str;
}

my %UTC_CACHE;
my $UTC_CACHE_SIZE = 0;

sub format_utc {
    my ($epoch) = @_;
    $epoch = int(defined $epoch ? $epoch : CORE::time());
    my $hit = $UTC_CACHE{$epoch};
    return $hit if defined $hit;
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    my $s = sprintf(
        '%04d-%02d-%02dT%02d:%02d:%02dZ',
        $year + 1900, $mon + 1, $mday, $hour, $min, $sec
    );
    if ($UTC_CACHE_SIZE >= 512) {
        %UTC_CACHE = ();
        $UTC_CACHE_SIZE = 0;
    }
    $UTC_CACHE{$epoch} = $s;
    $UTC_CACHE_SIZE++;
    return $s;
}

sub format_rfc822 {
    my ($epoch) = @_;
    $epoch = int(defined $epoch ? $epoch : CORE::time());
    my ($sec, $min, $hour, $mday, $mon, $year, $wday) = gmtime($epoch);
    return sprintf(
        '%s, %02d %s %04d %02d:%02d:%02d GMT',
        $WDAY[$wday], $mday, $MON[$mon], $year + 1900, $hour, $min, $sec
    );
}

# Pure-Perl UTC civil date (Y, M, D, h, m, s) -> Unix epoch (Howard Hinnant algorithm)
sub _ymd_hms_to_epoch {
    my ($y, $m, $d, $hh, $mm, $ss) = @_;
    $y -= ($m <= 2) ? 1 : 0;
    my $era = int(($y >= 0 ? $y : $y - 399) / 400);
    my $yoe = $y - $era * 400;
    my $mp  = $m + ($m > 2 ? -3 : 9);
    my $doy = int((153 * $mp + 2) / 5) + $d - 1;
    my $doe = $yoe * 365 + int($yoe / 4) - int($yoe / 100) + $doy;
    my $days = $era * 146097 + $doe - 719468;
    return $days * 86400 + $hh * 3600 + $mm * 60 + $ss;
}

sub parse_feed_date {
    my ($raw) = @_;
    return 0 if !defined $raw || $raw eq '';
    my $s = $raw;
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;

    # ISO 8601 / RFC 3339: 2000-11-14T18:30:00Z or 2000-11-14T18:30:00-05:00
    if ($s =~ /^(\d{4})-(\d{2})-(\d{2})(?:[T\s](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$/i) {
        my ($y, $mo, $d) = (int($1), int($2), int($3));
        my $hh = (defined $4 && $4 ne '') ? int($4) : 0;
        my $mm = (defined $5 && $5 ne '') ? int($5) : 0;
        my $ss = (defined $6 && $6 ne '') ? int($6) : 0;
        my $tz = (defined $7 && $7 ne '') ? $7      : 'Z';
        my $epoch = _ymd_hms_to_epoch($y, $mo, $d, $hh, $mm, $ss);
        if ($tz =~ /^([+-])(\d{2}):?(\d{2})$/) {
            my $sign = ($1 eq '+') ? 1 : -1;
            $epoch -= $sign * (int($2) * 3600 + int($3) * 60);
        }
        return $epoch;
    }

    # RFC 822 / RFC 2822: Tue, 14 Nov 2000 18:30:00 GMT (or +0000 / -0500 / EST)
    if ($s =~ /^(?:[A-Za-z]{3},\s*)?(\d{1,2})\s+([A-Za-z]{3})\s+(\d{2,4})\s+(\d{2}):(\d{2})(?::(\d{2}))?(?:\s+([+-]\d{4}|[A-Za-z]{1,5}))?/) {
        my ($d, $mon_str, $y, $hh, $mm) = (int($1), lc($2), int($3), int($4), int($5));
        my $ss = (defined $6 && $6 ne '') ? int($6) : 0;
        my $tz = (defined $7 && $7 ne '') ? uc($7)  : 'GMT';
        my $mo = $MON_NUM{$mon_str} || 1;
        $y += ($y < 70 ? 2000 : 1900) if $y < 100;
        my $epoch = _ymd_hms_to_epoch($y, $mo, $d, $hh, $mm, $ss);
        if ($tz =~ /^([+-])(\d{2})(\d{2})$/) {
            my $sign = ($1 eq '+') ? 1 : -1;
            $epoch -= $sign * (int($2) * 3600 + int($3) * 60);
        } elsif (exists $TZ_OFFSETS{$tz}) {
            $epoch -= $TZ_OFFSETS{$tz};
        }
        return $epoch;
    }

    return 0;
}

sub _parse_attrs {
    my ($raw) = @_;
    my %attrs;
    return \%attrs if !defined $raw || $raw eq '';
    while ($raw =~ /([A-Za-z_][\w:.-]*)\s*=\s*("[^"]*"|'[^']*')/g) {
        my $k = lc($1);
        my $v = substr($2, 1, length($2) - 2);
        $attrs{$k} = unescape_xml($v);
    }
    return \%attrs;
}

# Find closing '>' of an XML start tag while respecting single/double quoted attributes
sub _find_tag_end {
    my ($xml_ref, $start, $len) = @_;
    my $i = $start;
    my $quote = '';
    while ($i < $len) {
        my $ch = substr($$xml_ref, $i, 1);
        if ($quote ne '') {
            $quote = '' if $ch eq $quote;
        } else {
            if ($ch eq '"' || $ch eq "'") {
                $quote = $ch;
            } elsif ($ch eq '>') {
                return $i;
            }
        }
        $i++;
    }
    return -1;
}

# Zero-dependency single-pass O(n) streaming/event XML tokenizer
sub parse_xml_events {
    my ($xml, $cb) = @_;
    return 0 if !defined $xml || $xml eq '';
    $cb ||= {};

    my $on_start = $cb->{on_start};
    my $on_end   = $cb->{on_end};
    my $on_text  = $cb->{on_text};
    my $on_cdata = $cb->{on_cdata};

    # Strip optional UTF-8 BOM
    $xml =~ s/^\xEF\xBB\xBF//;

    my $len = length($xml);
    my $pos = 0;

    while ($pos < $len) {
        my $lt = index($xml, '<', $pos);
        if ($lt < 0) {
            if ($on_text && $pos < $len) {
                $on_text->(unescape_xml(substr($xml, $pos)));
            }
            last;
        }
        if ($lt > $pos) {
            if ($on_text) {
                $on_text->(unescape_xml(substr($xml, $pos, $lt - $pos)));
            }
            $pos = $lt;
        }

        # Now at '<'
        if (substr($xml, $pos, 4) eq '<!--') {
            my $end = index($xml, '-->', $pos + 4);
            if ($end < 0) {
                last;
            }
            $pos = $end + 3;
            next;
        }

        if (substr($xml, $pos, 9) eq '<![CDATA[') {
            my $end = index($xml, ']]>', $pos + 9);
            if ($end < 0) {
                $on_cdata->(substr($xml, $pos + 9)) if $on_cdata;
                last;
            }
            $on_cdata->(substr($xml, $pos + 9, $end - ($pos + 9))) if $on_cdata;
            $pos = $end + 3;
            next;
        }

        my $two = substr($xml, $pos, 2);
        if ($two eq '<?') {
            my $end = index($xml, '?>', $pos + 2);
            if ($end < 0) {
                last;
            }
            $pos = $end + 2;
            next;
        }

        if ($two eq '<!') {
            my $end = index($xml, '>', $pos + 2);
            if ($end < 0) {
                last;
            }
            $pos = $end + 1;
            next;
        }

        if ($two eq '</') {
            my $end = index($xml, '>', $pos + 2);
            if ($end < 0) {
                last;
            }
            my $raw_end = substr($xml, $pos + 2, $end - ($pos + 2));
            $raw_end =~ s/^\s+//;
            $raw_end =~ s/\s+$//;
            if ($raw_end ne '' && $on_end) {
                $on_end->(lc($raw_end));
            }
            $pos = $end + 1;
            next;
        }

        # Opening or self-closing tag
        my $end = _find_tag_end(\$xml, $pos + 1, $len);
        if ($end < 0) {
            $on_text->(substr($xml, $pos, 1)) if $on_text;
            $pos++;
            next;
        }

        my $inside = substr($xml, $pos + 1, $end - ($pos + 1));
        $pos = $end + 1;

        my $self_closing = 0;
        if ($inside =~ s/\/\s*$//) {
            $self_closing = 1;
        }

        if ($inside =~ /^([A-Za-z_][\w:.-]*)(.*)$/s) {
            my $tag   = lc($1);
            my $rest  = defined $2 ? $2 : '';
            my $attrs = ($rest =~ /=/) ? _parse_attrs($rest) : {};
            $on_start->($tag, $attrs, $self_closing) if $on_start;
            if ($self_closing && $on_end) {
                $on_end->($tag);
            }
        }
    }

    return 1;
}

sub _trim {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;
    return $s;
}

# Streaming RSS 2.0 / RSS 1.0 (RDF) / Atom 1.0 feed parser
sub parse_feed {
    my ($xml) = @_;
    return undef if !defined $xml || $xml eq '';

    my $format = '';
    my %channel = (
        title       => '',
        link        => '',
        self_url    => '',
        description => '',
        updated     => '',
        language    => 'en',
    );
    my @items;

    my @stack;
    my $in_channel = 0;
    my $in_item    = 0;
    my $cur_item   = undef;
    my $cur_text   = '';
    my $capture    = 0;

    my $start_capture = sub {
        $cur_text = '';
        $capture  = 1;
    };

    parse_xml_events($xml, {
        on_start => sub {
            my ($tag, $attrs, $self_closing) = @_;
            push @stack, $tag;
            my $parent = (@stack >= 2) ? $stack[-2] : '';

            if (!$format) {
                if ($tag eq 'rss' || $tag eq 'rdf:rdf' || $tag eq 'channel') {
                    $format = 'rss';
                } elsif ($tag eq 'feed') {
                    $format = 'atom';
                    $in_channel = 1;
                }
            }

            if ($format eq 'rss') {
                if ($tag eq 'channel') {
                    $in_channel = 1;
                    return;
                }
                if ($tag eq 'item') {
                    $in_item = 1;
                    $cur_item = {
                        guid            => '',
                        title           => '',
                        link            => '',
                        author          => '',
                        published_raw   => '',
                        published_epoch => 0,
                        summary         => '',
                        content         => '',
                        categories      => [],
                    };
                    return;
                }
                if ($in_item) {
                    if ($tag eq 'title' || $tag eq 'link' || $tag eq 'guid'
                        || $tag eq 'description' || $tag eq 'content:encoded'
                        || $tag eq 'author' || $tag eq 'dc:creator'
                        || $tag eq 'pubdate' || $tag eq 'dc:date'
                        || $tag eq 'category')
                    {
                        $start_capture->();
                    }
                } elsif ($in_channel) {
                    if ($tag eq 'atom:link' && ($attrs->{rel} || '') eq 'self' && $attrs->{href}) {
                        $channel{self_url} = $attrs->{href};
                    } elsif ($parent eq 'channel' && ($tag eq 'title' || $tag eq 'link'
                             || $tag eq 'description' || $tag eq 'language'
                             || $tag eq 'lastbuilddate' || $tag eq 'pubdate'))
                    {
                        $start_capture->();
                    }
                }
            } elsif ($format eq 'atom') {
                if ($tag eq 'entry') {
                    $in_item = 1;
                    $cur_item = {
                        guid            => '',
                        title           => '',
                        link            => '',
                        author          => '',
                        published_raw   => '',
                        published_epoch => 0,
                        summary         => '',
                        content         => '',
                        categories      => [],
                    };
                    return;
                }
                if ($in_item) {
                    if ($tag eq 'link' && $attrs->{href}) {
                        my $rel = lc($attrs->{rel} || 'alternate');
                        if ($rel eq 'alternate' || $cur_item->{link} eq '') {
                            $cur_item->{link} = $attrs->{href};
                        }
                    } elsif ($tag eq 'category') {
                        my $term = defined $attrs->{label} ? $attrs->{label} : $attrs->{term};
                        if (defined $term && $term ne '') {
                            push @{ $cur_item->{categories} }, $term;
                        }
                    } elsif ($tag eq 'title' || $tag eq 'id' || $tag eq 'summary'
                             || $tag eq 'content' || $tag eq 'published'
                             || $tag eq 'updated'
                             || ($tag eq 'name' && $parent eq 'author'))
                    {
                        $start_capture->();
                    }
                } elsif ($in_channel) {
                    if ($tag eq 'link' && $attrs->{href}) {
                        my $rel = lc($attrs->{rel} || 'alternate');
                        if ($rel eq 'self') {
                            $channel{self_url} = $attrs->{href};
                        } elsif ($rel eq 'alternate' || $channel{link} eq '') {
                            $channel{link} = $attrs->{href};
                        }
                    } elsif ($parent eq 'feed' && ($tag eq 'title' || $tag eq 'subtitle'
                             || $tag eq 'tagline' || $tag eq 'updated'))
                    {
                        $start_capture->();
                    }
                }
            }
        },
        on_text => sub {
            my ($txt) = @_;
            $cur_text .= $txt if $capture;
        },
        on_cdata => sub {
            my ($txt) = @_;
            $cur_text .= $txt if $capture;
        },
        on_end => sub {
            my ($tag) = @_;
            my $parent = (@stack >= 2) ? $stack[-2] : '';

            if ($format eq 'rss') {
                if ($tag eq 'item' && $in_item) {
                    if ($cur_item->{content} eq '' && $cur_item->{summary} ne '') {
                        $cur_item->{content} = $cur_item->{summary};
                    }
                    if ($cur_item->{summary} eq '' && $cur_item->{content} ne '') {
                        $cur_item->{summary} = _make_excerpt($cur_item->{content});
                    }
                    if ($cur_item->{guid} eq '') {
                        $cur_item->{guid} = $cur_item->{link} ne '' ? $cur_item->{link} : $cur_item->{title};
                    }
                    push @items, $cur_item if $cur_item->{title} ne '' || $cur_item->{link} ne '';
                    $cur_item = undef;
                    $in_item  = 0;
                    $capture  = 0;
                } elsif ($tag eq 'channel') {
                    $in_channel = 0;
                    $capture    = 0;
                } elsif ($in_item && $capture) {
                    my $val = _trim($cur_text);
                    if ($tag eq 'title') {
                        $cur_item->{title} = $val;
                    } elsif ($tag eq 'link') {
                        $cur_item->{link} = $val;
                    } elsif ($tag eq 'guid') {
                        $cur_item->{guid} = $val;
                    } elsif ($tag eq 'description') {
                        $cur_item->{summary} = $val;
                    } elsif ($tag eq 'content:encoded') {
                        $cur_item->{content} = $val;
                    } elsif ($tag eq 'dc:creator' || $tag eq 'author') {
                        $cur_item->{author} = $val if $val ne '';
                    } elsif ($tag eq 'pubdate' || $tag eq 'dc:date') {
                        if ($cur_item->{published_raw} eq '' && $val ne '') {
                            $cur_item->{published_raw}   = $val;
                            $cur_item->{published_epoch} = parse_feed_date($val);
                        }
                    } elsif ($tag eq 'category') {
                        push @{ $cur_item->{categories} }, $val if $val ne '';
                    }
                    $capture = 0;
                } elsif ($in_channel && $parent eq 'channel' && $capture) {
                    my $val = _trim($cur_text);
                    if ($tag eq 'title') {
                        $channel{title} = $val;
                    } elsif ($tag eq 'link') {
                        $channel{link} = $val;
                    } elsif ($tag eq 'description') {
                        $channel{description} = $val;
                    } elsif ($tag eq 'language') {
                        $channel{language} = $val;
                    } elsif ($tag eq 'lastbuilddate' || $tag eq 'pubdate') {
                        $channel{updated} = $val;
                    }
                    $capture = 0;
                }
            } elsif ($format eq 'atom') {
                if ($tag eq 'entry' && $in_item) {
                    if ($cur_item->{content} eq '' && $cur_item->{summary} ne '') {
                        $cur_item->{content} = $cur_item->{summary};
                    }
                    if ($cur_item->{summary} eq '' && $cur_item->{content} ne '') {
                        $cur_item->{summary} = _make_excerpt($cur_item->{content});
                    }
                    if ($cur_item->{guid} eq '') {
                        $cur_item->{guid} = $cur_item->{link} ne '' ? $cur_item->{link} : $cur_item->{title};
                    }
                    push @items, $cur_item if $cur_item->{title} ne '' || $cur_item->{link} ne '';
                    $cur_item = undef;
                    $in_item  = 0;
                    $capture  = 0;
                } elsif ($in_item && $capture) {
                    my $val = _trim($cur_text);
                    if ($tag eq 'title') {
                        $cur_item->{title} = $val;
                    } elsif ($tag eq 'id') {
                        $cur_item->{guid} = $val;
                    } elsif ($tag eq 'summary') {
                        $cur_item->{summary} = $val;
                    } elsif ($tag eq 'content') {
                        $cur_item->{content} = $val;
                    } elsif ($tag eq 'name' && $parent eq 'author') {
                        $cur_item->{author} = $val if $val ne '';
                    } elsif ($tag eq 'published' || $tag eq 'updated') {
                        if ($cur_item->{published_raw} eq '' || $tag eq 'published') {
                            $cur_item->{published_raw}   = $val;
                            $cur_item->{published_epoch} = parse_feed_date($val);
                        }
                    }
                    $capture = 0;
                } elsif ($in_channel && $parent eq 'feed' && $capture) {
                    my $val = _trim($cur_text);
                    if ($tag eq 'title') {
                        $channel{title} = $val;
                    } elsif ($tag eq 'subtitle' || $tag eq 'tagline') {
                        $channel{description} = $val;
                    } elsif ($tag eq 'updated') {
                        $channel{updated} = $val;
                    }
                    $capture = 0;
                }
            }

            pop @stack if @stack && $stack[-1] eq $tag;
        },
    });

    return undef if !$format || ($channel{title} eq '' && !@items);

    return {
        format  => $format,
        channel => \%channel,
        items   => \@items,
    };
}

sub _make_excerpt {
    my ($html) = @_;
    my $plain = $html;
    $plain =~ s/<[^>]+>/ /g;
    $plain =~ s/\s+/ /g;
    $plain =~ s/^\s+//;
    $plain =~ s/\s+$//;
    if (length($plain) > 260) {
        $plain = substr($plain, 0, 257) . '...';
    }
    return $plain;
}

sub _cdata_safe {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/\]\]>/]]]]><![CDATA[>/g;
    return $s;
}

sub emit_rss {
    my ($meta, $items) = @_;
    $meta  ||= {};
    $items ||= [];

    my $title = escape_xml($meta->{title} || 'PlanetWire Aggregator');
    my $link  = escape_xml($meta->{link}  || 'http://127.0.0.1:8084/');
    my $desc  = escape_xml($meta->{description} || 'Aggregated RSS 2.0 & Atom 1.0 wire stream');
    my $build = format_rfc822($meta->{updated_epoch} || CORE::time());

    my $out = qq{<?xml version="1.0" encoding="UTF-8"?>\n}
            . qq{<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:content="http://purl.org/rss/1.0/modules/content/">\n}
            . qq{  <channel>\n}
            . qq{    <title>$title</title>\n}
            . qq{    <link>$link</link>\n}
            . qq{    <description>$desc</description>\n}
            . qq{    <language>en-us</language>\n}
            . qq{    <generator>PlanetWire 1.0 (Classic Perl 5)</generator>\n}
            . qq{    <lastBuildDate>$build</lastBuildDate>\n};

    for my $it (@$items) {
        my $it_title  = escape_xml($it->{title} || '(untitled)');
        my $it_link   = escape_xml($it->{link}  || $link);
        my $it_guid   = escape_xml($it->{guid}  || "urn:planetwire:item:$it->{id}");
        my $it_author = escape_xml($it->{author} || $it->{feed_title} || 'Unknown');
        my $it_pub    = format_rfc822($it->{published_at} || $it->{ingested_at} || CORE::time());
        my $it_desc   = _cdata_safe($it->{summary} ne '' ? $it->{summary} : $it->{content});
        my $it_body   = _cdata_safe($it->{content} ne '' ? $it->{content} : $it->{summary});
        my $feed_name = escape_xml($it->{feed_title} || '');

        $out .= qq{    <item>\n}
              . qq{      <title>$it_title</title>\n}
              . qq{      <link>$it_link</link>\n}
              . qq{      <guid isPermaLink="false">$it_guid</guid>\n}
              . qq{      <dc:creator>$it_author</dc:creator>\n}
              . qq{      <pubDate>$it_pub</pubDate>\n};
        if ($feed_name ne '') {
            $out .= qq{      <category>$feed_name</category>\n};
        }
        if ($it->{categories} && ref($it->{categories}) eq 'ARRAY') {
            for my $cat (@{ $it->{categories} }) {
                next if !defined $cat || $cat eq '';
                $out .= '      <category>' . escape_xml($cat) . "</category>\n";
            }
        }
        $out .= qq{      <description><![CDATA[$it_desc]]></description>\n}
              . qq{      <content:encoded><![CDATA[$it_body]]></content:encoded>\n}
              . qq{    </item>\n};
    }

    $out .= qq{  </channel>\n}
          . qq{</rss>\n};
    return $out;
}

sub emit_opml {
    my ($meta, $feeds) = @_;
    $meta  ||= {};
    $feeds ||= [];

    my $title   = escape_xml($meta->{title} || 'PlanetWire Subscriptions');
    my $created = format_rfc822($meta->{updated_epoch} || CORE::time());

    my $out = qq{<?xml version="1.0" encoding="UTF-8"?>\n}
            . qq{<opml version="1.0">\n}
            . qq{  <head>\n}
            . qq{    <title>$title</title>\n}
            . qq{    <dateCreated>$created</dateCreated>\n}
            . qq{  </head>\n}
            . qq{  <body>\n}
            . qq{    <outline text="PlanetWire Tech Feeds" title="PlanetWire Tech Feeds">\n};

    for my $f (@$feeds) {
        my $ftitle   = escape_xml($f->{title} || $f->{slug});
        my $xml_url  = escape_xml($f->{feed_url} || $f->{site_url} || '');
        my $html_url = escape_xml($f->{site_url} || '');
        my $desc     = escape_xml($f->{description} || '');
        $out .= qq{      <outline text="$ftitle" title="$ftitle" type="rss" xmlUrl="$xml_url" htmlUrl="$html_url" description="$desc"/>\n};
    }

    $out .= qq{    </outline>\n}
          . qq{  </body>\n}
          . qq{</opml>\n};
    return $out;
}

1;
