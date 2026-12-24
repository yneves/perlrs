package PasteGrid::Highlight;

use strict;
use warnings;

use constant DEFAULT_CACHE_MAX => 512;

my %LANG_ALIASES = (
    perl       => 'perl',
    pl         => 'perl',
    pm         => 'perl',
    rust       => 'rust',
    rs         => 'rust',
    c          => 'c',
    h          => 'c',
    js         => 'js',
    javascript => 'js',
    mjs        => 'js',
    sql        => 'sql',
    plain      => 'plain',
    text       => 'plain',
    txt        => 'plain',
);

my %LANG_LABELS = (
    perl  => 'Perl 5',
    rust  => 'Rust',
    c     => 'C',
    js    => 'JavaScript',
    sql   => 'SQL',
    plain => 'Plain Text',
);

my %LANG_EXT = (
    perl  => 'pl',
    rust  => 'rs',
    c     => 'c',
    js    => 'js',
    sql   => 'sql',
    plain => 'txt',
);

my %KW_PERL = map { $_ => 1 } qw(
    use no my our local state sub if elsif else unless while until for foreach
    given when default do next last redo goto return die warn eval require
    package bless BEGIN END INIT CHECK UNITCHECK print printf say sprintf
    open close sysopen sysread syswrite sysseek seek read write pack unpack
    push pop shift unshift splice grep map sort reverse split join keys values
    each delete exists defined undef scalar wantarray ref length substr index
    rindex chomp chop lc uc chr ord hex oct int abs time gmtime localtime
    select vec fileno fork waitpid kill exit and or not xor eq ne lt gt le ge cmp
);

my %TY_PERL = map { $_ => 1 } qw(
    STDIN STDOUT STDERR ARGV ARGVOUT DATA SIG INC ENV
    HASH ARRAY SCALAR CODE GLOB REGEXP
);

my %KW_RUST = map { $_ => 1 } qw(
    fn let mut const static pub crate super self Self mod use struct enum trait
    impl for in while loop if else match return break continue as where type
    unsafe extern async await move ref dyn box true false yield
);

my %TY_RUST = map { $_ => 1 } qw(
    u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize f32 f64 bool char str
    String Vec Option Result Some None Ok Err Box Rc Arc Cell RefCell HashMap
    BTreeMap Slice Pin Future Send Sync Copy Clone Debug Display Default
);

my %KW_C = map { $_ => 1 } qw(
    auto break case const continue default do else enum extern for goto if
    inline register restrict return sizeof static struct switch typedef union
    volatile while _Static_assert _Alignof NULL true false
);

my %TY_C = map { $_ => 1 } qw(
    void char short int long float double signed unsigned bool
    size_t ssize_t ptrdiff_t intptr_t uintptr_t off_t time_t pid_t
    int8_t int16_t int32_t int64_t uint8_t uint16_t uint32_t uint64_t
    FILE fd_set socklen_t
);

my %KW_JS = map { $_ => 1 } qw(
    async await break case catch class const continue debugger default delete
    do else export extends finally for from function if import in instanceof
    let new of return static super switch this throw try typeof var void while
    with yield true false null undefined
);

my %TY_JS = map { $_ => 1 } qw(
    Object Array String Number Boolean Symbol BigInt Map Set WeakMap WeakSet
    Promise Date RegExp Error TypeError RangeError Uint8Array ArrayBuffer
    Buffer JSON Math Console URL
);

my %KW_SQL = map { $_ => 1 } qw(
    SELECT FROM WHERE JOIN INNER LEFT RIGHT FULL OUTER CROSS ON AS AND OR NOT
    IN IS NULL LIKE ILIKE BETWEEN CASE WHEN THEN ELSE END GROUP BY ORDER ASC
    DESC HAVING LIMIT OFFSET UNION ALL DISTINCT INSERT INTO VALUES UPDATE SET
    DELETE CREATE ALTER DROP TABLE INDEX VIEW MATERIALIZED PRIMARY KEY FOREIGN
    REFERENCES UNIQUE CHECK DEFAULT CONSTRAINT WITH RECURSIVE OVER PARTITION
    WINDOW ROWS RANGE PRECEDING FOLLOWING CURRENT ROW FILTER EXISTS RETURNING
    BEGIN COMMIT ROLLBACK EXPLAIN ANALYZE VACUUM PRAGMA IF
);

my %TY_SQL = map { $_ => 1 } qw(
    INT INTEGER BIGINT SMALLINT TINYINT SERIAL BIGSERIAL NUMERIC DECIMAL REAL
    FLOAT DOUBLE BOOLEAN BOOL CHAR VARCHAR TEXT BYTEA BLOB JSON JSONB UUID
    DATE TIME TIMESTAMP TIMESTAMPTZ INTERVAL COUNT SUM AVG MIN MAX COALESCE
    NULLIF PERCENTILE_CONT WITHIN NOW EXTRACT
);

sub new {
    my ($class, %args) = @_;
    return bless {
        cache       => {},
        cache_order => [],
        cache_max   => $args{cache_max} || DEFAULT_CACHE_MAX,
        hits        => 0,
        misses      => 0,
    }, $class;
}

sub normalize_lang {
    my ($lang) = @_;
    return 'plain' unless defined $lang;
    my $k = lc($lang);
    $k =~ s/^\s+|\s+$//g;
    return $LANG_ALIASES{$k} || 'plain';
}

sub supported_langs {
    return ('perl', 'rust', 'c', 'js', 'sql', 'plain');
}

sub lang_label {
    my ($lang) = @_;
    my $n = normalize_lang($lang);
    return $LANG_LABELS{$n} || 'Plain Text';
}

sub lang_ext {
    my ($lang) = @_;
    my $n = normalize_lang($lang);
    return $LANG_EXT{$n} || 'txt';
}

sub highlight_cached {
    my ($self, $paste_id, $lang, $code, $crc32) = @_;
    my $norm_lang = normalize_lang($lang);
    my $key = defined($paste_id)
        ? ($paste_id . ':' . $norm_lang . ':' . (defined $crc32 ? $crc32 : length($code)))
        : undef;

    if (defined $key && exists $self->{cache}{$key}) {
        $self->{hits}++;
        return ($self->{cache}{$key}, 1);
    }

    $self->{misses}++;
    my $res = highlight($code, $norm_lang);

    if (defined $key) {
        if (scalar(@{ $self->{cache_order} }) >= $self->{cache_max}) {
            my $old_key = shift @{ $self->{cache_order} };
            delete $self->{cache}{$old_key} if defined $old_key;
        }
        $self->{cache}{$key} = $res;
        push @{ $self->{cache_order} }, $key;
    }

    return ($res, 0);
}

sub evict_paste {
    my ($self, $paste_id) = @_;
    return unless defined $paste_id;
    my $prefix = $paste_id . ':';
    my $plen   = length($prefix);
    my @keep;
    for my $k (@{ $self->{cache_order} }) {
        if (substr($k, 0, $plen) eq $prefix) {
            delete $self->{cache}{$k};
        } else {
            push @keep, $k;
        }
    }
    $self->{cache_order} = \@keep;
}

sub cache_stats {
    my ($self) = @_;
    my $total = $self->{hits} + $self->{misses};
    my $rate  = $total > 0 ? int((($self->{hits} / $total) * 10000.0) + 0.5) / 100.0 : 0;
    return {
        entries   => scalar(keys %{ $self->{cache} }),
        capacity  => $self->{cache_max},
        hits      => $self->{hits},
        misses    => $self->{misses},
        hit_pct   => $rate,
    };
}

sub _esc {
    my ($s) = @_;
    return $s if $s !~ /[&<>"']/;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

# Emit a token that may span multiple lines into per-line HTML buffers
sub _push_token {
    my ($lines_ref, $cls, $raw) = @_;
    if (index($raw, "\n") < 0) {
        my $e = _esc($raw);
        if (defined $cls) {
            $lines_ref->[-1] .= qq{<span class="$cls">$e</span>};
        } else {
            $lines_ref->[-1] .= $e;
        }
        return;
    }

    my @parts = split(/\n/, $raw, -1);
    for my $i (0 .. $#parts) {
        push @$lines_ref, '' if $i > 0;
        my $seg = $parts[$i];
        next if $seg eq '';
        my $e = _esc($seg);
        if (defined $cls) {
            $lines_ref->[-1] .= qq{<span class="$cls">$e</span>};
        } else {
            $lines_ref->[-1] .= $e;
        }
    }
}

# Single-pass lexical highlighter returning { html, lines, tokens, lang }
sub highlight {
    my ($code, $lang) = @_;
    $code = '' unless defined $code;
    if (index($code, "\r") >= 0) {
        $code =~ s/\r\n/\n/g;
        $code =~ s/\r/\n/g;
    }

    my $norm = normalize_lang($lang);
    my @lines = ('');
    my $tok_count = 0;

    if ($norm eq 'plain') {
        _push_token(\@lines, undef, $code);
        $tok_count = scalar(@lines);
    } elsif ($norm eq 'perl') {
        $tok_count = _lex_perl($code, \@lines);
    } elsif ($norm eq 'rust') {
        $tok_count = _lex_rust($code, \@lines);
    } elsif ($norm eq 'c') {
        $tok_count = _lex_c($code, \@lines);
    } elsif ($norm eq 'js') {
        $tok_count = _lex_js($code, \@lines);
    } elsif ($norm eq 'sql') {
        $tok_count = _lex_sql($code, \@lines);
    } else {
        _push_token(\@lines, undef, $code);
        $tok_count = scalar(@lines);
    }

    # Trim trailing phantom empty line if code ended with single newline
    if (@lines > 1 && $lines[-1] eq '' && substr($code, -1) eq "\n") {
        pop @lines;
    }

    my @rows;
    my $ln = 1;
    for my $line_html (@lines) {
        my $cell = $line_html eq '' ? '&nbsp;' : $line_html;
        push @rows, qq{<tr id="L$ln"><td class="ln"><a href="#L$ln">$ln</a></td><td class="lc">$cell</td></tr>};
        $ln++;
    }

    my $html = qq{<table class="code-tbl" cellspacing="0" cellpadding="0"><tbody>\n}
             . join("\n", @rows)
             . qq{\n</tbody></table>};

    return {
        html   => $html,
        lines  => scalar(@lines),
        tokens => $tok_count,
        lang   => $norm,
    };
}

sub _lex_perl {
    my ($src, $lines) = @_;
    my $n   = length($src);
    my $cnt = 0;
    pos($src) = 0;

    while (pos($src) < $n) {
        if ($src =~ /\G([ \t\n]+)/gc) {
            _push_token($lines, undef, $1);
        }
        # Line comment
        elsif ($src =~ /\G(#[^\n]*)/gc) {
            _push_token($lines, 'tk-cm', $1);
            $cnt++;
        }
        # Double-quoted string with escapes
        elsif ($src =~ /\G("(?:\\.|[^"\\])*")/gcs) {
            _push_token($lines, 'tk-str', $1);
            $cnt++;
        }
        # Single-quoted string with escapes
        elsif ($src =~ /\G('(?:\\.|[^'\\])*')/gcs) {
            _push_token($lines, 'tk-str', $1);
            $cnt++;
        }
        # Perl sigil variables: $foo, $#arr, @arr, %hash, $1, $_, $!, $|, $^O
        elsif ($src =~ /\G((?:\$#|\$|\@|%)(?:[A-Za-z_][A-Za-z0-9_:]*|\^[A-Z]|[\d_!|?@\$&`'+*\/\\~=:;,."<>()-]))/gc) {
            _push_token($lines, 'tk-var', $1);
            $cnt++;
        }
        # Numbers (hex, binary, octal, float, underscore-separated)
        elsif ($src =~ /\G(0[xX][0-9a-fA-F_]+|0[bB][01_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?)/gc) {
            _push_token($lines, 'tk-num', $1);
            $cnt++;
        }
        # Identifiers / keywords / builtins
        elsif ($src =~ /\G([A-Za-z_][A-Za-z0-9_]*)/gc) {
            my $w = $1;
            if ($KW_PERL{$w}) {
                _push_token($lines, 'tk-kw', $w);
            } elsif ($TY_PERL{$w}) {
                _push_token($lines, 'tk-ty', $w);
            } else {
                _push_token($lines, undef, $w);
            }
            $cnt++;
        }
        # Multi-char and single-char operators
        elsif ($src =~ /\G(->|=>|::|=~|!~|<=>|==|!=|<=|>=|&&|\|\||\/\/|\.\.\.?|<<|>>|\+=|-=|\*=|\/=|\.=|\+\+|--|[+\-*\/%=!<>&|^~?:])/gc) {
            _push_token($lines, 'tk-op', $1);
            $cnt++;
        }
        else {
            $src =~ /\G(.)/gcs;
            _push_token($lines, undef, $1);
        }
    }
    return $cnt;
}

sub _lex_rust {
    my ($src, $lines) = @_;
    my $n   = length($src);
    my $cnt = 0;
    pos($src) = 0;

    while (pos($src) < $n) {
        if ($src =~ /\G([ \t\n]+)/gc) {
            _push_token($lines, undef, $1);
        }
        # Line comment
        elsif ($src =~ /\G(\/\/[^\n]*)/gc) {
            _push_token($lines, 'tk-cm', $1);
            $cnt++;
        }
        # Block comment
        elsif ($src =~ /\G(\/\*[\s\S]*?(?:\*\/|\z))/gc) {
            _push_token($lines, 'tk-cm', $1);
            $cnt++;
        }
        # Double-quoted string
        elsif ($src =~ /\G("(?:\\.|[^"\\])*")/gcs) {
            _push_token($lines, 'tk-str', $1);
            $cnt++;
        }
        # Char literal
        elsif ($src =~ /\G('(?:\\.|[^'\\])')/gc) {
            _push_token($lines, 'tk-str', $1);
            $cnt++;
        }
        # Lifetime or attribute prefix
        elsif ($src =~ /\G('[A-Za-z_][A-Za-z0-9_]*|#!?\[[^\]]*\])/gc) {
            _push_token($lines, 'tk-var', $1);
            $cnt++;
        }
        # Numbers with optional Rust type suffix
        elsif ($src =~ /\G((?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?)(?:[ui](?:8|16|32|64|128|size)|f(?:32|64))?)/gc) {
            _push_token($lines, 'tk-num', $1);
            $cnt++;
        }
        # Macro invocation like println!, vec!, format!
        elsif ($src =~ /\G([A-Za-z_][A-Za-z0-9_]*!)/gc) {
            _push_token($lines, 'tk-var', $1);
            $cnt++;
        }
        # Identifiers / keywords / types
        elsif ($src =~ /\G([A-Za-z_][A-Za-z0-9_]*)/gc) {
            my $w = $1;
            if ($KW_RUST{$w}) {
                _push_token($lines, 'tk-kw', $w);
            } elsif ($TY_RUST{$w}) {
                _push_token($lines, 'tk-ty', $w);
            } else {
                _push_token($lines, undef, $w);
            }
            $cnt++;
        }
        # Operators
        elsif ($src =~ /\G(::|->|=>|\.\.=|\.\.|==|!=|<=|>=|&&|\|\||<<|>>|\+=|-=|\*=|\/=|\|=|&=|\^=|[+\-*\/%=!<>&|^~?])/gc) {
            _push_token($lines, 'tk-op', $1);
            $cnt++;
        }
        else {
            $src =~ /\G(.)/gcs;
            _push_token($lines, undef, $1);
        }
    }
    return $cnt;
}

sub _lex_c {
    my ($src, $lines) = @_;
    my $n   = length($src);
    my $cnt = 0;
    pos($src) = 0;

    while (pos($src) < $n) {
        if ($src =~ /\G([ \t\n]+)/gc) {
            _push_token($lines, undef, $1);
        }
        # Line comment
        elsif ($src =~ /\G(\/\/[^\n]*)/gc) {
            _push_token($lines, 'tk-cm', $1);
            $cnt++;
        }
        # Block comment
        elsif ($src =~ /\G(\/\*[\s\S]*?(?:\*\/|\z))/gc) {
            _push_token($lines, 'tk-cm', $1);
            $cnt++;
        }
        # Preprocessor directive
        elsif ($src =~ /\G(#[ \t]*[A-Za-z_][A-Za-z0-9_]*)/gc) {
            _push_token($lines, 'tk-var', $1);
            $cnt++;
        }
        # Double-quoted string
        elsif ($src =~ /\G("(?:\\.|[^"\\])*")/gcs) {
            _push_token($lines, 'tk-str', $1);
            $cnt++;
        }
        # Char literal
        elsif ($src =~ /\G('(?:\\.|[^'\\])*')/gc) {
            _push_token($lines, 'tk-str', $1);
            $cnt++;
        }
        # Numeric literals with optional U/L/F suffixes
        elsif ($src =~ /\G((?:0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?:[uUlLfF]{1,3})?)/gc) {
            _push_token($lines, 'tk-num', $1);
            $cnt++;
        }
        # Identifiers / keywords / types
        elsif ($src =~ /\G([A-Za-z_][A-Za-z0-9_]*)/gc) {
            my $w = $1;
            if ($KW_C{$w}) {
                _push_token($lines, 'tk-kw', $w);
            } elsif ($TY_C{$w}) {
                _push_token($lines, 'tk-ty', $w);
            } else {
                _push_token($lines, undef, $w);
            }
            $cnt++;
        }
        # Operators
        elsif ($src =~ /\G(->|==|!=|<=|>=|&&|\|\||<<|>>|\+\+|--|\+=|-=|\*=|\/=|&=|\|=|\^=|[+\-*\/%=!<>&|^~?:])/gc) {
            _push_token($lines, 'tk-op', $1);
            $cnt++;
        }
        else {
            $src =~ /\G(.)/gcs;
            _push_token($lines, undef, $1);
        }
    }
    return $cnt;
}

sub _lex_js {
    my ($src, $lines) = @_;
    my $n   = length($src);
    my $cnt = 0;
    pos($src) = 0;

    while (pos($src) < $n) {
        if ($src =~ /\G([ \t\n]+)/gc) {
            _push_token($lines, undef, $1);
        }
        # Line comment
        elsif ($src =~ /\G(\/\/[^\n]*)/gc) {
            _push_token($lines, 'tk-cm', $1);
            $cnt++;
        }
        # Block comment
        elsif ($src =~ /\G(\/\*[\s\S]*?(?:\*\/|\z))/gc) {
            _push_token($lines, 'tk-cm', $1);
            $cnt++;
        }
        # Double, single, or template literal strings
        elsif ($src =~ /\G("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)/gcs) {
            _push_token($lines, 'tk-str', $1);
            $cnt++;
        }
        # Numbers (incl. BigInt suffix n)
        elsif ($src =~ /\G(0[xX][0-9a-fA-F_]+|0[bB][01_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?n?)/gc) {
            _push_token($lines, 'tk-num', $1);
            $cnt++;
        }
        # Identifiers / keywords / built-in types
        elsif ($src =~ /\G([A-Za-z_\$][A-Za-z0-9_\$]*)/gc) {
            my $w = $1;
            if ($KW_JS{$w}) {
                _push_token($lines, 'tk-kw', $w);
            } elsif ($TY_JS{$w}) {
                _push_token($lines, 'tk-ty', $w);
            } else {
                _push_token($lines, undef, $w);
            }
            $cnt++;
        }
        # Operators
        elsif ($src =~ /\G(===|!==|=>|==|!=|<=|>=|&&|\|\||\?\?|\.\.\.|<<|>>>?|<<=|>>=|\+=|-=|\*=|\/=|\+\+|--|[+\-*\/%=!<>&|^~?:])/gc) {
            _push_token($lines, 'tk-op', $1);
            $cnt++;
        }
        else {
            $src =~ /\G(.)/gcs;
            _push_token($lines, undef, $1);
        }
    }
    return $cnt;
}

sub _lex_sql {
    my ($src, $lines) = @_;
    my $n   = length($src);
    my $cnt = 0;
    pos($src) = 0;

    while (pos($src) < $n) {
        if ($src =~ /\G([ \t\n]+)/gc) {
            _push_token($lines, undef, $1);
        }
        # Line comment --
        elsif ($src =~ /\G(--[^\n]*)/gc) {
            _push_token($lines, 'tk-cm', $1);
            $cnt++;
        }
        # Block comment
        elsif ($src =~ /\G(\/\*[\s\S]*?(?:\*\/|\z))/gc) {
            _push_token($lines, 'tk-cm', $1);
            $cnt++;
        }
        # Single-quoted SQL string (with '' escape)
        elsif ($src =~ /\G('(?:''|[^'])*')/gcs) {
            _push_token($lines, 'tk-str', $1);
            $cnt++;
        }
        # Double-quoted identifier
        elsif ($src =~ /\G("(?:""|[^"])*")/gcs) {
            _push_token($lines, 'tk-var', $1);
            $cnt++;
        }
        # Numbers
        elsif ($src =~ /\G(\d+(?:\.\d+)?)/gc) {
            _push_token($lines, 'tk-num', $1);
            $cnt++;
        }
        # Case-insensitive keywords & SQL types/functions
        elsif ($src =~ /\G([A-Za-z_][A-Za-z0-9_]*)/gc) {
            my $w  = $1;
            my $up = uc($w);
            if ($KW_SQL{$up}) {
                _push_token($lines, 'tk-kw', $w);
            } elsif ($TY_SQL{$up}) {
                _push_token($lines, 'tk-ty', $w);
            } else {
                _push_token($lines, undef, $w);
            }
            $cnt++;
        }
        # Operators
        elsif ($src =~ /\G(::|\|\||<>|!=|<=|>=|[=<>+\-*\/%])/gc) {
            _push_token($lines, 'tk-op', $1);
            $cnt++;
        }
        else {
            $src =~ /\G(.)/gcs;
            _push_token($lines, undef, $1);
        }
    }
    return $cnt;
}

1;
