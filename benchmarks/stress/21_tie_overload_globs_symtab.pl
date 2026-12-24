use strict;
use warnings;

my @trace;

# 1. TIESCALAR
{
    package TrackedScalar;
    sub TIESCALAR {
        my ($cls, $init) = @_;
        push @trace, "TS:new:$init";
        bless { val => $init }, $cls;
    }
    sub FETCH {
        my ($self) = @_;
        push @trace, "TS:fetch:$self->{val}";
        return $self->{val};
    }
    sub STORE {
        my ($self, $v) = @_;
        push @trace, "TS:store:$v";
        $self->{val} = $v * 2;
    }
    sub UNTIE { push @trace, "TS:untie"; }
    sub DESTROY { push @trace, "TS:destroy"; }
}

{
    tie my $ts, 'TrackedScalar', 5;
    my $a = $ts;
    $ts = 12;
    my $b = $ts;
    my $is_tied = ref(tied($ts));
    untie $ts;
    my $after_untie = defined(tied($ts)) ? 1 : 0;
    print "tiescalar=$a|$b|$is_tied|$after_untie\n";
}

# 2. TIEARRAY (all standard methods)
{
    package TrackedArray;
    sub TIEARRAY {
        my ($cls, @init) = @_;
        bless { data => [@init] }, $cls;
    }
    sub FETCH     { my ($s, $i) = @_; return $s->{data}[$i]; }
    sub STORE     { my ($s, $i, $v) = @_; $s->{data}[$i] = $v; }
    sub FETCHSIZE { my ($s) = @_; return scalar @{$s->{data}}; }
    sub STORESIZE { my ($s, $n) = @_; $#{$s->{data}} = $n - 1; }
    sub PUSH      { my ($s, @v) = @_; push @{$s->{data}}, @v; }
    sub POP       { my ($s) = @_; return pop @{$s->{data}}; }
    sub SHIFT     { my ($s) = @_; return shift @{$s->{data}}; }
    sub UNSHIFT   { my ($s, @v) = @_; unshift @{$s->{data}}, @v; }
    sub SPLICE    { my ($s, $off, $len, @rep) = @_; return splice @{$s->{data}}, $off, $len, @rep; }
    sub EXISTS    { my ($s, $i) = @_; return exists $s->{data}[$i]; }
    sub DELETE    { my ($s, $i) = @_; return delete $s->{data}[$i]; }
    sub CLEAR     { my ($s) = @_; @{$s->{data}} = (); }
}

tie my @ta, 'TrackedArray', 10, 20, 30;
push @ta, 40, 50;
my $popped   = pop @ta;
my $shifted  = shift @ta;
unshift @ta, 5;
my @spliced  = splice @ta, 1, 2, 200, 300;
my $ex_before = exists $ta[2] ? 1 : 0;
my $del_val   = delete $ta[2];
my $ex_after  = exists $ta[2] ? 1 : 0;
$#ta = 4;
my $sz1 = scalar @ta;
my $snapshot = join(",", map { $_ // "U" } @ta);
@ta = ();
my $sz2 = scalar @ta;
print "tiearray=pop:$popped|sh:$shifted|sp:", join(",", @spliced),
      "|ex:$ex_before->$ex_after(del=$del_val)|sz:$sz1->$sz2|snap:$snapshot\n";

# 3. TIEHASH (all standard methods)
{
    package TrackedHash;
    sub TIEHASH {
        my ($cls, %init) = @_;
        bless { h => \%init, keys_cache => [] }, $cls;
    }
    sub FETCH    { my ($s, $k) = @_; return $s->{h}{$k}; }
    sub STORE    { my ($s, $k, $v) = @_; $s->{h}{$k} = $v; }
    sub EXISTS   { my ($s, $k) = @_; return exists $s->{h}{$k}; }
    sub DELETE   { my ($s, $k) = @_; return delete $s->{h}{$k}; }
    sub CLEAR    { my ($s) = @_; %{$s->{h}} = (); }
    sub SCALAR   { my ($s) = @_; return scalar %{$s->{h}}; }
    sub FIRSTKEY {
        my ($s) = @_;
        $s->{keys_cache} = [ sort keys %{$s->{h}} ];
        return shift @{$s->{keys_cache}};
    }
    sub NEXTKEY {
        my ($s, $last) = @_;
        return shift @{$s->{keys_cache}};
    }
}

tie my %th, 'TrackedHash', b => 2, a => 1;
$th{c} = 3;
my $has_b = exists $th{b} ? 1 : 0;
my $del_b = delete $th{b};
my $h_scalar = scalar(%th) ? 1 : 0;
my @hk = keys %th;
my $hv = join(",", map { "$_=$th{$_}" } @hk);
%th = ();
my $h_empty = scalar(%th) ? 1 : 0;
print "tiehash=has:$has_b|del:$del_b|sc:$h_scalar->$h_empty|kv:$hv\n";

# 4. TIEHANDLE
{
    package MemHandle;
    sub TIEHANDLE {
        my ($cls) = @_;
        bless { buf => "", pos => 0, closed => 0 }, $cls;
    }
    sub PRINT {
        my ($s, @args) = @_;
        $s->{buf} .= join("", @args);
        return 1;
    }
    sub PRINTF {
        my ($s, $fmt, @args) = @_;
        $s->{buf} .= sprintf($fmt, @args);
        return 1;
    }
    sub READLINE {
        my ($s) = @_;
        return undef if $s->{pos} >= length($s->{buf});
        my $idx = index($s->{buf}, "\n", $s->{pos});
        if ($idx < 0) {
            my $rest = substr($s->{buf}, $s->{pos});
            $s->{pos} = length($s->{buf});
            return $rest;
        }
        my $line = substr($s->{buf}, $s->{pos}, $idx - $s->{pos} + 1);
        $s->{pos} = $idx + 1;
        return $line;
    }
    sub GETC {
        my ($s) = @_;
        return undef if $s->{pos} >= length($s->{buf});
        return substr($s->{buf}, $s->{pos}++, 1);
    }
    sub CLOSE {
        my ($s) = @_;
        $s->{closed} = 1;
        return 1;
    }
}

tie *MH, 'MemHandle';
print MH "line1\n";
printf MH "n=%03d\n", 7;
my $c1 = getc(MH);
my $l1 = <MH>;
my $l2 = <MH>;
chomp($l1, $l2);
close(MH);
my $mh_closed = tied(*MH)->{closed};
untie *MH;
print "tiehandle=$c1|$l1|$l2|closed=$mh_closed\n";

# 5. use overload
{
    package Vec2;
    my $NEXT_ID = 0;
    my %FIELDS;
    use overload
        '+'        => sub { my ($a, $b) = @_;
                            my ($ax, $ay) = @{$FIELDS{$$a}};
                            my ($bx, $by) = ref($b) ? @{$FIELDS{$$b}} : ($b, $b);
                            return Vec2->new($ax + $bx, $ay + $by); },
        '-'        => sub { my ($a, $b, $swap) = @_;
                            my ($ax, $ay) = @{$FIELDS{$$a}};
                            my ($bx, $by) = ref($b) ? @{$FIELDS{$$b}} : ($b, $b);
                            return $swap ? Vec2->new($bx - $ax, $by - $ay) : Vec2->new($ax - $bx, $ay - $by); },
        '*'        => sub { my ($a, $b) = @_;
                            my ($ax, $ay) = @{$FIELDS{$$a}};
                            return Vec2->new($ax * $b, $ay * $b); },
        '""'       => sub { my ($a) = @_; my ($ax, $ay) = @{$FIELDS{$$a}}; "($ax,$ay)" },
        '0+'       => sub { my ($a) = @_; my ($ax, $ay) = @{$FIELDS{$$a}}; $ax + $ay },
        'bool'     => sub { my ($a) = @_; my ($ax, $ay) = @{$FIELDS{$$a}}; ($ax != 0 || $ay != 0) ? 1 : 0 },
        '<=>'      => sub { my ($a, $b, $swap) = @_;
                            my $va = $FIELDS{$$a}[0] + $FIELDS{$$a}[1];
                            my $vb = ref($b) ? ($FIELDS{$$b}[0] + $FIELDS{$$b}[1]) : $b;
                            return $swap ? ($vb <=> $va) : ($va <=> $vb); },
        'cmp'      => sub { my ($a, $b, $swap) = @_;
                            my $sa = "$a";
                            my $sb = "$b";
                            return $swap ? ($sb cmp $sa) : ($sa cmp $sb); },
        '@{}'      => sub { my ($a) = @_; [ @{$FIELDS{$$a}} ] },
        '%{}'      => sub { my ($a) = @_; { x => $FIELDS{$$a}[0], y => $FIELDS{$$a}[1] } },
        'nomethod' => sub { my ($a, $b, $swap, $op) = @_; return "NOOP:$op"; },
        fallback   => 1;

    sub new {
        my ($cls, $x, $y) = @_;
        my $id = ++$NEXT_ID;
        $FIELDS{$id} = [$x, $y];
        bless \$id, $cls;
    }
    sub DESTROY {
        my ($self) = @_;
        delete $FIELDS{$$self};
    }
}

my $v1 = Vec2->new(3, 4);
my $v2 = Vec2->new(1, 2);
my $v_sum = $v1 + $v2;
my $v_sub = 10 - $v2;
my $v_mul = $v1 * 3;
my $z     = Vec2->new(0, 0);
print "overload=str:$v_sum|sub:$v_sub|mul:$v_mul|num:", int($v1), ":", sprintf("%d", $v1),
      "|bool:", ($v1 ? 1 : 0), ($z ? 1 : 0),
      "|cmp:", ($v1 <=> $v2), ",", ($v2 cmp $v1),
      "|deref:", join(",", @$v1), "|h:", $v1->{x}, ":", $v1->{y},
      "|nomethod:", ($v1 / 2), "\n";

# 6. Typeglob slot assignment & *foo{SLOT}
our $slot_x = 777;
our @slot_a = (11, 22);
our %slot_h = (k => 99);
sub slot_fn { return $_[0] + 100 }

our $tgt;
our @tgt;
our %tgt;
*tgt = \$slot_x;
*tgt = \@slot_a;
*tgt = \%slot_h;
*tgt = \&slot_fn;

$tgt = 888;
push @tgt, 33;
$tgt{m} = 44;

print "globs=${*tgt{SCALAR}}|", join(",", @{*tgt{ARRAY}}), "|",
      join(",", map { "$_=${*tgt{HASH}}{$_}" } sort keys %{*tgt{HASH}}), "|",
      &{*tgt{CODE}}(23), "|orig_x=$slot_x\n";

# 7. Runtime %Pkg:: stash mutation & *{"Pkg::dyn"} = sub { ... }
{
    no strict 'refs';
    *{"DynStash::gen_double"} = sub { return $_[0] * 2 };
    *{"DynStash::gen_triple"} = sub { return $_[0] * 3 };
}
my @stash_syms = sort grep { /^gen_/ } keys %DynStash::;
print "stash=", join(",", @stash_syms), "|", DynStash::gen_double(21), "|", DynStash::gen_triple(14), "\n";
print "trace=", join(";", @trace), "\n";
