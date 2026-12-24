use strict;
use warnings;
use mro;

my @destroy_log;

# 1. DFS vs C3 diamond MRO, mro::get_linear_isa, SUPER::, next::method, maybe::next::method
{
    package MroTop;
    sub who { return "Top" }
    sub chain { return ["Top"] }

    package MroLeft;
    our @ISA = ('MroTop');
    sub chain {
        my ($self) = @_;
        return ["Left", @{$self->SUPER::chain()}];
    }

    package MroRight;
    our @ISA = ('MroTop');
    sub who { return "Right" }
    sub chain {
        my ($self) = @_;
        return ["Right", @{$self->SUPER::chain()}];
    }

    package MroDiamondDFS;
    our @ISA = ('MroLeft', 'MroRight');
    sub chain {
        my ($self) = @_;
        return ["DFS", @{$self->SUPER::chain()}];
    }

    # C3 diamond
    package C3Top;
    use mro 'c3';
    sub who { return "C3Top" }
    sub step { return "Top" }
    sub opt_hook { return "OptTop" }

    package C3Left;
    use mro 'c3';
    our @ISA = ('C3Top');
    sub step {
        my ($self) = @_;
        return "Left->" . $self->next::method();
    }

    package C3Right;
    use mro 'c3';
    our @ISA = ('C3Top');
    sub who { return "C3Right" }
    sub step {
        my ($self) = @_;
        return "Right->" . $self->next::method();
    }
    sub opt_hook {
        my ($self) = @_;
        my $nxt = $self->maybe::next::method() // "none";
        return "OptRight($nxt)";
    }

    package C3Diamond;
    use mro 'c3';
    our @ISA = ('C3Left', 'C3Right');
    sub step {
        my ($self) = @_;
        return "Diamond->" . $self->next::method();
    }
    sub only_here {
        my ($self) = @_;
        return $self->maybe::next::method() // "fallback_none";
    }
}

my $dfs_obj = bless {}, 'MroDiamondDFS';
my $c3_obj  = bless {}, 'C3Diamond';
print "mro_dfs=", $dfs_obj->who(), "|", join(">", @{$dfs_obj->chain()}),
    "|isa=", join(",", @{mro::get_linear_isa('MroDiamondDFS')}), "\n";
print "mro_c3=", $c3_obj->who(), "|", $c3_obj->step(),
    "|", $c3_obj->opt_hook(), "|", $c3_obj->only_here(),
    "|isa=", join(",", @{mro::get_linear_isa('C3Diamond')}), "\n";

# 2. UNIVERSAL::isa / can / DOES + AUTOLOAD + DESTROY interaction
{
    package AutoBase;
    our $AUTOLOAD;
    sub new { my ($cls, $id) = @_; bless { id => $id }, $cls }
    sub real_m { return "real:$_[0]->{id}" }
    sub AUTOLOAD {
        my ($self, @args) = @_;
        (my $name = $AUTOLOAD) =~ s/.*:://;
        return "auto:$name(" . join(",", @args) . "):$self->{id}";
    }
    sub DESTROY {
        my ($self) = @_;
        push @destroy_log, "AutoBase:$self->{id}";
    }

    package AutoNoDestroy;
    our $AUTOLOAD;
    sub new { my ($cls, $id) = @_; bless { id => $id }, $cls }
    sub AUTOLOAD {
        my ($self) = @_;
        (my $name = $AUTOLOAD) =~ s/.*:://;
        if ($name eq 'DESTROY') {
            push @destroy_log, "AutoDestroy:$self->{id}";
            return;
        }
        return "nd:$name:$self->{id}";
    }
}
{
    my $ab = AutoBase->new("x1");
    my $nd = AutoNoDestroy->new("x2");
    my $u_isa = UNIVERSAL::isa($ab, 'AutoBase') ? 1 : 0;
    my $u_can = defined(UNIVERSAL::can($ab, 'real_m')) ? 1 : 0;
    my $u_does = $ab->DOES('AutoBase') ? 1 : 0;
    my $u_nope = defined($ab->can('not_there')) ? 1 : 0;
    print "auto=", $ab->real_m(), "|", $ab->ghost(7, 8), "|", $nd->ping(),
        "|univ=$u_isa$u_can$u_does$u_nope\n";
}

# 3. use base / use parent + runtime @ISA mutation invalidating method cache
BEGIN {
    package ParentA;
    sub label { return "from_A" }

    package ParentB;
    sub label { return "from_B" }
}
{
    package ChildBase;
    use base 'ParentA';

    package ChildParent;
    use parent -norequire, 'ParentA';
}
my $cb = bless {}, 'ChildBase';
my $cp = bless {}, 'ChildParent';
my $before = $cb->label() . ":" . $cp->label();
{
    no warnings 'once';
    @ChildBase::ISA = ('ParentB');
}
my $after = $cb->label() . ":" . $cp->label();
print "isa_mut=$before->$after\n";

# 4. Blessed scalar, array, hash, coderef, glob refs
{
    package BlessScalar;
    sub new { my ($c, $v) = @_; my $s = $v; bless \$s, $c }
    sub val { ${$_[0]} }

    package BlessArray;
    sub new { my ($c, @v) = @_; bless \@v, $c }
    sub val { join(":", @{$_[0]}) }

    package BlessHash;
    sub new { my ($c, %v) = @_; bless \%v, $c }
    sub val { $_[0]->{k} }

    package BlessCode;
    sub new { my ($c, $k) = @_; bless sub { $_[0] + $k }, $c }
    sub val { $_[0]->(10) }

    package BlessGlob;
    use Symbol qw(gensym);
    sub new {
        my ($c, $v) = @_;
        my $g = gensym();
        *$g = \$v;
        bless $g, $c;
    }
    sub val { ${*{$_[0]}} }
}
my @blessed = (
    BlessScalar->new("sc"),
    BlessArray->new(1, 2, 3),
    BlessHash->new(k => "hs"),
    BlessCode->new(5),
    BlessGlob->new("gl"),
);
print "blessed=", join("|", map { ref($_) . "=" . $_->val() } @blessed), "\n";

# 5. OO inheritance of use overload
{
    package NumBox;
    use Scalar::Util qw(refaddr);
    my %STATE;
    use overload
        '""'  => sub { my $st = $STATE{refaddr($_[0])}; "Box($st->{v})" },
        '0+'  => sub { $STATE{refaddr($_[0])}->{v} },
        'bool'=> sub { $STATE{refaddr($_[0])}->{v} != 0 },
        '+'   => sub {
            my ($a, $b) = @_;
            my $av = $STATE{refaddr($a)}->{v};
            my $bv = ref($b) ? $STATE{refaddr($b)}->{v} : $b;
            return ref($a)->new($av + $bv);
        },
        '=='  => sub {
            my ($a, $b) = @_;
            my $av = $STATE{refaddr($a)}->{v};
            my $bv = ref($b) ? $STATE{refaddr($b)}->{v} : $b;
            return $av == $bv;
        },
        'cmp' => sub {
            my ($a, $b, $swap) = @_;
            my $av = "$a";
            my $bv = "$b";
            return $swap ? ($bv cmp $av) : ($av cmp $bv);
        },
        '@{}' => sub { $STATE{refaddr($_[0])}->{arr} },
        '%{}' => sub { $STATE{refaddr($_[0])}->{hash} },
        fallback => 1;
    sub new {
        my ($cls, $v) = @_;
        my $x = $v;
        my $self = bless \$x, $cls;
        $STATE{refaddr($self)} = { v => $v, arr => [$v, $v * 2], hash => { n => $v } };
        return $self;
    }
    sub _state { $STATE{refaddr($_[0])} }
    sub DESTROY { delete $STATE{refaddr($_[0])} }

    package SubBox;
    our @ISA = ('NumBox');
    use overload '""' => sub { my $st = $_[0]->_state(); "Sub($st->{v})" };
}
my $nb1 = NumBox->new(5);
my $nb2 = NumBox->new(3);
my $nb_sum = $nb1 + $nb2;
my $sb1 = SubBox->new(0);
my $sb2 = SubBox->new(7);
my $sb_sum = $sb2 + 3;
print "overload=$nb1|" . int($nb1) . "|" . ($nb_sum == 8 ? 1 : 0) . "|" . ($nb1 ? 1 : 0)
    . "|" . join(",", @$nb1) . "|" . $nb1->{n}
    . "|sub=$sb1|" . ($sb1 ? 1 : 0) . "|$sb_sum|" . ref($sb_sum)
    . "|cmp=" . ($nb1 cmp $nb2) . "," . ($sb2 cmp "Sub(7)") . "\n";
print "dlog=", join(",", @destroy_log), "\n";
