use strict;
use warnings;

my @events;

{
    package Root;
    sub new {
        my ($cls, $name) = @_;
        bless { name => $name, log => [] }, $cls;
    }
    sub tag { return "Root:$_[0]->{name}" }
    sub chain { return "Root" }
    sub DESTROY {
        my ($self) = @_;
        push @events, "DESTROY:" . ref($self) . ":$self->{name}";
    }
}

{
    package Left;
    our @ISA = ('Root');
    sub left_only { return "L:$_[0]->{name}" }
    sub chain { my ($self) = @_; return "Left->" . $self->SUPER::chain() }
}

{
    package Right;
    our @ISA = ('Root');
    sub right_only { return "R:$_[0]->{name}" }
    sub tag { return "Right:$_[0]->{name}" }
    sub chain { my ($self) = @_; return "Right->" . $self->SUPER::chain() }
}

{
    package Diamond;
    our @ISA = ('Left', 'Right');
    our $AUTOLOAD;
    sub chain { my ($self) = @_; return "Diamond->" . $self->SUPER::chain() }
    sub AUTOLOAD {
        my ($self, @args) = @_;
        my $method = $AUTOLOAD;
        $method =~ s/.*:://;
        return "AUTO:$method(" . join(",", @args) . ")\@$self->{name}";
    }
}

{
    package Vec;
    sub new {
        my ($cls, @vals) = @_;
        bless \@vals, $cls;
    }
    sub sum {
        my ($self) = @_;
        my $s = 0;
        $s += $_ for @$self;
        return $s;
    }
}

{
    package BoxedCode;
    sub new {
        my ($cls, $mult) = @_;
        my $fn = sub { $_[0] * $mult };
        bless $fn, $cls;
    }
    sub apply {
        my ($self, $x) = @_;
        return $self->($x);
    }
}

{
    my $d = Diamond->new("d1");
    print "ref=", ref($d), "\n";
    print "tag=", $d->tag(), "\n";
    print "chain=", $d->chain(), "\n";
    print "lr=", $d->left_only(), "|", $d->right_only(), "\n";
    my $dyn = "left_only";
    print "dyn=", $d->$dyn(), "\n";
    print "auto=", $d->magic_op(1, 2, 3), "\n";
    print "isa=",
        ($d->isa("Diamond") ? 1 : 0),
        ($d->isa("Left") ? 1 : 0),
        ($d->isa("Right") ? 1 : 0),
        ($d->isa("Root") ? 1 : 0),
        ($d->isa("Vec") ? 1 : 0),
        "\n";
    print "can=",
        (defined $d->can("tag") ? 1 : 0),
        (defined $d->can("right_only") ? 1 : 0),
        (defined $d->can("nope") ? 1 : 0),
        "\n";

    my $v = Vec->new(10, 20, 30, 40);
    print "vec=", ref($v), ":", $v->sum(), "\n";

    my $bc = BoxedCode->new(7);
    print "code=", ref($bc), ":", $bc->apply(6), "\n";
}

print "events=", join(",", @events), "\n";
