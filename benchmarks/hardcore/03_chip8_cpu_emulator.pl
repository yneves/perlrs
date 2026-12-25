#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 03: Full CHIP-8 Virtual CPU Emulator in Pure Perl
# 4KB RAM, 16 8-bit V registers, I register, PC, SP, 16-level call stack, 64x32 XOR display,
# built-in hex fontset, running an assembled CHIP-8 ROM (compute Fibonacci + BCD + render digits!).

my @MEM = (0) x 4096;
my @V   = (0) x 16;
my @STK = (0) x 16;
my @FB  = (0) x (64 * 32);
my ($PC, $I, $SP) = (0x200, 0, 0);

# Built-in 4x5 CHIP-8 hex font sprites at 0x050
my @FONT = (
    0xF0,0x90,0x90,0x90,0xF0, 0x20,0x60,0x20,0x20,0x70, 0xF0,0x10,0xF0,0x80,0xF0, 0xF0,0x10,0xF0,0x10,0xF0,
    0x90,0x90,0xF0,0x10,0x10, 0xF0,0x80,0xF0,0x10,0xF0, 0xF0,0x80,0xF0,0x90,0xF0, 0xF0,0x10,0x20,0x40,0x40,
    0xF0,0x90,0xF0,0x90,0xF0, 0xF0,0x90,0xF0,0x10,0xF0, 0xF0,0x90,0xF0,0x90,0x90, 0xE0,0x90,0xE0,0x90,0xE0,
    0xF0,0x80,0x80,0x80,0xF0, 0xE0,0x90,0x90,0x90,0xE0, 0xF0,0x80,0xF0,0x80,0xF0, 0xF0,0x80,0xF0,0x80,0x80,
);
for my $idx (0..$#FONT) { $MEM[0x050 + $idx] = $FONT[$idx]; }

# Assemble a CHIP-8 ROM at 0x200:
# Computes Fibonacci(13) = 233 in a subroutine, repeats 4000 times for CPU throughput,
# converts 233 to BCD at 0x300, and draws the 3 digits "2 3 3" + hex "E 9" onto the 64x32 framebuffer!
my @ROM = (
    0x00E0, # 0x200: CLS
    0x6400, # 0x202: V4 = 0 (outer loop lo)
    0x6510, # 0x204: V5 = 16 (outer loop hi -> 16*256 = 4096 runs!)
    # loop_outer (0x206):
    0x2226, # 0x206: CALL fib13 (0x226) -> result in V0 (233 = 0xE9)
    0x7401, # 0x208: V4 += 1
    0x3400, # 0x20A: SE V4, 0
    0x1206, # 0x20C: JP 0x206
    0x75FF, # 0x20E: V5 -= 1
    0x3500, # 0x210: SE V5, 0
    0x1206, # 0x212: JP 0x206
    # BCD of V0 (233) -> MEM[0x300..0x302]
    0xA300, # 0x214: I = 0x300
    0xF033, # 0x216: BCD V0
    0xF265, # 0x218: LD V0..V2, [I] -> V0=2, V1=3, V2=3
    0x6A02, # 0x21A: VA = 2 (x)
    0x6B02, # 0x21C: VB = 2 (y)
    0xF029, # 0x21E: I = FONT(V0)
    0xDAB5, # 0x220: DRW VA, VB, 5
    0x7A06, # 0x222: VA += 6
    0x123C, # 0x224: JP 0x23C (draw rest)
    # fib13 subroutine (0x226): V0=0, V1=1, V2=13
    0x6000, # 0x226: V0 = 0
    0x6101, # 0x228: V1 = 1
    0x620D, # 0x22A: V2 = 13
    # fib_loop (0x22C):
    0x3200, # 0x22C: SE V2, 0
    0x1232, # 0x22E: JP 0x232
    0x00EE, # 0x230: RET
    0x8300, # 0x232: V3 = V0
    0x8314, # 0x234: V3 += V1
    0x8010, # 0x236: V0 = V1
    0x8130, # 0x238: V1 = V3
    0x72FF, # 0x23A: V2 -= 1 -> oops jump back!
);
# Fix fib_loop cleanly with exact addresses:
@ROM = (
    0x00E0, # 0x200: CLS
    0x6400, # 0x202: V4 = 0
    0x650A, # 0x204: V5 = 10 (10 * 256 = 2560 calls to fib13)
    0x2228, # 0x206: CALL 0x228
    0x7401, # 0x208: V4 += 1
    0x3400, # 0x20A: SE V4, 0
    0x1206, # 0x20C: JP 0x206
    0x75FF, # 0x20E: V5 -= 1
    0x3500, # 0x210: SE V5, 0
    0x1206, # 0x212: JP 0x206
    0xA300, # 0x214: I = 0x300
    0xF033, # 0x216: BCD V0 (233)
    0xF265, # 0x218: V0..V2 = [I]
    0x6A02, # 0x21A: VA = 2
    0x6B02, # 0x21C: VB = 2
    0xF029, # 0x21E: I = FONT(V0='2')
    0xDAB5, # 0x220: DRW VA, VB, 5
    0x7A06, # 0x222: VA += 6
    0xF129, # 0x224: I = FONT(V1='3')
    0x1240, # 0x226: JP 0x240
    # 0x228: fib13
    0x6000, # 0x228: V0 = 0
    0x6101, # 0x22A: V1 = 1
    0x620D, # 0x22C: V2 = 13
    0x3200, # 0x22E: SE V2, 0
    0x1234, # 0x230: JP 0x234
    0x00EE, # 0x232: RET
    0x8300, # 0x234: V3 = V0
    0x8314, # 0x236: V3 += V1
    0x8010, # 0x238: V0 = V1
    0x8130, # 0x23A: V1 = V3
    0x72FF, # 0x23C: V2 -= 1
    0x122E, # 0x23E: JP 0x22E
    # 0x240: draw remaining two digits '3' and '3' then HALT (self-jump)
    0xDAB5, # 0x240: DRW VA, VB, 5
    0x7A06, # 0x242: VA += 6
    0xF229, # 0x244: I = FONT(V2='3')
    0xDAB5, # 0x246: DRW VA, VB, 5
    0x00FF, # 0x248: custom HALT sentinel
);

for my $idx (0..$#ROM) {
    my $op = $ROM[$idx];
    $MEM[0x200 + $idx * 2]     = ($op >> 8) & 0xFF;
    $MEM[0x200 + $idx * 2 + 1] = $op & 0xFF;
}

my $cycles = 0;
while ($cycles < 500_000) {
    my $op = ($MEM[$PC] << 8) | $MEM[$PC + 1];
    $PC += 2;
    $cycles++;
    last if $op == 0x00FF;

    my $hi  = ($op >> 12) & 0xF;
    my $x   = ($op >> 8)  & 0xF;
    my $y   = ($op >> 4)  & 0xF;
    my $n   = $op & 0xF;
    my $kk  = $op & 0xFF;
    my $nnn = $op & 0xFFF;

    if ($op == 0x00E0) {
        @FB = (0) x (64 * 32);
    } elsif ($op == 0x00EE) {
        $SP--;
        $PC = $STK[$SP];
    } elsif ($hi == 0x1) {
        $PC = $nnn;
    } elsif ($hi == 0x2) {
        $STK[$SP++] = $PC;
        $PC = $nnn;
    } elsif ($hi == 0x3) {
        $PC += 2 if $V[$x] == $kk;
    } elsif ($hi == 0x4) {
        $PC += 2 if $V[$x] != $kk;
    } elsif ($hi == 0x6) {
        $V[$x] = $kk;
    } elsif ($hi == 0x7) {
        $V[$x] = ($V[$x] + $kk) & 0xFF;
    } elsif ($hi == 0x8) {
        if ($n == 0) { $V[$x] = $V[$y]; }
        elsif ($n == 1) { $V[$x] |= $V[$y]; }
        elsif ($n == 2) { $V[$x] &= $V[$y]; }
        elsif ($n == 3) { $V[$x] ^= $V[$y]; }
        elsif ($n == 4) {
            my $s = $V[$x] + $V[$y];
            $V[0xF] = $s > 255 ? 1 : 0;
            $V[$x] = $s & 0xFF;
        }
    } elsif ($hi == 0xA) {
        $I = $nnn;
    } elsif ($hi == 0xD) {
        my ($vx, $vy) = ($V[$x] & 63, $V[$y] & 31);
        $V[0xF] = 0;
        for (my $row = 0; $row < $n; $row++) {
            my $byte = $MEM[$I + $row];
            my $py = ($vy + $row) & 31;
            for (my $col = 0; $col < 8; $col++) {
                if (($byte & (0x80 >> $col)) != 0) {
                    my $px = ($vx + $col) & 63;
                    my $idx = $py * 64 + $px;
                    $V[0xF] = 1 if $FB[$idx];
                    $FB[$idx] ^= 1;
                }
            }
        }
    } elsif ($hi == 0xF) {
        if ($kk == 0x29) {
            $I = 0x050 + ($V[$x] & 0xF) * 5;
        } elsif ($kk == 0x33) {
            my $val = $V[$x];
            $MEM[$I]     = int($val / 100);
            $MEM[$I + 1] = int(($val % 100) / 10);
            $MEM[$I + 2] = $val % 10;
        } elsif ($kk == 0x65) {
            for (my $j = 0; $j <= $x; $j++) { $V[$j] = $MEM[$I + $j]; }
        }
    }
}

print "cycles=$cycles bcd=$V[0]$V[1]$V[2]\n";
for my $row (2..6) {
    my $line = '';
    for my $col (2..17) {
        $line .= $FB[$row * 64 + $col] ? '#' : '.';
    }
    print "$line\n";
}
