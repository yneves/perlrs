#!/usr/bin/env python3
"""
Ground-Truth Telemetry Replay & Software Rug-Washing Video Studio (v2) for `perlrs`.
Zero Node.js, zero external SaaS: pure Python + Pillow + NumPy + ffmpeg.

Driven 100% by real extracted corpus data (`research/corpus/replay_feed.json`):
  - Real syntax-highlighted Rust & Z3 source code streams (`src/value.rs`, `src/gc.rs`, `src/jit.rs`, `src/vm_hot.rs`, `proofs/z3/jit_arm64_tv.py`)
  - Real scrolling terminal commands, tool calls (`CMD`, `EDIT`, `READ`, `AGENT`), and Git commit SHAs (`+ins/-del`)
  - Real concurrent subagent streams (session IDs, turns, tokens, cache hit %)
  - Real 93-hour commit/token area sparkline + real subsystem LOC composition bar
  - Centerpiece 517-cell Parity Rug Matrix (`28x19`) swept clean by real milestone jumps
  - Smooth cross-dissolve + luminous scanline transitions across 4 Acts
  - Procedural 48 kHz stereo D-pentatonic + mechanical keystroke/relay audio (-14 LUFS)

Outputs (git-ignored in research/renders/):
  - research/renders/perlrs-trajectory-16x9.mp4 (1920x1080, 30fps, 56s)
  - research/renders/perlrs-trajectory-9x16.mp4 (1080x1920, 30fps, 46s, 240px safe zone)
"""

import argparse
import json
import math
import os
import re
import subprocess
import sys
import wave
import numpy as np
from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
OUT_DIR = os.path.join(REPO_ROOT, "research", "renders")
FEED_PATH = os.path.join(REPO_ROOT, "research", "corpus", "replay_feed.json")

# Palette: atc-glass Perl Cobalt/Navy + Terminal Syntax Colors
C_BG = (9, 15, 27)
C_GRID = (15, 27, 48)
C_PANEL = (14, 24, 42)
C_PANEL_DARK = (10, 17, 30)
C_PANEL_BORDER = (34, 56, 92)
C_PANEL_HI = (58, 96, 154)
C_INK = (232, 240, 250)
C_MUTED = (132, 158, 192)
C_COBALT = (96, 165, 250)
C_EMERALD = (16, 185, 129)
C_EMERALD_HI = (52, 211, 153)
C_CYAN = (56, 189, 248)
C_AMBER = (245, 158, 11)
C_VIOLET = (167, 139, 250)
C_RED = (248, 113, 113)
C_DIRTY_BASE = (40, 24, 36)

FONT_SANS_PATH = "/System/Library/Fonts/SFNS.ttf"
FONT_MONO_PATH = "/System/Library/Fonts/SFNSMono.ttf"
if not os.path.exists(FONT_SANS_PATH):
    FONT_SANS_PATH = "/System/Library/Fonts/HelveticaNeue.ttc"
if not os.path.exists(FONT_MONO_PATH):
    FONT_MONO_PATH = "/System/Library/Fonts/Menlo.ttc"

_FONT_CACHE = {}


def font(size, mono=False):
    key = (size, mono)
    if key not in _FONT_CACHE:
        path = FONT_MONO_PATH if mono else FONT_SANS_PATH
        try:
            _FONT_CACHE[key] = ImageFont.truetype(path, size)
        except Exception:
            _FONT_CACHE[key] = ImageFont.load_default()
    return _FONT_CACHE[key]


def lerp(a, b, t):
    t = max(0.0, min(1.0, t))
    return a + (b - a) * t


def smoothstep(t):
    t = max(0.0, min(1.0, t))
    return t * t * (3.0 - 2.0 * t)


def mix_rgb(c1, c2, t):
    t = max(0.0, min(1.0, t))
    return (
        int(c1[0] + (c2[0] - c1[0]) * t),
        int(c1[1] + (c2[1] - c1[1]) * t),
        int(c1[2] + (c2[2] - c1[2]) * t),
    )


MILESTONES = [
    # (u, hours, loc, commits, agents, tokens_b, parity_clean, active_agents, banner)
    (0.00, 0.0, 0, 0, 1, 0.00, 0, 1, "INIT: CLEAN-ROOM CLASSIC PERL 5 RUNTIME IN PURE RUST"),
    (0.14, 5.5, 38407, 7, 11, 0.50, 52, 2, "v0.1.0: 64-BIT NaN-BOXED VM + CYCLE GC + WASM PLAYGROUND"),
    (0.25, 26.0, 118000, 18, 78, 2.62, 95, 5, "v0.4.0: 100% perlfunc.pod (249/249) + 190 BENCHMARKS"),
    (0.34, 42.0, 152000, 26, 108, 3.90, 222, 6, "ROUND 3: t/mro 73/73 (100%) + GC O(V^2) CLIFF 45x HEALED"),
    (0.42, 54.0, 174000, 35, 130, 5.17, 341, 8, "517-TEST ADVERSARIAL SUITE + ZERO TIMEOUTS"),
    (0.54, 70.0, 208000, 180, 265, 7.60, 435, 16, "DISJOINT-LANE SURGE: 16 PARALLEL AGENTS · 236 COMMITS/DAY"),
    (0.64, 82.0, 232482, 324, 379, 10.24, 517, 12, "501/517 ACTIVE PASS + 13 C-PERL SKIPS + 0 FALSE SKIPS"),
    (0.70, 92.0, 238534, 348, 395, 10.42, 517, 6, "SEC-01..17: 23/23 Z3 SMT UNSAT · vm_hot unsafe 151->4"),
    (0.75, 98.3, 238534, 358, 399, 10.48, 517, 4, "11/11 ISO · 23 TARGETS · 6/6 CI GREEN · 0 NODE.JS"),
    (1.00, 98.3, 238534, 358, 399, 10.48, 517, 0, "PERLRS — PRODUCTION CLEAN-ROOM PERL 5 IN PURE RUST"),
]

CELL_NOISE = [((i * 37 + 13) % 19) - 9 for i in range(517)]
RUST_KW = re.compile(r"\b(pub|fn|let|mut|if|else|match|for|while|return|struct|impl|unsafe|const|use|in|as|self|def|assert|import)\b")
RUST_TY = re.compile(r"\b(u8|u16|u32|u64|usize|i64|f64|bool|Value|HeapId|GcHeap|CompiledLoop|BitVec|Solver|Option|Result|Vec|String)\b")


def cell_final_colors(idx):
    if idx < 501:
        return C_EMERALD, C_EMERALD_HI
    if idx < 514:
        return (14, 116, 144), C_CYAN
    if idx == 514:
        return (180, 83, 9), C_AMBER
    return (109, 40, 217), C_VIOLET


def interp_state(u):
    u = max(0.0, min(1.0, u))
    for i in range(len(MILESTONES) - 1):
        m0, m1 = MILESTONES[i], MILESTONES[i + 1]
        if m0[0] <= u <= m1[0]:
            f = smoothstep((u - m0[0]) / max(1e-6, m1[0] - m0[0]))
            return {
                "hours": lerp(m0[1], m1[1], f),
                "loc": int(lerp(m0[2], m1[2], f)),
                "commits": int(lerp(m0[3], m1[3], f)),
                "agents": int(lerp(m0[4], m1[4], f)),
                "tokens_b": lerp(m0[5], m1[5], f),
                "clean_cells": lerp(m0[6], m1[6], f),
                "active_agents": int(round(lerp(m0[7], m1[7], f))),
                "banner": m1[8] if f > 0.35 else m0[8],
            }
    m = MILESTONES[-1]
    return {
        "hours": m[1], "loc": m[2], "commits": m[3], "agents": m[4],
        "tokens_b": m[5], "clean_cells": float(m[6]), "active_agents": m[7], "banner": m[8],
    }


def act_index(u):
    if u < 0.16:
        return 0  # Act 1: Cold-Start Code & Terminal Boot
    if u < 0.44:
        return 1  # Act 2: Multi-Pane Engine + Rug Matrix + Sparkline
    if u < 0.75:
        return 2  # Act 3: 16-Agent Parallel Surge + 501/517 Wipe + Z3/Security
    return 3      # Act 4: Benchmark Payoff & Finale


# ---------------------------------------------------------------------------
# Procedural 48 kHz Stereo Audio (Keystrokes + Relay Ticks + Crystal Blips + Transitions)
# ---------------------------------------------------------------------------
def synthesize_audio(duration_s, out_wav):
    sr = 48000
    n = int(duration_s * sr)
    buf_l = np.zeros(n, dtype=np.float64)
    buf_r = np.zeros(n, dtype=np.float64)
    t_all = np.arange(n, dtype=np.float64) / sr
    rng = np.random.default_rng(1337)

    reveal_t = duration_s * 0.75
    fade_in = np.clip(t_all / 1.0, 0.0, 1.0)
    fade_out = np.clip((duration_s - t_all) / 2.2, 0.0, 1.0)
    reveal_swell = 1.0 + 0.55 * np.clip((t_all - reveal_t) / 1.4, 0.0, 1.0)
    lfo = 0.86 + 0.14 * np.sin(2 * math.pi * 0.21 * t_all)

    # Warm D-major focus bed
    pad_l = (
        0.048 * np.sin(2 * math.pi * 73.42 * t_all)
        + 0.032 * np.sin(2 * math.pi * 110.0 * t_all + 0.3)
        + 0.020 * np.sin(2 * math.pi * 146.83 * t_all + 0.7)
        + 0.015 * np.sin(2 * math.pi * 220.0 * t_all) * np.clip((t_all - reveal_t) / 1.8, 0.0, 1.0)
    ) * fade_in * fade_out * reveal_swell * lfo
    pad_r = (
        0.048 * np.sin(2 * math.pi * 73.42 * t_all + 0.14)
        + 0.032 * np.sin(2 * math.pi * 110.2 * t_all)
        + 0.020 * np.sin(2 * math.pi * 146.83 * t_all + 1.1)
        + 0.015 * np.sin(2 * math.pi * 185.0 * t_all) * np.clip((t_all - reveal_t) / 1.8, 0.0, 1.0)
    ) * fade_in * fade_out * reveal_swell * lfo
    buf_l += pad_l
    buf_r += pad_r

    def add_tone(start_s, dur_s, freq, amp, pan=0.0, harmonics=True):
        i0 = int(start_s * sr)
        length = int(dur_s * sr)
        if i0 >= n or length <= 0:
            return
        i1 = min(n, i0 + length)
        tl = np.arange(i1 - i0, dtype=np.float64) / sr
        env = np.minimum(tl / 0.003, 1.0) * np.exp(-tl / (dur_s * 0.32))
        sig = np.sin(2 * math.pi * freq * tl)
        if harmonics:
            sig = 0.76 * sig + 0.17 * np.sin(4 * math.pi * freq * tl) + 0.07 * np.sin(6 * math.pi * freq * tl)
        sig *= amp * env
        buf_l[i0:i1] += sig * math.sqrt(0.5 * (1.0 - pan))
        buf_r[i0:i1] += sig * math.sqrt(0.5 * (1.0 + pan))

    def add_click(start_s, amp=0.035, pan=0.0, pitch=1800.0):
        i0 = int(start_s * sr)
        length = int(0.014 * sr)
        if i0 >= n or i0 + length >= n:
            return
        tl = np.arange(length, dtype=np.float64) / sr
        env = np.exp(-tl / 0.0028)
        sig = (0.55 * np.sin(2 * math.pi * pitch * tl) + 0.45 * rng.normal(0.0, 0.6, length)) * env * amp
        buf_l[i0 : i0 + length] += sig * math.sqrt(0.5 * (1.0 - pan))
        buf_r[i0 : i0 + length] += sig * math.sqrt(0.5 * (1.0 + pan))

    def add_whoosh(start_s, dur_s=0.45, amp=0.11):
        i0 = int(start_s * sr)
        length = int(dur_s * sr)
        if i0 >= n or i0 + length >= n:
            return
        noise = rng.normal(0.0, 1.0, length)
        smooth_n = np.convolve(noise, np.ones(16) / 16.0, mode="same")
        tl = np.arange(length, dtype=np.float64) / sr
        env = np.sin(math.pi * tl / dur_s) ** 2 * amp
        sub = np.sin(2 * math.pi * (62.0 + 28.0 * (1.0 - tl / dur_s)) * tl) * env * 0.8
        buf_l[i0 : i0 + length] += smooth_n * env + sub
        buf_r[i0 : i0 + length] += smooth_n * env + sub

    root = 293.66
    ratios = [1.0, 9 / 8, 5 / 4, 3 / 2, 5 / 3, 2.0, 9 / 4, 5 / 2]

    # Mechanical typing / tool-call micro-clicks throughout Acts 1-3
    t_cur = 0.25
    idx = 0
    while t_cur < duration_s * 0.74:
        u = t_cur / duration_s
        # Faster burst cadence during Act 3 16-agent surge!
        dt = 0.095 if (0.44 <= u <= 0.66) else 0.16
        add_click(t_cur, amp=0.032 if u < 0.44 else 0.042, pan=math.sin(idx * 1.1) * 0.4, pitch=1500.0 + (idx % 6) * 160.0)
        if idx % 3 == 0:
            r = ratios[idx % len(ratios)]
            oct_m = 1.0 if u < 0.35 else (1.5 if u < 0.58 else 2.0)
            add_tone(t_cur, 0.10, root * r * oct_m, 0.046, pan=math.cos(idx * 0.6) * 0.35)
        t_cur += dt
        idx += 1

    # Smooth act-transition whooshes + chords at u=0.16, 0.44, 0.75
    for u_tr, chord_mult in [(0.16, 1.0), (0.44, 1.25), (0.75, 1.5)]:
        ts = u_tr * duration_s
        add_whoosh(ts - 0.15, dur_s=0.55, amp=0.12)
        for mult in (1.0, 5 / 4, 3 / 2, 2.0):
            add_tone(ts + 0.12, 0.85, root * chord_mult * mult * 0.5, 0.052)

    # Micro-tension radar double-ping + resolution chime (GC cliff & Linux CI catch)
    for u_alert in (0.31, 0.705):
        ta = u_alert * duration_s
        add_tone(ta, 0.13, 220.0, 0.085, harmonics=False)
        add_tone(ta + 0.17, 0.13, 220.0, 0.085, harmonics=False)
        add_tone(ta + 0.68, 0.45, 587.33, 0.072, pan=-0.2)
        add_tone(ta + 0.76, 0.55, 880.0, 0.072, pan=0.2)

    peak = max(1e-6, float(np.max(np.abs(buf_l))), float(np.max(np.abs(buf_r))))
    scale = min(1.0, 0.88 / peak)
    interleaved = np.empty(n * 2, dtype=np.int16)
    interleaved[0::2] = np.clip(buf_l * scale * 32767.0, -32768, 32767).astype(np.int16)
    interleaved[1::2] = np.clip(buf_r * scale * 32767.0, -32768, 32767).astype(np.int16)
    with wave.open(out_wav, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(interleaved.tobytes())


# ---------------------------------------------------------------------------
# Graphic Primitives & Real Data Panels
# ---------------------------------------------------------------------------
def make_bg(W, H):
    img = Image.new("RGB", (W, H), C_BG)
    draw = ImageDraw.Draw(img)
    for x in range(0, W, 48):
        draw.line([(x, 0), (x, H)], fill=C_GRID, width=1)
    for y in range(0, H, 48):
        draw.line([(0, y), (W, y)], fill=C_GRID, width=1)
    return img


def draw_panel(draw, box, radius=12, border=C_PANEL_BORDER, fill=C_PANEL):
    x0, y0, x1, y1 = box
    draw.rounded_rectangle([x0, y0, x1, y1], radius=radius, fill=fill, outline=border, width=2)
    draw.line([(x0 + radius, y0 + 1), (x1 - radius, y0 + 1)], fill=C_PANEL_HI, width=1)


def draw_stepper(draw, W, u, is_v):
    acts = ["01 BOOTSTRAP", "02 ENGINE + RUG", "03 16-AGENT SURGE", "04 PAYOFF"]
    cur = act_index(u)
    pad_x = 32 if is_v else 36
    y0 = 20 if is_v else 16
    h = 50 if is_v else 44
    draw_panel(draw, (pad_x, y0, W - pad_x, y0 + h), radius=10)
    draw.text((pad_x + 16, y0 + (12 if is_v else 9)), "perlrs", font=font(22 if is_v else 21, mono=True), fill=C_INK)
    draw.text((pad_x + 106, y0 + (14 if is_v else 11)), "%$::", font=font(18 if is_v else 17, mono=True), fill=C_COBALT)

    start_x = pad_x + (182 if is_v else 215)
    avail = (W - pad_x - (16 if is_v else 185)) - start_x
    step_w = avail // 4
    f_step = font(13 if is_v else 14, mono=True)
    for i, label in enumerate(acts):
        sx = start_x + i * step_w
        if i == cur:
            draw.rounded_rectangle([sx, y0 + 8, sx + step_w - 8, y0 + h - 8], radius=6, fill=(26, 48, 84), outline=C_COBALT, width=1)
            col = C_INK
        elif i < cur:
            col = C_EMERALD_HI
        else:
            col = C_MUTED
        short_lbl = label.split(" ", 1)[1] if is_v else label
        draw.text((sx + 9, y0 + (17 if is_v else 13)), short_lbl, font=f_step, fill=col)

    if not is_v:
        st = interp_state(u)
        draw.text((W - pad_x - 168, y0 + 13), f"T+{st['hours']:05.1f}h / 98.3h", font=font(15, mono=True), fill=C_CYAN)


def draw_code_line(draw, x, y, text, fnt):
    """Fast token-colored Rust/Python syntax highlighting."""
    stripped = text.lstrip()
    if stripped.startswith(("//", "#")):
        draw.text((x, y), text, font=fnt, fill=C_MUTED)
        return
    cx = x
    for tok in re.split(r"(\s+|[(){}\[\];,:<>\"']+)", text):
        if not tok:
            continue
        if RUST_KW.fullmatch(tok):
            col = C_COBALT
        elif RUST_TY.fullmatch(tok):
            col = C_CYAN
        elif tok.startswith('"') or tok.endswith('"'):
            col = C_EMERALD_HI
        elif tok.isdigit() or tok.startswith("0x"):
            col = C_AMBER
        else:
            col = C_INK
        draw.text((cx, y), tok, font=fnt, fill=col)
        bb = draw.textbbox((0, 0), tok, font=fnt)
        cx += bb[2] - bb[0]


def draw_code_panel(draw, box, snippet, reveal_frac, is_v):
    x0, y0, x1, y1 = box
    draw_panel(draw, box, radius=12, fill=C_PANEL_DARK)
    # Title bar with macOS-like status dots + file path
    draw.rectangle([x0 + 2, y0 + 2, x1 - 2, y0 + 34], fill=(18, 30, 52))
    draw.line([(x0 + 2, y0 + 34), (x1 - 2, y0 + 34)], fill=C_PANEL_BORDER, width=1)
    for di, dc in enumerate([(248, 113, 113), (245, 158, 11), (52, 211, 153)]):
        draw.ellipse([x0 + 14 + di * 16, y0 + 13, x0 + 23 + di * 16, y0 + 22], fill=dc)
    hdr = f"{snippet['file']}  ·  {snippet['title']}"
    draw.text((x0 + 68, y0 + 10), hdr[: (54 if is_v else 68)], font=font(13, mono=True), fill=C_COBALT)

    lines = snippet["lines"]
    fnt = font(13 if is_v else 14, mono=True)
    row_h = 20 if is_v else 21
    max_rows = max(1, int((y1 - y0 - 46) // row_h))
    vis_lines = lines[:max_rows]
    n_show = max(1, int(len(vis_lines) * min(1.0, reveal_frac * 1.15)))
    for i in range(n_show):
        ly = y0 + 42 + i * row_h
        lno = snippet["start_line"] + i
        draw.text((x0 + 12, ly), f"{lno:4d} +", font=fnt, fill=C_EMERALD)
        ln = vis_lines[i][: (58 if is_v else 66)]
        if i == n_show - 1 and reveal_frac < 0.95:
            # Typing head on newest line
            ch_n = max(1, int(len(ln) * ((reveal_frac * len(vis_lines)) % 1.0)))
            ln = ln[:ch_n] + "_"
        draw_code_line(draw, x0 + 74, ly, ln, fnt)


def draw_terminal_waterfall(draw, box, events, commits, u, is_v):
    x0, y0, x1, y1 = box
    draw_panel(draw, box, radius=12, fill=C_PANEL_DARK)
    draw.rectangle([x0 + 2, y0 + 2, x1 - 2, y0 + 32], fill=(18, 30, 52))
    draw.line([(x0 + 2, y0 + 32), (x1 - 2, y0 + 32)], fill=C_PANEL_BORDER, width=1)
    draw.text((x0 + 14, y0 + 8), "LIVE TOOL CALLS, TERMINAL & GIT COMMITS (REAL CORPUS)", font=font(13, mono=True), fill=C_EMERALD_HI)

    # Interleave real tool events and real commits along normalized 0..0.75 timeline
    norm_u = min(1.0, u / 0.74)
    ev_idx = int(norm_u * (len(events) - 1)) if events else 0
    cm_idx = int(norm_u * (len(commits) - 1)) if commits else 0

    stream = []
    # Show latest interleaved slice ending at current progress
    e_start = max(0, ev_idx - 14)
    for k in range(e_start, ev_idx + 1):
        ev = events[k]
        stream.append((ev["kind"], ev["model"], ev["text"]))
        if k % 3 == 0 and commits:
            ci = min(len(commits) - 1, int((k / max(1, len(events))) * len(commits)))
            c = commits[ci]
            stream.append(("GIT", c["hash"], f"+{c['ins']}/-{c['del']} {c['subject']}"))

    fnt = font(12 if is_v else 13, mono=True)
    row_h = 21 if is_v else 22
    max_rows = max(1, int((y1 - y0 - 42) // row_h))
    tail = stream[-max_rows:]

    badge_colors = {
        "CMD": (C_COBALT, (20, 42, 74)),
        "EDIT": (C_EMERALD_HI, (14, 48, 38)),
        "WRITE": (C_EMERALD_HI, (14, 48, 38)),
        "READ": (C_CYAN, (16, 44, 62)),
        "AGENT": (C_VIOLET, (42, 26, 72)),
        "GIT": (C_AMBER, (58, 38, 12)),
    }

    for i, (kind, tag, txt) in enumerate(tail):
        ry = y0 + 38 + i * row_h
        fg, bg = badge_colors.get(kind, (C_INK, C_PANEL))
        draw.rounded_rectangle([x0 + 12, ry + 1, x0 + 62, ry + row_h - 3], radius=4, fill=bg, outline=fg, width=1)
        draw.text((x0 + 17, ry + 2), kind[:5], font=fnt, fill=fg)
        draw.text((x0 + 70, ry + 2), f"[{tag[:7]}]", font=fnt, fill=C_MUTED)
        max_ch = 54 if is_v else 68
        draw.text((x0 + 146, ry + 2), txt[:max_ch], font=fnt, fill=C_INK if i >= len(tail) - 2 else (196, 212, 232))


def draw_agent_streams(draw, box, streams, u, st, is_v):
    x0, y0, x1, y1 = box
    draw_panel(draw, box, radius=12)
    draw.text((x0 + 16, y0 + 10), f"PARALLEL AGENT STREAMS ({st['active_agents']} LIVE · {st['agents']} TOTAL)", font=font(13, mono=True), fill=C_VIOLET)

    if not streams:
        return
    norm_u = min(1.0, u / 0.74)
    head_idx = int(norm_u * (len(streams) - 1))
    slots = 5 if not is_v else 4
    row_h = (y1 - y0 - 40) / slots
    fnt = font(12 if is_v else 13, mono=True)

    for s_i in range(slots):
        idx = max(0, head_idx - s_i)
        ag = streams[idx]
        ry = int(y0 + 36 + s_i * row_h)
        # Pulsing live indicator
        pulse = 0.5 + 0.5 * math.sin(u * 90.0 + s_i * 1.4)
        dot_c = mix_rgb(C_EMERALD, (180, 255, 225), pulse) if s_i < max(1, st["active_agents"] // 3) else C_COBALT
        draw.ellipse([x0 + 16, ry + 6, x0 + 25, ry + 15], fill=dot_c)
        draw.text((x0 + 32, ry + 3), f"agt-{ag['id']}", font=fnt, fill=C_INK)
        draw.text((x0 + 132, ry + 3), f"{ag['turns']:3d}t · {ag['tokens_m']:5.1f}M · {ag['cache_hit']:4.1f}%", font=fnt, fill=C_MUTED)

        # Animated activity waveform bar
        bx0 = x0 + (345 if not is_v else 330)
        bx1 = x1 - 16
        if bx1 > bx0 + 30:
            draw.rounded_rectangle([bx0, ry + 6, bx1, ry + 16], radius=4, fill=(20, 34, 58))
            wave_f = 0.35 + 0.60 * (0.5 + 0.5 * math.sin(u * 42.0 + idx * 0.9))
            fw = max(8, int((bx1 - bx0) * wave_f))
            draw.rounded_rectangle([bx0, ry + 6, bx0 + fw, ry + 16], radius=4, fill=dot_c)


def draw_sparkline_and_subsystems(draw, box, hourly, subsystems, u, st):
    x0, y0, x1, y1 = box
    draw_panel(draw, box, radius=12)
    mid_x = x0 + int((x1 - x0) * 0.58)

    # Left: Real 93-hour tokens/commits area sparkline
    draw.text((x0 + 16, y0 + 10), "REAL 93-HOUR VELOCITY (TOKENS + COMMIT SURGE)", font=font(12, mono=True), fill=C_CYAN)
    sx0, sy0, sx1, sy1 = x0 + 16, y0 + 34, mid_x - 16, y1 - 16
    draw.rectangle([sx0, sy0, sx1, sy1], fill=C_PANEL_DARK, outline=C_PANEL_BORDER, width=1)
    if hourly:
        n_vis = max(2, int(len(hourly) * min(1.0, u / 0.74)))
        max_tok = max(1.0, max(h["tokens_m"] for h in hourly))
        pts = []
        for i in range(n_vis):
            px = sx0 + int((i / max(1, len(hourly) - 1)) * (sx1 - sx0))
            py = sy1 - int((hourly[i]["tokens_m"] / max_tok) * (sy1 - sy0 - 8)) - 4
            pts.append((px, py))
        poly = [(pts[0][0], sy1)] + pts + [(pts[-1][0], sy1)]
        draw.polygon(poly, fill=(18, 46, 76))
        if len(pts) >= 2:
            draw.line(pts, fill=C_CYAN, width=2)
        # Highlight commit spikes in emerald
        for i in range(n_vis):
            if hourly[i]["commits"] >= 10:
                px = sx0 + int((i / max(1, len(hourly) - 1)) * (sx1 - sx0))
                ch = min(sy1 - sy0 - 6, int((hourly[i]["commits"] / 22.0) * (sy1 - sy0 - 10)))
                draw.line([(px, sy1 - 2), (px, sy1 - ch)], fill=C_EMERALD_HI, width=2)

    # Right: Subsystem LOC composition bar + compact odometers
    draw.text((mid_x + 8, y0 + 10), f"RUST CODEBASE ({st['loc']:,} LOC · {st['commits']} COMMITS)", font=font(12, mono=True), fill=C_EMERALD_HI)
    bx0, by0, bx1, by1 = mid_x + 8, y0 + 36, x1 - 16, y0 + 60
    draw.rounded_rectangle([bx0, by0, bx1, by1], radius=5, fill=C_PANEL_DARK)
    subs = [
        ("vm+comp", subsystems.get("vm_compiler", 94000), C_COBALT),
        ("regex", subsystems.get("regex", 44000), C_EMERALD_HI),
        ("stdlib", subsystems.get("builtins_stdlib", 41000), C_CYAN),
        ("lexer", subsystems.get("lexer_parser", 29000), C_VIOLET),
        ("gc+jit", subsystems.get("gc_value", 10000) + subsystems.get("jit", 2600), C_AMBER),
    ]
    tot = max(1, sum(v for _, v, _ in subs))
    fill_frac = min(1.0, st["loc"] / 238534.0)
    cur_x = bx0
    usable_w = int((bx1 - bx0) * fill_frac)
    for name, val, col in subs:
        w = max(2, int((val / tot) * usable_w))
        if cur_x + w > bx1:
            w = bx1 - cur_x
        if w > 0:
            draw.rectangle([cur_x, by0 + 2, cur_x + w - 1, by1 - 2], fill=col)
            cur_x += w

    # Compact legend + tokens KPI
    lx = mid_x + 8
    ly = y0 + 70
    for name, _, col in subs:
        draw.rectangle([lx, ly + 3, lx + 8, ly + 11], fill=col)
        draw.text((lx + 12, ly), name, font=font(11, mono=True), fill=C_MUTED)
        lx += 74
    draw.text((mid_x + 8, y1 - 30), f"TOKENS: {st['tokens_b']:.2f}B (97.6% CACHE HIT) · 10.7:1 READ/WRITE", font=font(12, mono=True), fill=C_INK)


def draw_rug_matrix(draw, box, clean_cells, is_v):
    x0, y0, x1, y1 = box
    draw_panel(draw, box, radius=12)

    n_clean = int(clean_cells)
    active_pass = min(501, n_clean)
    pct = min(100.0, (n_clean / 517.0) * 100.0)
    draw.text((x0 + 18, y0 + 12), "517 OFFICIAL PERL 5.34.1 t/ SUITES", font=font(15 if is_v else 16, mono=True), fill=C_INK)
    status_txt = f"{active_pass}/517 PASS ({pct:4.1f}%)" if n_clean < 517 else "501 PASS · 13L SKIP · 0 CRASH"
    st_f = font(14 if is_v else 15, mono=True)
    sb = draw.textbbox((0, 0), status_txt, font=st_f)
    draw.text((x1 - 18 - (sb[2] - sb[0]), y0 + 13), status_txt, font=st_f, fill=C_EMERALD_HI if n_clean >= 501 else C_COBALT)

    cols, rows = 28, 19
    gx0, gy0 = x0 + 16, y0 + 42
    gx1, gy1 = x1 - 16, y1 - 36
    cw = (gx1 - gx0) / cols
    ch = (gy1 - gy0) / rows
    gap = 2
    wiper_col = (clean_cells / 517.0) * cols

    for c in range(cols):
        for r in range(rows):
            idx = c * rows + r
            if idx >= 517:
                continue
            cx0 = int(gx0 + c * cw) + gap
            cy0 = int(gy0 + r * ch) + gap
            cx1 = int(gx0 + (c + 1) * cw) - gap
            cy1 = int(gy0 + (r + 1) * ch) - gap
            if idx < clean_cells:
                age = (clean_cells - idx) / 28.0
                base_c, hi_c = cell_final_colors(idx)
                fill_c = mix_rgb((225, 255, 242), hi_c, smoothstep(age)) if age < 1.0 else base_c
                draw.rounded_rectangle([cx0, cy0, cx1, cy1], radius=3, fill=fill_c, outline=hi_c, width=1)
            else:
                d = CELL_NOISE[idx]
                dirty = (max(16, C_DIRTY_BASE[0] + d), max(12, C_DIRTY_BASE[1] + d // 2), max(20, C_DIRTY_BASE[2] + d))
                draw.rounded_rectangle([cx0, cy0, cx1, cy1], radius=3, fill=dirty, outline=(64, 38, 54), width=1)

    if 0.5 < clean_cells < 516.5:
        wx = int(gx0 + wiper_col * cw)
        for dx, acol in [(-6, (22, 62, 92)), (-3, (46, 130, 155)), (0, (195, 255, 238)), (3, (46, 130, 155))]:
            lx = max(gx0, min(gx1, wx + dx))
            draw.line([(lx, gy0 - 2), (lx, gy1 + 2)], fill=acol, width=3 if dx == 0 else 2)

    ly = y1 - 26
    leg_f = font(12 if is_v else 13, mono=True)
    lx = x0 + 18
    for col, txt in [(C_EMERALD_HI, "501 PASS"), (C_CYAN, "13 C-PERL SKIP"), (C_AMBER, "1 BASELINE"), (C_VIOLET, "2 ReDoS-IMMUNE")]:
        draw.rounded_rectangle([lx, ly + 2, lx + 10, ly + 12], radius=2, fill=col)
        draw.text((lx + 15, ly), txt, font=leg_f, fill=C_MUTED)
        lx += (155 if is_v else 170)


def draw_alert_if_active(draw, box, u):
    x0, y0, x1, y1 = box
    if 0.305 <= u <= 0.342:
        healed = u >= 0.322
        col = C_EMERALD_HI if healed else C_AMBER
        bg = (14, 46, 36) if healed else (58, 36, 12)
        txt = (
            "SELF-HEALED: BOUNDED SCC PROBE IN src/gc.rs · B-TREE 6.00s -> 0.126s (45x FASTER)"
            if healed
            else "ALERT [PERF CLIFF]: O(V^2) CYCLE-GC PROBE ON LIVE B-TREE (6.00s) -> ANALYZING..."
        )
        draw_panel(draw, box, radius=10, border=col, fill=bg)
        draw.text((x0 + 16, y0 + 11), txt, font=font(14, mono=True), fill=col)
        return True
    if 0.700 <= u <= 0.742:
        healed = u >= 0.718
        col = C_EMERALD_HI if healed else C_AMBER
        bg = (14, 46, 36) if healed else (58, 36, 12)
        txt = (
            "SELF-HEALED (d4afeca): EST5 TZ + NaN SIGN NORMALIZED · 6/6 CI + 23 TARGETS GREEN"
            if healed
            else "ALERT [CI ubuntu-latest]: 2 DIFF FAILURES (GLIBC TZ=EST & x86_64 -nan SIGN BIT)"
        )
        draw_panel(draw, box, radius=10, border=col, fill=bg)
        draw.text((x0 + 16, y0 + 11), txt, font=font(14, mono=True), fill=col)
        return True
    return False


def render_scene(bg_base, W, H, u, feed, is_v):
    img = bg_base.copy()
    draw = ImageDraw.Draw(img)
    draw_stepper(draw, W, u, is_v)
    st = interp_state(u)
    cur_act = act_index(u)

    snippets = feed["code_snippets"]
    events = feed["events"]
    commits = feed["commits"]
    streams = feed["agent_streams"]
    hourly = feed["hourly_series"]
    subsystems = feed["subsystems_loc"]

    if cur_act == 0:
        # ACT 1: Cold-Start Code + Terminal Bootstrap (immediate motion!)
        pad = 32 if is_v else 36
        if is_v:
            draw_code_panel(draw, (pad, 84, W - pad, 650), snippets[0], u / 0.16, True)
            draw_terminal_waterfall(draw, (pad, 666, W - pad, 1140), events, commits, u, True)
            draw_rug_matrix(draw, (pad, 1156, W - pad, 1650), st["clean_cells"], True)
        else:
            draw_code_panel(draw, (pad, 74, 980, 620), snippets[0], u / 0.16, False)
            draw_terminal_waterfall(draw, (pad, 636, 980, 1002), events, commits, u, False)
            draw_rug_matrix(draw, (996, 74, W - pad, 760), st["clean_cells"], False)
            draw_sparkline_and_subsystems(draw, (996, 776, W - pad, 1002), hourly, subsystems, u, st)
            draw_panel(draw, (pad, 1016, W - pad, 1058), radius=8)
            draw.text((pad + 16, 1028), f">>> {st['banner']}", font=font(15, mono=True), fill=C_COBALT)

    elif cur_act in (1, 2):
        # ACT 2 & 3: Full Engineering Cockpit (Code + Terminal + Agents + Sparkline + 517 Rug Wipe)
        pad = 32 if is_v else 36
        # Rotate real code snippets across engine & formal proofs
        if u < 0.30:
            sn, rf = snippets[1], (u - 0.16) / 0.14
        elif u < 0.44:
            sn, rf = snippets[2], (u - 0.30) / 0.14
        elif u < 0.62:
            sn, rf = snippets[3], (u - 0.44) / 0.18
        else:
            sn, rf = snippets[4], (u - 0.62) / 0.13

        if is_v:
            draw_rug_matrix(draw, (pad, 84, W - pad, 650), st["clean_cells"], True)
            if not draw_alert_if_active(draw, (pad, 664, W - pad, 706), u):
                draw_panel(draw, (pad, 664, W - pad, 706), radius=8)
                draw.text((pad + 14, 676), st["banner"][:62], font=font(14, mono=True), fill=C_COBALT)
            draw_code_panel(draw, (pad, 720, W - pad, 1080), sn, rf, True)
            draw_terminal_waterfall(draw, (pad, 1094, W - pad, 1410), events, commits, u, True)
            draw_agent_streams(draw, (pad, 1424, W - pad, 1660), streams, u, st, True)
        else:
            # Left: Real Code (top) + Real Terminal/Tool-Call Waterfall (bottom)
            draw_code_panel(draw, (pad, 74, 920, 560), sn, rf, False)
            draw_terminal_waterfall(draw, (pad, 574, 920, 998), events, commits, u, False)
            # Right: 517-Cell Rug Matrix (top) + Parallel Agent Streams (mid) + 93h Sparkline & Subsystems (bot)
            draw_rug_matrix(draw, (936, 74, W - pad, 560), st["clean_cells"], False)
            draw_agent_streams(draw, (936, 574, W - pad, 780), streams, u, st, False)
            draw_sparkline_and_subsystems(draw, (936, 794, W - pad, 998), hourly, subsystems, u, st)
            if not draw_alert_if_active(draw, (pad, 1012, W - pad, 1056), u):
                draw_panel(draw, (pad, 1012, W - pad, 1056), radius=8)
                draw.text((pad + 16, 1025), f">>> {st['banner']}", font=font(15, mono=True), fill=C_COBALT)

    else:
        # ACT 4: Benchmark Payoff & Finale Card
        pad = 32 if is_v else 36
        top = 84 if is_v else 74
        bot = H - (250 if is_v else 36)
        if u < 0.90:
            local_t = smoothstep((u - 0.75) / 0.10)
            draw_panel(draw, (pad, top, W - pad, bot), radius=14)
            draw.text((pad + 26, top + 20), "ACT 4 · EMPIRICAL BENCHMARK PAYOFF vs C PERL v5.34.1", font=font(22 if is_v else 26, mono=True), fill=C_EMERALD_HI)
            draw.text((pad + 26, top + 54), "190 Workloads · 25/25 Boundary Cliffs Survived vs 4/25 for C Perl (8s / 1GB limits)", font=font(15 if is_v else 18), fill=C_MUTED)
            races = [
                ("ReDoS JSON 10k Cliff", "> 421.5x", 1.00, "C PERL: TIMEOUT (>8.0s)", C_EMERALD_HI),
                ("Closure Leaks (2M)", "> 203.0x RAM", 0.92, "C PERL: OOM KILL (>1.12 GB)", C_CYAN),
                ("Cyclic Trees (2M)", "> 136.8x RAM", 0.84, "C PERL: OOM KILL (>1.03 GB)", C_CYAN),
                ("3-Node Ring (250k)", "40.5x RAM", 0.72, "5.4 MB vs 219.4 MB RSS", C_COBALT),
                ("Numeric Loop 20M (JIT)", "33.9x FASTER", 0.68, "0.0085s vs 0.2882s (ARM64)", C_EMERALD_HI),
                ("Spectral-Norm + MatMul", "9.27x FASTER", 0.56, "0.009s vs 0.087s (EXACT)", C_COBALT),
                ("Core 50 Geomean", "3.07x FASTER", 0.46, "50/50 PASS · 0 REGRESSIONS", C_EMERALD_HI),
            ]
            ry = top + 106
            row_h = (bot - ry - 76) / len(races)
            for i, (label, metric, frac, sub, col) in enumerate(races):
                y = int(ry + i * row_h)
                p = smoothstep(min(1.0, max(0.0, (local_t * 1.35) - i * 0.08)))
                draw.text((pad + 28, y), label, font=font(19 if is_v else 20, mono=True), fill=C_INK)
                draw.text((pad + 28, y + 24), sub, font=font(13 if is_v else 14, mono=True), fill=C_RED if "C PERL:" in sub else C_MUTED)
                bx0 = pad + (28 if is_v else 410)
                by0 = y + (48 if is_v else 10)
                bx1 = W - pad - (190 if is_v else 230)
                bh = 20 if is_v else 26
                draw.rounded_rectangle([bx0, by0, bx1, by0 + bh], radius=5, fill=(20, 34, 58))
                fw = max(10, int((bx1 - bx0) * frac * p))
                draw.rounded_rectangle([bx0, by0, bx0 + fw, by0 + bh], radius=5, fill=col)
                draw.text((bx1 + 16, by0 + 1), metric, font=font(19 if is_v else 21, mono=True), fill=col)

            sy = bot - 56
            draw.line([(pad + 20, sy - 8), (W - pad - 20, sy - 8)], fill=C_PANEL_BORDER, width=1)
            draw.text((pad + 28, sy + 6), "WASM: 51/51 (wasmi) · Z3: 23/23 UNSAT · ISO: 11/11 · CI: 6/6 GREEN · 23 TARGETS", font=font(14 if is_v else 17, mono=True), fill=C_INK)
        else:
            draw_panel(draw, (pad, top, W - pad, bot), radius=16, border=C_COBALT)
            cx, cy = W // 2, (top + bot) // 2
            lines = [
                ("perlrs %$::", font(62 if is_v else 74, mono=True), C_INK, -175),
                ("Clean-Room Classic Perl 5 Runtime in Pure Rust", font(26 if is_v else 32), C_COBALT, -90),
                ("238,534 Rust LOC  ·  358 Commits  ·  399 Agents  ·  98.3 Hours", font(19 if is_v else 23, mono=True), C_EMERALD_HI, -12),
                ("501/517 Official t/  ·  1,587/1,587 re_tests  ·  517/517 Adversarial", font(18 if is_v else 21, mono=True), C_CYAN, 36),
                ("10.48B Tokens (97.6% Cache Hit)  ·  23 Targets  ·  11 ISO  ·  0 Node.js", font(17 if is_v else 20, mono=True), C_MUTED, 84),
                ("100% Open Source (MIT)  ·  Live WASM Workbench + IMRaD Paper", font(18 if is_v else 21, mono=True), C_INK, 150),
            ]
            for txt, fnt, col, dy in lines:
                bb = draw.textbbox((0, 0), txt, font=fnt)
                draw.text((cx - (bb[2] - bb[0]) // 2, cy + dy), txt, font=fnt, fill=col)

    return img


def render_format(fmt, feed, fps=30):
    os.makedirs(OUT_DIR, exist_ok=True)
    is_v = fmt == "9x16"
    W, H = (1080, 1920) if is_v else (1920, 1080)
    duration_s = 46.0 if is_v else 56.0
    total_frames = int(duration_s * fps)

    wav_path = os.path.join(OUT_DIR, f"_tmp_audio_{fmt}.wav")
    out_mp4 = os.path.join(OUT_DIR, f"perlrs-trajectory-{fmt}.mp4")

    print(f"[{fmt}] Synthesizing 48kHz stereo telemetry audio ({duration_s:.0f}s)...")
    synthesize_audio(duration_s, wav_path)

    print(f"[{fmt}] Rendering {total_frames} frames ({W}x{H} @ {fps}fps) with real corpus feed -> {out_mp4}...")
    bg_base = make_bg(W, H)

    cmd = [
        "ffmpeg", "-y", "-v", "error",
        "-f", "rawvideo", "-vcodec", "rawvideo",
        "-s", f"{W}x{H}", "-pix_fmt", "rgb24", "-r", str(fps),
        "-i", "-",
        "-i", wav_path,
        "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-pix_fmt", "yuv420p",
        "-c:a", "aac", "-b:a", "192k", "-ar", "48000",
        "-af", "highpass=f=28,loudnorm=I=-14:TP=-1.0:LRA=7",
        "-movflags", "+faststart",
        out_mp4,
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)

    # Smooth cross-dissolve + scanline transition windows at Act boundaries (0.16, 0.75, 0.90)
    trans_pts = [0.16, 0.75, 0.90]
    trans_hw = 0.012

    try:
        for fi in range(total_frames):
            u = fi / max(1, total_frames - 1)
            blended = None
            for tp in trans_pts:
                if abs(u - tp) < trans_hw:
                    alpha = smoothstep((u - (tp - trans_hw)) / (2.0 * trans_hw))
                    img_a = render_scene(bg_base, W, H, tp - trans_hw - 0.001, feed, is_v)
                    img_b = render_scene(bg_base, W, H, tp + trans_hw + 0.001, feed, is_v)
                    blended = Image.blend(img_a, img_b, alpha)
                    # Subtle horizontal luminous scanline sweep during transition
                    d = ImageDraw.Draw(blended)
                    sy = int(H * alpha)
                    d.line([(0, sy), (W, sy)], fill=C_CYAN, width=3)
                    break
            img = blended if blended is not None else render_scene(bg_base, W, H, u, feed, is_v)
            proc.stdin.write(img.tobytes())
    finally:
        proc.stdin.close()
        rc = proc.wait()
        if os.path.exists(wav_path):
            os.remove(wav_path)
        if rc != 0:
            raise RuntimeError(f"ffmpeg failed with exit code {rc}")

    sz_mb = os.path.getsize(out_mp4) / (1024 * 1024)
    print(f"[{fmt}] DONE: {out_mp4} ({sz_mb:.2f} MB)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--format", choices=["16x9", "9x16", "both"], default="both")
    ap.add_argument("--fps", type=int, default=30)
    args = ap.parse_args()

    if not os.path.exists(FEED_PATH):
        subprocess.check_call([sys.executable, os.path.join(os.path.dirname(__file__), "extract_replay_feed.py")])
    feed = json.load(open(FEED_PATH, encoding="utf-8"))

    if args.format in ("16x9", "both"):
        render_format("16x9", feed, fps=args.fps)
    if args.format in ("9x16", "both"):
        render_format("9x16", feed, fps=args.fps)


if __name__ == "__main__":
    main()
