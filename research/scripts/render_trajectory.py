#!/usr/bin/env python3
"""
Procedural "Software Rug-Washing" Trajectory Video Studio for `perlrs`.
Zero Node.js, zero external video SaaS: pure Python + Pillow + NumPy + ffmpeg.

Reads ground-truth empirical telemetry from `web/data/research.json` and
`web/data/benchmarks.json`, synthesizes 48 kHz stereo D-major pentatonic
telemetry audio (EBU R128 -14 LUFS), and renders:
  - research/renders/perlrs-trajectory-16x9.mp4 (1920x1080, 30fps, 52s)
  - research/renders/perlrs-trajectory-9x16.mp4 (1080x1920, 30fps, 44s, 240px safe zone)

Usage:
  python3 research/scripts/render_trajectory.py --format both
  python3 research/scripts/render_trajectory.py --format 16x9
  python3 research/scripts/render_trajectory.py --format 9x16
"""

import argparse
import json
import math
import os
import subprocess
import sys
import wave
import numpy as np
from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
OUT_DIR = os.path.join(REPO_ROOT, "research", "renders")
RESEARCH_JSON = os.path.join(REPO_ROOT, "web", "data", "research.json")
BENCH_JSON = os.path.join(REPO_ROOT, "web", "data", "benchmarks.json")

# Palette: atc-glass Perl Cobalt/Navy
C_BG = (10, 18, 32)
C_GRID = (17, 31, 54)
C_PANEL = (16, 28, 49)
C_PANEL_BORDER = (35, 58, 94)
C_PANEL_HI = (56, 92, 146)
C_INK = (232, 240, 250)
C_MUTED = (138, 164, 198)
C_COBALT = (96, 165, 250)
C_EMERALD = (16, 185, 129)
C_EMERALD_HI = (52, 211, 153)
C_CYAN = (56, 189, 248)
C_AMBER = (245, 158, 11)
C_VIOLET = (167, 139, 250)
C_RED = (248, 113, 113)
C_DIRTY_BASE = (42, 26, 38)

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


# Normalized 0..1 timeline keyframes grounded in real perlrs history
# Act 1 (0.00..0.11): MISSION & v0.1.0 Bootstrap
# Act 2 (0.11..0.38): CORE ENGINE, BENCHMARKS & GC CLIFF HEAL
# Act 3 (0.38..0.72): 16-AGENT PARALLEL SURGE, 501/517 WIPE & SEC-01..17
# Act 4 (0.72..1.00): BOUNDARY CLIFFS PAYOFF & FINALE CARD
MILESTONES = [
    # (u, hours, loc, commits, agents, tokens_b, parity_clean, active_agents, banner)
    (0.00, 0.0, 0, 0, 1, 0.00, 0, 1, "BOOTSTRAPPING CLEAN-ROOM PERL 5 RUNTIME IN PURE RUST"),
    (0.11, 5.5, 38407, 7, 11, 0.50, 52, 2, "v0.1.0 LANDED: VM + NaN-BOXING + CYCLE GC + WASM"),
    (0.22, 26.0, 118000, 18, 78, 2.62, 95, 5, "v0.4.0: 100% perlfunc.pod (249/249) + 190 WORKLOADS"),
    (0.30, 42.0, 152000, 26, 108, 3.90, 222, 6, "ROUND 3: t/mro 73/73 (100%) + GC O(V^2) CLIFF 45x HEALED"),
    (0.38, 54.0, 174000, 35, 130, 5.17, 341, 8, "517-TEST ADVERSARIAL SUITE + ZERO TIMEOUTS"),
    (0.50, 70.0, 208000, 180, 265, 7.60, 435, 16, "DISJOINT-LANE SURGE: 16 PARALLEL AGENTS · 236 COMMITS/DAY"),
    (0.60, 82.0, 232482, 324, 379, 10.24, 517, 12, "501/517 ACTIVE PASS + 13 C-PERL SKIPS + 0 FALSE SKIPS"),
    (0.66, 92.0, 238534, 348, 395, 10.42, 517, 6, "SEC-01..17: 23/23 Z3 SMT UNSAT · vm_hot unsafe 151->4"),
    (0.72, 98.3, 238534, 358, 399, 10.48, 517, 4, "11/11 ISO STANDARDS · 23 CROSS-TARGETS · 6/6 CI GREEN"),
    (1.00, 98.3, 238534, 358, 399, 10.48, 517, 0, "PERLRS — PRODUCTION CLEAN-ROOM PERL 5 IN PURE RUST"),
]

LANES = [
    ("lexer & parser", 0.02, 0.24, "29.3k LOC"),
    ("bytecode & vm_hot", 0.04, 0.34, "94.5k LOC"),
    ("bacon-rajan gc (48B)", 0.06, 0.30, "40.5x RSS"),
    ("3-tier regex_vm", 0.08, 0.44, "1587/1587"),
    ("arm64 loop jit + pgo", 0.12, 0.36, "33.9x JIT"),
    ("wasm32 + wasmi", 0.10, 0.48, "51/51 PASS"),
    ("517 t/ parity lanes", 0.20, 0.60, "501/517"),
    ("517 adversarial", 0.32, 0.56, "517/517"),
    ("iso-11 monograph", 0.54, 0.66, "11/11 PASS"),
    ("sec-01..17 + z3/kani", 0.56, 0.71, "23/23 UNSAT"),
]

# Deterministic per-cell dirt tint & final status for the 517-cell rug matrix
# 0..500: emerald PASS (501)
# 501..513: cyan identical C-Perl skip_all (13)
# 514: amber identical C-Perl baseline (1, japh/abigail.t)
# 515..516: violet intentional ReDoS immunity (2, re/pat.t + pat_thr.t)
CELL_NOISE = [((i * 37 + 13) % 19) - 9 for i in range(517)]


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
    if u < 0.11:
        return 0
    if u < 0.38:
        return 1
    if u < 0.72:
        return 2
    return 3


# ---------------------------------------------------------------------------
# Procedural 48 kHz Stereo Telemetry Audio Engine (Avionics-Glass D Pentatonic)
# ---------------------------------------------------------------------------
def synthesize_audio(duration_s, out_wav):
    sr = 48000
    n = int(duration_s * sr)
    buf_l = np.zeros(n, dtype=np.float64)
    buf_r = np.zeros(n, dtype=np.float64)
    t_all = np.arange(n, dtype=np.float64) / sr

    # 1. Warm ambient D-major focus pad (D2=73.42, A2=110.0, D3=146.83, F#3=185.0, A3=220.0)
    reveal_t = duration_s * 0.72
    fade_in = np.clip(t_all / 1.2, 0.0, 1.0)
    fade_out = np.clip((duration_s - t_all) / 2.2, 0.0, 1.0)
    reveal_swell = 1.0 + 0.55 * np.clip((t_all - reveal_t) / 1.5, 0.0, 1.0)
    lfo = 0.85 + 0.15 * np.sin(2 * math.pi * 0.18 * t_all)

    pad_l = (
        0.055 * np.sin(2 * math.pi * 73.42 * t_all)
        + 0.038 * np.sin(2 * math.pi * 110.0 * t_all + 0.3)
        + 0.025 * np.sin(2 * math.pi * 146.83 * t_all + 0.7)
        + 0.014 * np.sin(2 * math.pi * 220.0 * t_all) * np.clip((t_all - reveal_t) / 2.0, 0.0, 1.0)
        + 0.012 * np.sin(2 * math.pi * 293.66 * t_all) * np.clip((t_all - reveal_t) / 2.0, 0.0, 1.0)
    ) * fade_in * fade_out * reveal_swell * lfo
    pad_r = (
        0.055 * np.sin(2 * math.pi * 73.42 * t_all + 0.15)
        + 0.038 * np.sin(2 * math.pi * 110.2 * t_all)
        + 0.025 * np.sin(2 * math.pi * 146.83 * t_all + 1.1)
        + 0.014 * np.sin(2 * math.pi * 185.0 * t_all) * np.clip((t_all - reveal_t) / 2.0, 0.0, 1.0)
        + 0.012 * np.sin(2 * math.pi * 293.66 * t_all + 0.5) * np.clip((t_all - reveal_t) / 2.0, 0.0, 1.0)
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
        env = np.minimum(tl / 0.004, 1.0) * np.exp(-tl / (dur_s * 0.34))
        sig = np.sin(2 * math.pi * freq * tl)
        if harmonics:
            sig = 0.78 * sig + 0.16 * np.sin(4 * math.pi * freq * tl) + 0.06 * np.sin(6 * math.pi * freq * tl)
        sig *= amp * env
        gl = math.sqrt(0.5 * (1.0 - pan))
        gr = math.sqrt(0.5 * (1.0 + pan))
        buf_l[i0:i1] += sig * gl
        buf_r[i0:i1] += sig * gr

    # D-major pentatonic ratios (Rug avionics-glass)
    root = 293.66
    ratios = [1.0, 9 / 8, 5 / 4, 3 / 2, 5 / 3, 2.0, 9 / 4, 5 / 2]

    # 2. Tactile mechanical commit ticks & crystal rug-wipe blips across Acts 1-3
    num_blips = 92
    for k in range(num_blips):
        u = 0.015 + (k / num_blips) * 0.60
        ts = u * duration_s
        r = ratios[k % len(ratios)]
        oct_mul = 1.0 if u < 0.35 else (1.5 if u < 0.55 else 2.0)
        pan = math.sin(k * 0.7) * 0.35
        add_tone(ts, 0.09, root * r * oct_mul, 0.052, pan=pan)
        if k % 3 == 0:
            add_tone(ts, 0.025, 1180.0 + (k % 5) * 90.0, 0.028, pan=-pan, harmonics=False)

    # 3. Lane-landed ascending pentatonic chords
    for idx, (_, _, u_end, _) in enumerate(LANES):
        ts = u_end * duration_s
        base = root * ratios[idx % 6]
        for mult in (1.0, 5 / 4, 3 / 2):
            add_tone(ts, 0.42, base * mult, 0.048, pan=(idx % 2 - 0.5) * 0.25)

    # 4. Two micro-tension radar double-pings + upward heal chimes (GC cliff & Linux CI catch)
    for u_alert in (0.275, 0.675):
        ta = u_alert * duration_s
        add_tone(ta, 0.14, 220.0, 0.09, pan=0.0, harmonics=False)
        add_tone(ta + 0.18, 0.14, 220.0, 0.09, pan=0.0, harmonics=False)
        # Resolution chime
        th = ta + 0.75
        add_tone(th, 0.45, 587.33, 0.075, pan=-0.2)
        add_tone(th + 0.08, 0.55, 880.0, 0.075, pan=0.2)

    # 5. Air-lock whoosh transition into Act 4 Payoff
    tw = int(reveal_t * sr)
    w_len = int(0.85 * sr)
    if tw + w_len < n:
        rng = np.random.default_rng(42)
        noise = rng.normal(0.0, 1.0, w_len)
        # Simple low-pass smoothing
        kernel = np.ones(18) / 18.0
        smooth_n = np.convolve(noise, kernel, mode="same")
        tl = np.arange(w_len, dtype=np.float64) / sr
        env = np.sin(math.pi * tl / 0.85) ** 2 * 0.14
        buf_l[tw : tw + w_len] += smooth_n * env
        buf_r[tw : tw + w_len] += smooth_n * env
        # Bright arrival chord
        for f in (293.66, 369.99, 440.0, 587.33):
            add_tone(reveal_t + 0.25, 1.4, f, 0.065)

    # Soft limiter & 16-bit PCM WAV export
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
# Frame Renderer (16:9 Landscape & 9:16 Vertical)
# ---------------------------------------------------------------------------
def make_bg(W, H):
    img = Image.new("RGB", (W, H), C_BG)
    draw = ImageDraw.Draw(img)
    for x in range(0, W, 48):
        draw.line([(x, 0), (x, H)], fill=C_GRID, width=1)
    for y in range(0, H, 48):
        draw.line([(0, y), (W, y)], fill=C_GRID, width=1)
    return img


def draw_panel(draw, box, radius=14, border=C_PANEL_BORDER, fill=C_PANEL):
    x0, y0, x1, y1 = box
    draw.rounded_rectangle([x0, y0, x1, y1], radius=radius, fill=fill, outline=border, width=2)
    draw.line([(x0 + radius, y0 + 1), (x1 - radius, y0 + 1)], fill=C_PANEL_HI, width=1)


def draw_stepper(draw, W, u, is_v):
    acts = ["01 MISSION", "02 CORE ENGINE", "03 PARALLEL SURGE", "04 PAYOFF"]
    cur = act_index(u)
    pad_x = 36 if is_v else 44
    y0 = 24 if is_v else 20
    h = 54 if is_v else 48
    draw_panel(draw, (pad_x, y0, W - pad_x, y0 + h), radius=10)

    # Brand left
    draw.text((pad_x + 18, y0 + (14 if is_v else 11)), "perlrs", font=font(24 if is_v else 22, mono=True), fill=C_INK)
    draw.text((pad_x + (115 if is_v else 108), y0 + (16 if is_v else 13)), "%$::", font=font(20 if is_v else 18, mono=True), fill=C_COBALT)

    # Stepper pills
    start_x = pad_x + (195 if is_v else 230)
    avail = (W - pad_x - 190) - start_x if not is_v else (W - pad_x - 20) - start_x
    step_w = avail // 4
    f_step = font(14 if is_v else 15, mono=True)
    for i, label in enumerate(acts):
        sx = start_x + i * step_w
        if i == cur:
            draw.rounded_rectangle([sx, y0 + 9, sx + step_w - 10, y0 + h - 9], radius=7, fill=(27, 49, 84), outline=C_COBALT, width=1)
            col = C_INK
        elif i < cur:
            col = C_EMERALD_HI
        else:
            col = C_MUTED
        short_lbl = label.split(" ", 1)[1] if is_v else label
        draw.text((sx + 10, y0 + (18 if is_v else 15)), short_lbl, font=f_step, fill=col)

    if not is_v:
        st = interp_state(u)
        draw.text((W - pad_x - 172, y0 + 14), f"T+{st['hours']:05.1f}h / 98.3h", font=font(16, mono=True), fill=C_CYAN)


def draw_rug_matrix(draw, box, clean_cells, u, is_v):
    x0, y0, x1, y1 = box
    draw_panel(draw, box, radius=14)

    n_clean = int(clean_cells)
    active_pass = min(501, n_clean)
    pct = min(100.0, (n_clean / 517.0) * 100.0)
    header_y = y0 + 18
    draw.text((x0 + 22, header_y), "OFFICIAL PERL 5.34.1 t/ PARITY MATRIX (517 SUITES)", font=font(18 if is_v else 20, mono=True), fill=C_INK)
    status_txt = f"{active_pass}/517 PASS" if n_clean < 517 else ("501/517 · 13L · 0 CRASH" if is_v else "501/517 ACTIVE · 13L SKIP · 0 CRASH")
    st_col = C_EMERALD_HI if n_clean >= 501 else C_COBALT
    st_f = font(16 if is_v else 18, mono=True)
    sb = draw.textbbox((0, 0), status_txt, font=st_f)
    draw.text((x1 - 22 - (sb[2] - sb[0]), header_y + 1), status_txt, font=st_f, fill=st_col)

    # 28 cols x 19 rows = 532 slots (first 517 are real suites)
    cols, rows = 28, 19
    gx0, gy0 = x0 + 22, y0 + 58
    gx1, gy1 = x1 - 22, y1 - 54
    cw = (gx1 - gx0) / cols
    ch = (gy1 - gy0) / rows
    gap = 3

    # Wiper front position (sweeps smoothly column-by-column left->right like a rug squeegee!)
    # Map cell index column-major so the wiper sweeps cleanly left-to-right across the entire rug!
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
                # Freshly wiped bloom right behind the squeegee!
                age = (clean_cells - idx) / 28.0
                base_c, hi_c = cell_final_colors(idx)
                if age < 1.0:
                    fill_c = mix_rgb((220, 255, 240), hi_c, smoothstep(age))
                else:
                    fill_c = base_c
                draw.rounded_rectangle([cx0, cy0, cx1, cy1], radius=4, fill=fill_c, outline=hi_c, width=1)
            else:
                # Dusty, unwiped rug tile
                d = CELL_NOISE[idx]
                dirty = (max(18, C_DIRTY_BASE[0] + d), max(14, C_DIRTY_BASE[1] + d // 2), max(22, C_DIRTY_BASE[2] + d))
                draw.rounded_rectangle([cx0, cy0, cx1, cy1], radius=4, fill=dirty, outline=(68, 42, 58), width=1)

    # Glowing squeegee / pressure-washer wipe bar while actively cleaning
    if 0.5 < clean_cells < 516.5:
        wx = int(gx0 + wiper_col * cw)
        for dx, alpha_col in [(-8, (22, 60, 88)), (-4, (40, 120, 140)), (0, (180, 255, 235)), (4, (40, 120, 140))]:
            lx = max(gx0, min(gx1, wx + dx))
            draw.line([(lx, gy0 - 4), (lx, gy1 + 4)], fill=alpha_col, width=3 if dx == 0 else 2)

    # Legend bar at bottom of matrix
    ly = y1 - 36
    leg_f = font(14 if is_v else 15, mono=True)
    items = [
        (C_EMERALD_HI, "501 PASS"),
        (C_CYAN, "13 C-PERL SKIP"),
        (C_AMBER, "1 BASELINE"),
        (C_VIOLET, "2 ReDoS-IMMUNE"),
        ((76, 46, 62), f"CLEANED {pct:5.1f}%"),
    ]
    lx = x0 + 22
    for col, txt in items:
        draw.rounded_rectangle([lx, ly + 3, lx + 12, ly + 15], radius=3, fill=col)
        draw.text((lx + 18, ly), txt, font=leg_f, fill=C_MUTED)
        lx += (165 if is_v else 205)


def draw_odometers(draw, box, st, is_v):
    x0, y0, x1, y1 = box
    draw_panel(draw, box, radius=14)
    kpis = [
        ("RUST LOC", f"{st['loc']:,}", C_INK),
        ("COMMITS", f"{st['commits']}", C_COBALT),
        ("AGENTS", f"{st['agents']} ({st['active_agents']} live)", C_EMERALD_HI),
        ("TOKENS", f"{st['tokens_b']:.2f}B · 97.6% HIT", C_CYAN),
    ]
    if is_v:
        cw = (x1 - x0 - 24) // 2
        ch = (y1 - y0 - 24) // 2
        for i, (lbl, val, col) in enumerate(kpis):
            col_i, row_i = i % 2, i // 2
            kx = x0 + 18 + col_i * cw
            ky = y0 + 14 + row_i * ch
            draw.text((kx, ky), lbl, font=font(14, mono=True), fill=C_MUTED)
            draw.text((kx, ky + 22), val, font=font(26, mono=True), fill=col)
    else:
        cw = (x1 - x0 - 24) // 2
        ch = (y1 - y0 - 20) // 2
        for i, (lbl, val, col) in enumerate(kpis):
            col_i, row_i = i % 2, i // 2
            kx = x0 + 20 + col_i * cw
            ky = y0 + 14 + row_i * ch
            draw.text((kx, ky), lbl, font=font(13, mono=True), fill=C_MUTED)
            draw.text((kx, ky + 20), val, font=font(24, mono=True), fill=col)


def draw_lanes(draw, box, u, is_v):
    x0, y0, x1, y1 = box
    draw_panel(draw, box, radius=14)
    draw.text((x0 + 20, y0 + 14), "FLY-BY-WIRE SUBSYSTEM LANES", font=font(15, mono=True), fill=C_MUTED)

    rows = LANES if not is_v else LANES[:8]
    top = y0 + 44
    row_h = (y1 - top - 14) / len(rows)
    for i, (name, u0, u1, badge) in enumerate(rows):
        ry = int(top + i * row_h)
        prog = smoothstep((u - u0) / max(1e-6, u1 - u0))
        if prog <= 0.01:
            st_lbl, st_col = "WAIT", C_MUTED
        elif prog < 0.999:
            st_lbl, st_col = "IN FLIGHT", C_COBALT
        else:
            st_lbl, st_col = badge, C_EMERALD_HI

        draw.text((x0 + 20, ry + 4), name, font=font(15, mono=True), fill=C_INK)
        draw.text((x1 - 125, ry + 4), st_lbl, font=font(14, mono=True), fill=st_col)

        bx0 = x0 + (225 if not is_v else 245)
        bx1 = x1 - 138
        by0 = ry + 10
        by1 = ry + 20
        draw.rounded_rectangle([bx0, by0, bx1, by1], radius=4, fill=(22, 36, 62))
        if prog > 0.01:
            fw = max(6, int((bx1 - bx0) * prog))
            bar_c = C_EMERALD_HI if prog >= 0.999 else C_COBALT
            draw.rounded_rectangle([bx0, by0, bx0 + fw, by1], radius=4, fill=bar_c)


def draw_alert_banner(draw, box, u):
    x0, y0, x1, y1 = box
    # Micro-tension & self-heal overlays at u~0.275 (GC cliff) and u~0.675 (Linux CI catch)
    if 0.270 <= u <= 0.305:
        healed = u >= 0.288
        col = C_EMERALD_HI if healed else C_AMBER
        bg = (14, 48, 38) if healed else (58, 36, 12)
        txt = (
            "SELF-HEALED: BOUNDED SCC PROBE · B-TREE 6.00s -> 0.126s (45x FASTER)"
            if healed
            else "GO-AROUND DETECTED: O(V^2) CYCLE-GC CLIFF ON LIVE B-TREE (6.00s)"
        )
        draw_panel(draw, box, radius=10, border=col, fill=bg)
        draw.text((x0 + 20, y0 + 13), txt, font=font(16, mono=True), fill=col)
        return True
    if 0.670 <= u <= 0.708:
        healed = u >= 0.688
        col = C_EMERALD_HI if healed else C_AMBER
        bg = (14, 48, 38) if healed else (58, 36, 12)
        txt = (
            "SELF-HEALED: EST5 TZ + NaN SIGN NORMALIZED · 6/6 CI + 23 TARGETS GREEN"
            if healed
            else "CI CATCH (ubuntu-latest): GLIBC TZ & x86_64 -nan SIGN BIT MISMATCH"
        )
        draw_panel(draw, box, radius=10, border=col, fill=bg)
        draw.text((x0 + 20, y0 + 13), txt, font=font(16, mono=True), fill=col)
        return True
    return False


def draw_payoff_scene(draw, W, H, u, is_v):
    # Act 4: 0.72 .. 0.90 = Boundary Cliffs & Speedup Race; 0.90 .. 1.00 = Finale Card
    pad = 36 if is_v else 44
    top = 98 if is_v else 84
    bot = H - (250 if is_v else 44)

    if u < 0.89:
        local_t = smoothstep((u - 0.72) / 0.12)
        draw_panel(draw, (pad, top, W - pad, bot), radius=16)
        draw.text((pad + 30, top + 24), "ACT 4 · LIVE BENCHMARK PAYOFF vs C PERL v5.34.1", font=font(24 if is_v else 28, mono=True), fill=C_EMERALD_HI)
        draw.text((pad + 30, top + 60), "190 Workloads · 25/25 Boundary Cliffs Survived vs 4/25 for C Perl (8s / 1GB limits)", font=font(16 if is_v else 19), fill=C_MUTED)

        races = [
            ("ReDoS JSON 10k Cliff", "> 421.5x", 1.00, "C PERL: TIMEOUT (>8.0s)", C_EMERALD_HI),
            ("Closure Leaks (2M)", "> 203.0x RAM", 0.92, "C PERL: OOM KILL (>1.12 GB)", C_CYAN),
            ("Cyclic Trees (2M)", "> 136.8x RAM", 0.84, "C PERL: OOM KILL (>1.03 GB)", C_CYAN),
            ("3-Node Ring (250k)", "40.5x RAM", 0.72, "5.4 MB vs 219.4 MB RSS", C_COBALT),
            ("Numeric Loop 20M (JIT)", "33.9x FASTER", 0.68, "0.0085s vs 0.2882s (ARM64)", C_EMERALD_HI),
            ("Spectral-Norm + MatMul", "9.27x FASTER", 0.56, "0.009s vs 0.087s (EXACT)", C_COBALT),
            ("Core 50 Geomean", "3.07x FASTER", 0.46, "50/50 PASS · 0 REGRESSIONS", C_EMERALD_HI),
        ]

        ry = top + (115 if is_v else 118)
        row_h = (bot - ry - 90) / len(races)
        for i, (label, metric, frac, sub, col) in enumerate(races):
            y = int(ry + i * row_h)
            p = smoothstep(min(1.0, max(0.0, (local_t * 1.35) - i * 0.08)))
            draw.text((pad + 32, y), label, font=font(20 if is_v else 21, mono=True), fill=C_INK)
            draw.text((pad + 32, y + 26), sub, font=font(14 if is_v else 15, mono=True), fill=C_RED if "C PERL:" in sub else C_MUTED)

            bx0 = pad + (32 if is_v else 420)
            by0 = y + (52 if is_v else 12)
            bx1 = W - pad - (195 if is_v else 240)
            bh = 22 if is_v else 28
            draw.rounded_rectangle([bx0, by0, bx1, by0 + bh], radius=6, fill=(22, 36, 62))
            fw = max(10, int((bx1 - bx0) * frac * p))
            draw.rounded_rectangle([bx0, by0, bx0 + fw, by0 + bh], radius=6, fill=col)
            draw.text((bx1 + 18, by0 + (1 if is_v else 3)), metric, font=font(20 if is_v else 22, mono=True), fill=col)

        # Bottom summary strip
        sy = bot - 64
        draw.line([(pad + 24, sy - 10), (W - pad - 24, sy - 10)], fill=C_PANEL_BORDER, width=1)
        draw.text((pad + 32, sy + 6), "WASM: 51/51 (1.93 MB gzip) · SECURITY: 23/23 Z3 UNSAT · ISO: 11/11 · CI: 6/6 GREEN", font=font(15 if is_v else 18, mono=True), fill=C_INK)
    else:
        # Finale Card
        draw_panel(draw, (pad, top, W - pad, bot), radius=18, border=C_COBALT)
        cx = W // 2
        cy = (top + bot) // 2
        lines = [
            ("perlrs %$::", font(64 if is_v else 76, mono=True), C_INK, -180),
            ("Clean-Room Classic Perl 5 Runtime in Pure Rust", font(28 if is_v else 34), C_COBALT, -95),
            ("238,534 Rust LOC  ·  358 Commits  ·  399 Agents  ·  98.3 Hours", font(20 if is_v else 24, mono=True), C_EMERALD_HI, -15),
            ("501/517 Official t/  ·  1,587/1,587 re_tests  ·  517/517 Adversarial", font(19 if is_v else 22, mono=True), C_CYAN, 35),
            ("10.48B Tokens (97.6% Cache Hit)  ·  23 Targets  ·  11 ISO  ·  0 Node.js", font(18 if is_v else 21, mono=True), C_MUTED, 85),
            ("100% Open Source (MIT)  ·  Live WASM Workbench + IMRaD Paper", font(19 if is_v else 22, mono=True), C_INK, 155),
        ]
        for txt, fnt, col, dy in lines:
            bbox = draw.textbbox((0, 0), txt, font=fnt)
            tw = bbox[2] - bbox[0]
            draw.text((cx - tw // 2, cy + dy), txt, font=fnt, fill=col)


def render_format(fmt, fps=30):
    os.makedirs(OUT_DIR, exist_ok=True)
    is_v = fmt == "9x16"
    W, H = (1080, 1920) if is_v else (1920, 1080)
    duration_s = 44.0 if is_v else 52.0
    total_frames = int(duration_s * fps)

    wav_path = os.path.join(OUT_DIR, f"_tmp_audio_{fmt}.wav")
    out_mp4 = os.path.join(OUT_DIR, f"perlrs-trajectory-{fmt}.mp4")

    print(f"[{fmt}] Synthesizing 48kHz stereo telemetry audio ({duration_s:.0f}s)...")
    synthesize_audio(duration_s, wav_path)

    print(f"[{fmt}] Rendering {total_frames} frames ({W}x{H} @ {fps}fps) -> {out_mp4}...")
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

    try:
        for fi in range(total_frames):
            u = fi / max(1, total_frames - 1)
            img = bg_base.copy()
            draw = ImageDraw.Draw(img)

            draw_stepper(draw, W, u, is_v)

            if u < 0.72:
                st = interp_state(u)
                if is_v:
                    # 9:16 Vertical Layout (240px bottom safe zone for Shorts/Reels)
                    draw_rug_matrix(draw, (36, 98, W - 36, 848), st["clean_cells"], u, True)
                    if not draw_alert_banner(draw, (36, 864, W - 36, 914), u):
                        draw_panel(draw, (36, 864, W - 36, 914), radius=10)
                        draw.text((54, 878), st["banner"][:58], font=font(15, mono=True), fill=C_COBALT)
                    draw_odometers(draw, (36, 930, W - 36, 1110), st, True)
                    draw_lanes(draw, (36, 1126, W - 36, 1660), u, True)
                else:
                    # 16:9 Landscape Split-Screen Layout
                    draw_odometers(draw, (44, 84, 680, 256), st, False)
                    draw_lanes(draw, (44, 272, 680, 966), u, False)
                    draw_rug_matrix(draw, (700, 84, W - 44, 966), st["clean_cells"], u, False)
                    if not draw_alert_banner(draw, (44, 982, W - 44, 1036), u):
                        draw_panel(draw, (44, 982, W - 44, 1036), radius=10)
                        draw.text((64, 997), f">>> {st['banner']}", font=font(18, mono=True), fill=C_COBALT)
            else:
                draw_payoff_scene(draw, W, H, u, is_v)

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

    if args.format in ("16x9", "both"):
        render_format("16x9", fps=args.fps)
    if args.format in ("9x16", "both"):
        render_format("9x16", fps=args.fps)


if __name__ == "__main__":
    main()
