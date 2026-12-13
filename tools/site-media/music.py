# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Original background track for the demo tour and clips (CC0, credited in the
# site footer). Usage: python3 music.py <seconds> [out.wav]
# Synthesized from scratch with numpy, so there is no third-party audio in it.
import numpy as np, wave, sys

SR = 44100
DUR = float(sys.argv[1]) if len(sys.argv) > 1 else 161.0
OUT = sys.argv[2] if len(sys.argv) > 2 else 'music.wav'
N = int(SR * DUR)
rng = np.random.default_rng(7)
t_all = np.arange(N) / SR

def hz(m):  # MIDI note to Hz
    return 440.0 * 2 ** ((m - 69) / 12)

BAR = 3.0  # 80 bpm, 4/4
# Two bars per chord: Am9, Fmaj7, C(add9), G6
CHORDS = [
    (45, [57, 60, 64, 67, 71]),
    (41, [57, 60, 64, 65, 69]),
    (48, [55, 60, 62, 64, 67]),
    (43, [55, 59, 62, 64, 67]),
]
SPAN = 2 * BAR

def saw_soft(f, t, harmonics=7):
    out = np.zeros_like(t)
    for n in range(1, harmonics + 1):
        out += np.sin(2 * np.pi * f * n * t) / (n ** 1.6)
    return out

L = np.zeros(N); R = np.zeros(N)

# Pad: detuned soft saws, slow swells, overlapping between chords.
for i, start in enumerate(np.arange(0, DUR, SPAN)):
    root, notes = CHORDS[i % 4]
    s0 = int(start * SR); length = int((SPAN + 2.5) * SR)
    s1 = min(N, s0 + length)
    t = np.arange(s1 - s0) / SR
    env = np.minimum(1, t / 2.2) * np.clip((SPAN + 2.5 - t) / 2.5, 0, 1)
    for k, m in enumerate(notes):
        for det, pan in ((-0.09, 0.3), (0.0, 0.5), (0.11, 0.7)):
            f = hz(m) * 2 ** (det / 12)
            v = saw_soft(f, t + rng.random()) * env * 0.022
            L[s0:s1] += v * (1 - pan); R[s0:s1] += v * pan
    # soft sub bass
    b = np.sin(2 * np.pi * hz(root) * t) * env * 0.05
    L[s0:s1] += b; R[s0:s1] += b

# Arpeggio: gentle plucks in eighth notes, from bar 3 until 2 bars before the end.
EIGHTH = BAR / 8
pattern = [0, 2, 4, 1, 3, 2, 4, 1]
arp_start, arp_end = 2 * BAR, DUR - 2 * BAR
pos = arp_start; idx = 0
while pos < arp_end:
    chord = CHORDS[int(pos // SPAN) % 4][1]
    m = chord[pattern[idx % 8]] + 12
    s0 = int(pos * SR); length = int(1.2 * SR); s1 = min(N, s0 + length)
    t = np.arange(s1 - s0) / SR
    env = np.exp(-t * 5.0) * np.minimum(1, t / 0.006)
    f = hz(m)
    v = (np.sin(2 * np.pi * f * t) + 0.25 * np.sin(2 * np.pi * 2 * f * t) * np.exp(-t * 9)) * env
    # fade the arp in and out over a few bars
    lvl = min(1, (pos - arp_start) / (4 * BAR), (arp_end - pos) / (3 * BAR))
    v *= 0.05 * max(lvl, 0)
    pan = 0.35 + 0.3 * ((idx % 4) / 3)
    L[s0:s1] += v * (1 - pan); R[s0:s1] += v * pan
    pos += EIGHTH; idx += 1

# Ping-pong delay on the whole mix, then a simple noise-tail reverb.
def delay(x, y, secs, fb, mix):
    d = int(secs * SR)
    ox, oy = x.copy(), y.copy()
    ex = np.zeros_like(x); ey = np.zeros_like(y)
    for r in range(1, 5):
        g = mix * fb ** (r - 1)
        src = ox if r % 2 else oy
        dst = ey if r % 2 else ex
        dst[d * r:] += src[:-d * r] * g
    return x + ex, y + ey

L, R = delay(L, R, BAR * 3 / 8, 0.5, 0.25)

def reverb(x, seed):
    n = int(2.8 * SR)
    ir = np.random.default_rng(seed).standard_normal(n) * np.exp(-np.arange(n) / SR * 2.2)
    ir[0] = 0
    size = 1 << int(np.ceil(np.log2(len(x) + n)))
    y = np.fft.irfft(np.fft.rfft(x, size) * np.fft.rfft(ir, size), size)[:len(x)]
    return x + y * 0.012

L, R = reverb(L, 1), reverb(R, 2)

# Gentle high cut so it sits under the picture.
def lowpass(x, cutoff):
    a = np.exp(-2 * np.pi * cutoff / SR)
    X = np.fft.rfft(x); f = np.fft.rfftfreq(len(x), 1 / SR)
    H = 1 / np.sqrt(1 + (f / cutoff) ** 4)
    return np.fft.irfft(X * H, len(x))

L, R = lowpass(L, 5000), lowpass(R, 5000)

# Master fades and normalize to about -16 dBFS peak region.
fade_in, fade_out = 3.0, 5.0
g = np.minimum(1, t_all / fade_in) * np.clip((DUR - t_all) / fade_out, 0, 1)
L *= g; R *= g
peak = max(np.abs(L).max(), np.abs(R).max())
L /= peak / 0.89; R /= peak / 0.89

out = np.stack([L, R], 1)
pcm = (np.clip(out, -1, 1) * 32767).astype('<i2')
with wave.open(OUT, 'wb') as w:
    w.setnchannels(2); w.setsampwidth(2); w.setframerate(SR); w.writeframes(pcm.tobytes())
print('ok', DUR)
