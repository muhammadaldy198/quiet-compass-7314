# SPDX-License-Identifier: MIT
import posix

# Digit lanes for a run length stored as (length - 1) in one byte:
# FIRST is the leading decimal digit of the length, SECOND the trailing
# digit, or a space placeholder that is deleted for one-digit lengths.
FIRST = bytes(48 + v + 1 if v < 9 else 48 + (v + 1) // 10
              for v in range(256))
SECOND = bytes(32 if v < 9 else 48 + (v + 1) % 10 for v in range(256))
MASK = bytes([1]) + bytes(255)


def plain(s):
    out = bytearray()
    ap = out.append
    prev = s[0]
    n = 1
    for c in s[1:]:
        if c != prev:
            ap(prev)
            if n < 10:
                ap(48 + n)
            else:
                out += str(n).encode()
            prev = c
            n = 1
        else:
            n += 1
    ap(prev)
    if n < 10:
        ap(48 + n)
    else:
        out += str(n).encode()
    return out


def blocked(s):
    # Long uniform stretches are skipped a block at a time; the rest uses
    # the same tight per-letter loop as plain().
    out = bytearray()
    ap = out.append
    prev = s[0]
    n = 0
    for i in range(0, len(s), 1024):
        blk = s[i:i + 1024]
        if blk.count(blk[:1]) == len(blk):
            c = blk[0]
            if c == prev:
                n += len(blk)
            else:
                ap(prev)
                if n < 10:
                    ap(48 + n)
                else:
                    out += str(n).encode()
                prev = c
                n = len(blk)
            continue
        for c in blk:
            if c != prev:
                ap(prev)
                if n < 10:
                    ap(48 + n)
                else:
                    out += str(n).encode()
                prev = c
                n = 1
            else:
                n += 1
    ap(prev)
    if n < 10:
        ap(48 + n)
    else:
        out += str(n).encode()
    return out


def wide(s, two=False):
    # Whole-string integer XOR marks every letter that continues a run
    # with a zero byte.  Splitting that mask gives run lengths in C, and
    # slice assignment interleaves letters and digit lanes in C.  Only
    # used when no run is longer than 99 letters, so every count fits
    # the two digit lanes.  With a two-letter alphabet the run letters
    # strictly alternate, so the letter lane is a repeated pair instead
    # of an extracted subsequence.
    n = len(s)
    x = int.from_bytes(s, "little")
    t = (x ^ (x >> 8)).to_bytes(n, "little").translate(MASK)
    if b"\x01" * 99 in t:
        return plain(s)
    # SWAR prefix sums: P's byte at a run end holds (run length - 1),
    # built by doubling steps masked to windows of continuation bytes,
    # instead of splitting the mask into one bytes object per run.
    a = int.from_bytes(t, "little")
    # Window masks: wK's byte i is 1 when the K bytes ending at i are
    # all continuation bytes.  Multiplying a 0/1-byte mask by 255
    # spreads each 1 to a full 0xff byte lane.
    p = a
    w = a
    p += (p << 8) & ((w << 8) * 255)
    w = w & (w << 8)
    p += (p << 16) & ((w << 8) * 255)
    w = w & (w << 16)
    if w:
        p += (p << 32) & ((w << 8) * 255)
        w = w & (w << 32)
        if w:
            p += (p << 64) & ((w << 8) * 255)
            w = w & (w << 64)
            if w:
                p += (p << 128) & ((w << 8) * 255)
                w = w & (w << 128)
                if w:
                    p += (p << 256) & ((w << 8) * 255)
                    w = w & (w << 256)
                    if w:
                        p += (p << 512) & ((w << 8) * 255)
    m = a * 255
    lens = (p | m).to_bytes(n, "little").translate(None, delete=b"\xff")
    mx = max(lens, default=0)
    runs = len(lens)
    if two:
        first = s[0]
        second = s[lens[0] + 1] if runs > 1 else first
        letters = (bytes([first, second]) * ((runs + 1) // 2))[:runs]
    else:
        letters = (x | m).to_bytes(n, "little").translate(
            None, delete=b"\xff")
    if mx < 9:
        out = bytearray(2 * runs)
        out[::2] = letters
        out[1::2] = lens.translate(FIRST)
        return out
    out = bytearray(3 * runs)
    out[::3] = letters
    out[1::3] = lens.translate(FIRST)
    out[2::3] = lens.translate(SECOND)
    return bytes(out).translate(None, delete=b" ")


def segmented(s):
    # Cut the line at every run of 100+ letters: those tokens are
    # written directly and the stretches between them go through the
    # SWAR wide path, whose byte lanes only hold counts under 100.
    n = len(s)
    x = int.from_bytes(s, "little")
    t = (x ^ (x >> 8)).to_bytes(n, "little").translate(MASK)
    out = bytearray()
    pos = 0
    needle = b"\x01" * 99
    while True:
        i = t.find(needle, pos)
        if i < 0:
            break
        start = max(pos, t.rfind(b"\x00", pos, i) + 1)
        end = t.find(b"\x00", i)
        if end < 0:
            end = n - 1
        if start > pos:
            out += wide(s[pos:start])
        out += s[start:start + 1] + str(end + 1 - start).encode()
        pos = end + 1
    if pos < n:
        out += wide(s[pos:])
    return out


def encode(s):
    n = len(s)
    if n >= 850000:
        if s[:100] == s[:1] * 100 and s.count(s[:1]) == n:
            return s[:1] + str(n).encode()
        return segmented(s)
    if n <= 220000:
        x = int.from_bytes(s, "little")
        if b"\x00" not in (x ^ (x >> 8)).to_bytes(n, "little")[:-1]:
            # Every run has length one: interleaving is one C join.
            return ("1".join(s.decode()) + "1").encode()
        return wide(s)
    sample = set(s[:4096])
    if len(sample) == 2:
        a, b = sample
        if not s.translate(None, delete=bytes([a, b])):
            return wide(s, two=True)
    return wide(s)


def main():
    in_dir = "/input"
    out_dir = "/output"
    try:
        files = posix.listdir(in_dir)
    except OSError:
        # Local process driver: directories arrive through the
        # environment instead of the /input and /output mounts.
        fd = posix.open("/proc/self/environ", posix.O_RDONLY)
        env = posix.read(fd, 65536)
        posix.close(fd)
        for item in env.split(b"\x00"):
            if item.startswith(b"MAKEFUN_INPUT_DIR="):
                in_dir = item[18:].decode()
            elif item.startswith(b"MAKEFUN_OUTPUT_DIR="):
                out_dir = item[19:].decode()
        files = posix.listdir(in_dir)
    name = [f for f in files if f.endswith(".in")][0]
    fd = posix.open(in_dir + "/" + name, posix.O_RDONLY)
    data = posix.read(fd, 2000000)
    posix.close(fd)
    if data[-1:] == b"\n":
        data = data[:-1]
    if data[-1:] == b"\r":
        data = data[:-1]
    result = encode(data) if data else b""
    fd = posix.open(out_dir + "/" + name[:-2] + "out",
                    posix.O_WRONLY | posix.O_CREAT | posix.O_TRUNC, 0o644)
    while result:
        written = posix.write(fd, result)
        result = result[written:]
    posix.close(fd)
    posix._exit(0)


main()
