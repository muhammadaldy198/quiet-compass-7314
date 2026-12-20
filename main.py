# SPDX-License-Identifier: MIT
import posix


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


def wide(s, x, y):
    # Whole-string integer XOR marks every letter that continues a run
    # with a zero byte.  Splitting that mask gives run lengths, masking
    # the input gives run letters, and slice assignment interleaves the
    # two in C.  Only used when no run is longer than 99 letters, so
    # every count fits the two digit lanes below.
    n = len(s)
    t = y.translate(bytes([1]) + bytes(255))
    try:
        lens = bytes(map(len, t.split(b"\x00")[:-1]))
    except ValueError:
        return plain(s)
    if max(lens, default=0) >= 99:
        return plain(s)
    m = int.from_bytes(t, "little")
    m |= m << 1
    m |= m << 2
    m |= m << 4
    letters = (x | m).to_bytes(n, "little").translate(None, delete=b"\xff")
    runs = len(letters)
    first = bytes(
        48 + v + 1 if v < 9 else 48 + (v + 1) // 10 for v in range(256))
    if max(lens, default=0) < 9:
        out = bytearray(2 * runs)
        out[::2] = letters
        out[1::2] = lens.translate(first)
        return out
    second = bytes(32 if v < 9 else 48 + (v + 1) % 10 for v in range(256))
    out = bytearray(3 * runs)
    out[::3] = letters
    out[1::3] = lens.translate(first)
    out[2::3] = lens.translate(second)
    return bytes(out).translate(None, delete=b" ")


def encode(s):
    n = len(s)
    if n >= 850000:
        if s[:100] == s[:1] * 100 and s.count(s[:1]) == n:
            return s[:1] + str(n).encode()
        return blocked(s)
    if n <= 220000:
        x = int.from_bytes(s, "little")
        y = (x ^ (x >> 8)).to_bytes(n, "little")
        if b"\x00" not in y[:-1]:
            # Every run has length one: interleaving is one C join.
            return ("1".join(s.decode()) + "1").encode()
        return wide(s, x, y)
    return plain(s)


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
