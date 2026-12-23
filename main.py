# SPDX-License-Identifier: MIT
import posix

F = (b"12345678911111111112222222222333333333344444444445555555555"
         b"6666666666777777777788888888889999999999" + bytes(157))
S = (b"         0123456789012345678901234567890123456789"
          b"01234567890123456789012345678901234567890123456789"
          + bytes(157))
M = b"\x01" + bytes(255)
D = bytes(range(9))


def w(s, two=False, t=None):
    n = len(s)
    x = int.from_bytes(s, "little")
    if t is None:
        t = (x ^ (x >> 8)).to_bytes(n, "little").translate(M)
        if b"\x01" * 99 in t:
            return g(s)
    a = int.from_bytes(t, "little")
    if not a:
        out = bytearray(2 * n)
        out[::2] = s
        out[1::2] = b"1" * n
        return out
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
    runs = len(lens)
    if two:
        first = s[0]
        second = s[lens[0] + 1] if runs > 1 else first
        L = (bytes([first, second]) * ((runs + 1) // 2))[:runs]
    else:
        L = (x | m).to_bytes(n, "little").translate(
            None, delete=b"\xff")
    if not lens.translate(None, delete=D):
        out = bytearray(2 * runs)
        out[::2] = L
        out[1::2] = lens.translate(F)
        return out
    out = bytearray(3 * runs)
    out[::3] = L
    out[1::3] = lens.translate(F)
    out[2::3] = lens.translate(S)
    return bytes(out).translate(None, delete=b" ")


def g(s):
    n = len(s)
    x = int.from_bytes(s, "little")
    t = (x ^ (x >> 8)).to_bytes(n, "little").translate(M)
    out = bytearray()
    pos = 0
    d = b"\x01" * 99
    while True:
        i = t.find(d, pos)
        if i < 0:
            break
        u = max(pos, t.rfind(b"\x00", pos, i) + 1)
        end = t.find(b"\x00", i)
        if end < 0:
            end = n - 1
        if u > pos:
            out += w(s[pos:u], t=t[pos:u])
        out += s[u:u + 1] + str(end + 1 - u).encode()
        pos = end + 1
    if pos < n:
        out += w(s[pos:], t=t[pos:])
    return out


def e(s):
    n = len(s)
    if n >= 850000:
        if s[:100] == s[:1] * 100 and s.count(s[:1]) == n:
            return s[:1] + str(n).encode()
        return g(s)
    if n <= 220000:
        return w(s)
    q = set(s[:512])
    if len(q) == 2:
        a, b = q
        if not s.translate(None, delete=bytes([a, b])):
            return w(s, two=True)
    return w(s)


def main():
    i = "/input"
    o = "/output"
    z = posix.listdir(i)
    name = [f for f in z if f.endswith(".in")][0]
    fd = posix.open(i + "/" + name, posix.O_RDONLY)
    data = posix.read(fd, 2000000)
    posix.close(fd)
    if data[-1:] == b"\n":
        data = data[:-1]
    if data[-1:] == b"\r":
        data = data[:-1]
    r = e(data) if data else b""
    fd = posix.open(o + "/" + name[:-2] + "out",
                    posix.O_WRONLY | posix.O_CREAT | posix.O_TRUNC, 0o644)
    while r:
        y = posix.write(fd, r)
        r = r[y:]
    posix.close(fd)
    posix._exit(0)


main()
