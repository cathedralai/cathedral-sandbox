#!/usr/bin/env python3
"""Minimal RFB (VNC) client: grab one full frame as PNG, or send pointer/keys.

Usage:
  rfb.py snap HOST PORT OUT.png
  rfb.py input HOST PORT X Y TEXT     (move to X,Y, left click, type TEXT, Enter)
Only security type None is supported (wayvnc default with no config).
"""
import socket
import struct
import sys
import time
import zlib


def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError("server closed the connection")
        b += c
    return b


def connect(host, port):
    s = socket.create_connection((host, int(port)), timeout=30)
    ver = recvn(s, 12)
    s.sendall(b"RFB 003.008\n")
    n = recvn(s, 1)[0]
    if n == 0:
        ln = struct.unpack(">I", recvn(s, 4))[0]
        raise RuntimeError("server refused: %r" % recvn(s, ln))
    types = list(recvn(s, n))
    if 1 not in types:
        raise RuntimeError("no None security type offered: %r" % types)
    s.sendall(bytes([1]))
    if struct.unpack(">I", recvn(s, 4))[0] != 0:
        raise RuntimeError("security handshake failed")
    s.sendall(b"\x01")  # shared session
    w, h = struct.unpack(">HH", recvn(s, 4))
    recvn(s, 16)  # server pixel format
    nl = struct.unpack(">I", recvn(s, 4))[0]
    name = recvn(s, nl)
    # 32 bpp, depth 24, little endian, true colour, R<<16 G<<8 B
    s.sendall(struct.pack(">BxxxBBBBHHHBBBxxx", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))
    s.sendall(struct.pack(">BxHi", 2, 1, 0))  # raw encoding only
    return s, w, h, ver, name


def fetch(s, w, h):
    s.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, w, h))
    fb = bytearray(w * h * 4)
    while True:
        t = recvn(s, 1)[0]
        if t == 0:
            recvn(s, 1)
            nrect = struct.unpack(">H", recvn(s, 2))[0]
            for _ in range(nrect):
                x, y, rw, rh, enc = struct.unpack(">HHHHi", recvn(s, 12))
                if enc == 0:
                    data = recvn(s, rw * rh * 4)
                    for row in range(rh):
                        o = ((y + row) * w + x) * 4
                        fb[o:o + rw * 4] = data[row * rw * 4:(row + 1) * rw * 4]
                else:
                    raise RuntimeError("unexpected encoding %d" % enc)
            return fb
        if t == 2:
            continue  # bell
        if t == 3:
            recvn(s, 3)
            ln = struct.unpack(">I", recvn(s, 4))[0]
            recvn(s, ln)
            continue
        raise RuntimeError("unexpected server message %d" % t)


def write_png(path, w, h, fb):
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        row = fb[y * w * 4:(y + 1) * w * 4]
        for x in range(w):
            b, g, r = row[x * 4], row[x * 4 + 1], row[x * 4 + 2]
            raw += bytes((r, g, b))

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(bytes(raw), 6)))
        f.write(chunk(b"IEND", b""))


def stats(w, h, fb):
    colours = set()
    nonblack = 0
    for i in range(0, w * h * 4, 4 * 7):  # sample every 7th pixel
        px = bytes(fb[i:i + 3])
        colours.add(px)
        if px != b"\x00\x00\x00":
            nonblack += 1
    return len(colours), nonblack


KEYSYM = {"\n": 0xFF0D}


def main():
    mode, host, port = sys.argv[1], sys.argv[2], sys.argv[3]
    t0 = time.monotonic()
    s, w, h, ver, name = connect(host, port)
    if mode == "snap":
        fb = fetch(s, w, h)
        write_png(sys.argv[4], w, h, fb)
        ncol, nonblack = stats(w, h, fb)
        print("server=%s name=%s size=%dx%d sampled_colours=%d sampled_nonblack=%d ms=%.0f"
              % (ver.decode().strip(), name.decode(errors="replace"), w, h, ncol, nonblack,
                 (time.monotonic() - t0) * 1000))
    elif mode == "watch":
        # Pull incremental updates for N seconds; count frames that carried pixels.
        secs = float(sys.argv[4])
        frames = 0
        pixels = 0
        end = time.monotonic() + secs
        s.sendall(struct.pack(">BBHH" + "HH", 3, 0, 0, 0, w, h))
        while time.monotonic() < end:
            t = recvn(s, 1)[0]
            if t != 0:
                raise RuntimeError("unexpected server message %d" % t)
            recvn(s, 1)
            nrect = struct.unpack(">H", recvn(s, 2))[0]
            for _ in range(nrect):
                x, y, rw, rh, enc = struct.unpack(">HHHHi", recvn(s, 12))
                recvn(s, rw * rh * 4)
                pixels += rw * rh
            frames += 1
            s.sendall(struct.pack(">BBHHHH", 3, 1, 0, 0, w, h))
        print("watch secs=%.0f updates=%d fps=%.1f pixels=%d" % (secs, frames, frames / secs, pixels))
    elif mode == "input":
        x, y, text = int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
        s.sendall(struct.pack(">BBHH", 5, 0, x, y))
        time.sleep(0.2)
        s.sendall(struct.pack(">BBHH", 5, 1, x, y))
        time.sleep(0.05)
        s.sendall(struct.pack(">BBHH", 5, 0, x, y))
        time.sleep(0.3)
        for ch in text + "\n":
            ks = KEYSYM.get(ch, ord(ch))
            s.sendall(struct.pack(">BBxxI", 4, 1, ks))
            time.sleep(0.02)
            s.sendall(struct.pack(">BBxxI", 4, 0, ks))
            time.sleep(0.02)
        time.sleep(0.5)
        print("input sent: move %d,%d click type %r enter" % (x, y, text))
    s.close()


if __name__ == "__main__":
    main()
