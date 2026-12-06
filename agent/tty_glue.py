# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

# magshell tty glue: carries an agent's byte streams over a terminal.
#
# When magshell can only start an agent inside a pty (su on FreeBSD needs a
# terminal), this runs first, with the terminal already in raw mode. It moves
# the terminal off descriptors 0-2 (so nothing else can write to it), then
# frames everything as base64 lines, so only [A-Za-z0-9+/=] and newlines
# cross the terminal and its line discipline has nothing to act on:
#   in:  one line per chunk: base64(chunk)
#   out: "O" + base64(chunk) for stdout, "E" + base64(chunk) for stderr
# Then it reads "<length>\n<agent source>" from the stream and runs it,
# exactly as the normal loader does.
#
# Like the agent: Python 3.6+, standard library only, never written to disk.
import base64
import io
import os
import sys

_tty_in = os.dup(0)
_tty_out = os.dup(1)


class _FramedIn(io.RawIOBase):
    def __init__(self):
        self._lines = b""
        self._chunk = b""

    def readable(self):
        return True

    def readinto(self, b):
        while not self._chunk:
            while b"\n" not in self._lines:
                data = os.read(_tty_in, 65536)
                if not data:
                    return 0
                self._lines += data
            line, self._lines = self._lines.split(b"\n", 1)
            line = line.strip()
            if line:
                self._chunk = base64.b64decode(line)
        n = min(len(b), len(self._chunk))
        b[:n] = self._chunk[:n]
        self._chunk = self._chunk[n:]
        return n


class _FramedOut(io.RawIOBase):
    def __init__(self, tag):
        self._tag = tag

    def writable(self):
        return True

    def write(self, b):
        b = bytes(b)
        if b:
            data = self._tag + base64.b64encode(b) + b"\n"
            while data:
                data = data[os.write(_tty_out, data):]
        return len(b)


# Kept referenced here (as sys.__stdin__ etc. are normally): the agent holds on
# to sys.stdout.buffer and then replaces sys.stdout, and a wrapper that is
# garbage-collected closes the buffer under it.
_streams = (
    io.TextIOWrapper(io.BufferedReader(_FramedIn()), encoding="utf-8"),
    io.TextIOWrapper(io.BufferedWriter(_FramedOut(b"O")), encoding="utf-8", write_through=True),
    io.TextIOWrapper(io.BufferedWriter(_FramedOut(b"E")), encoding="utf-8", line_buffering=True),
)
sys.stdin, sys.stdout, sys.stderr = _streams

# Only now, with errors framed, take the terminal off descriptors 0-2.
_null = os.open(os.devnull, os.O_RDWR)
for _fd in (0, 1, 2):
    os.dup2(_null, _fd)
sys.stderr.write("magshell tty glue running\n")

_n = int(sys.stdin.buffer.readline())
exec(sys.stdin.buffer.read(_n), {"__name__": "__main__"})
