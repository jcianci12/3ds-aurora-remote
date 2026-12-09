#!/usr/bin/env python3
"""
aurora_peer.py - PC side of the AuroraAgent reverse-connect channel.

The console dials OUT to this, so no listen() support is needed on the 3DS.
Stdlib only.

Usage:
    python aurora_peer.py serve            # wait for the console, then REPL
    python aurora_peer.py serve --once ls   # run one command, then exit
    python aurora_peer.py selftest          # fake console, verify the protocol

Commands (also the REPL verbs):
    ls <path>
    get <remote> [local]
    put <local> <remote>
    rm <remote>
    mkdir <remote>
    hello

Wire protocol is documented in AuroraAgent/main.c.
"""

import argparse
import os
import socket
import time
import sys

DEFAULT_PORT = 6000


# ----------------------------------------------------------------- transport


class Console:
    def __init__(self, sock):
        self.s = sock
        self.rx = b""

    def _line(self):
        while b"\n" not in self.rx:
            chunk = self.s.recv(4096)
            if not chunk:
                raise ConnectionError("console closed the connection")
            self.rx += chunk
        line, self.rx = self.rx.split(b"\n", 1)
        return line.rstrip(b"\r").decode("utf-8", "replace")

    def cmd(self, text):
        self.s.sendall((text + "\n").encode())
        line = self._line()
        if line.startswith("ERR "):
            raise RuntimeError(line[4:])
        if not line.startswith("OK"):
            raise RuntimeError("unexpected reply: %r" % line)
        return line[3:].strip()

    def read_until_end(self):
        out = []
        while True:
            ln = self._line()
            if ln == "END":
                return out
            out.append(ln)


def op_ls(c, path="/"):
    c.cmd("LS " + path)  # reply count is a cap, not a total
    rows = c.read_until_end()
    entries = []
    for ln in rows:
        kind, size, name = ln.split(" ", 2)
        entries.append({"name": name, "dir": kind == "D", "size": int(size)})
    return {"path": path, "count": len(entries), "entries": entries}


def op_get(c, remote, local=None, chunk=200):
    """Fetch in 200-byte chunks.

    chunk must not exceed the agent's GET_CHUNK (200): a larger request is
    silently capped, and the old code then mistook the short reply for EOF and
    truncated the file. Replies are also kept small because of AuroraOS #58 -
    this build cannot send TCP segments above ~442 bytes.
    """
    if local is None:
        local = os.path.basename(remote.rstrip("/")) or "download.bin"
    os.makedirs(os.path.dirname(os.path.abspath(local)) or ".", exist_ok=True)
    offset = 0
    with open(local, "wb") as fh:
        while True:
            n = int(c.cmd("GET %s %d %d" % (remote, offset, chunk)) or 0)
            # The agent always emits one hex line (possibly empty) then END.
            # Drain to END rather than assuming line counts.
            block = b""
            while True:
                ln = c._line()
                if ln == "END":
                    break
                if ln:
                    block += bytes.fromhex(ln)
            if block:
                fh.write(block)
                offset += len(block)
            if n == 0 or not block or len(block) < chunk:
                break
    return {"remote": remote, "local": os.path.abspath(local), "bytes": offset}


def op_put(c, local, remote, chunk=128):
    """Send in 128-byte chunks, then commit with PUTEND.

    Buffered on the console and written once. The previous version rewrote the
    whole file per chunk (O(n^2)) with no end marker, so a 32 KB file meant 256
    rewrites and any silent failure lost everything.
    """
    total = 0
    with open(local, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            # rc's cmd_put calls read_line() once; that returns 0 on a 400 ms
            # timeout, which the agent mistakes for an empty line and answers
            # "OK 0". Retry the same offset instead of failing: PUT is
            # idempotent because the agent buffers at `offset`. Stray lines
            # from a desync are drained before each retry.
            for _attempt in range(8):
                c.s.sendall(("PUT %s %d\n" % (remote, total)).encode())
                for _ in range(4):
                    reply = c._line()
                    if reply == "SENDFILE":
                        break
                else:
                    raise RuntimeError("never got SENDFILE")
                c.s.sendall(block.hex().encode() + b"\n")
                ack = c._line()
                written = int(ack[3:].strip() or 0) if ack.startswith("OK") else -1
                if written == len(block):
                    break
            else:
                raise RuntimeError("short write after retries: %r" % ack)
            total += written
    committed = int((c.cmd("PUTEND") or "0").split()[0])
    if committed != total:
        raise RuntimeError("PUTEND committed %d, sent %d" % (committed, total))
    return {
        "local": os.path.abspath(local),
        "remote": remote,
        "bytes": total,
        "committed": committed,
    }


def _drain(c, timeout=3.0):
    """Consume a trailing END after a single-line reply.

    HASH and STAT answer with one OK line and then END. Leaving that END in the
    socket desynchronises every later command (the next one reads 'END' as its
    reply), which is exactly what broke `ls` and `put`. Tolerant of a future
    agent that stops sending END: time out quietly instead of hanging.
    """
    old = c.s.gettimeout()
    try:
        c.s.settimeout(timeout)
        while c._line() != "END":
            pass
    except Exception:
        pass
    finally:
        try:
            c.s.settimeout(old)
        except Exception:
            pass


def op_hash(c, remote):
    """FNV-1a 32 of a file, computed ON THE CONSOLE.

    The console in this build cannot send large TCP segments (AuroraOS #58), so
    a digest is the only practical way to prove what actually landed on the SD
    card. Returns 8 hex chars + the size the console measured itself.
    """
    parts = c.cmd("HASH " + remote).split()
    _drain(c)
    return {"remote": remote, "fnv1a32": parts[0], "size": int(parts[1])}


def op_stat(c, remote):
    fields = dict(kv.split("=", 1) for kv in c.cmd("STAT " + remote).split())
    _drain(c)
    return {
        "remote": remote,
        "size": int(fields.get("size", 0)),
        "dir": fields.get("isdir") == "1",
    }


def op_hello(c):
    return {"hello": c.cmd("HELLO")}


# -------------------------------------------------------------------- server


def _log(msg):
    """Every state change is announced, so a background job is never ambiguous."""
    print(msg, flush=True)


def serve(port, once=None, wait_s=300, expect="AuroraAgent"):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(4)
    deadline = time.time() + wait_s
    mode = (
        ("one-shot: " + (once if isinstance(once, str) else " ".join(once)))
        if once
        else "REPL (needs a terminal)"
    )
    _log("[peer] START mode=%s" % mode)
    _log("[peer] BOUND 0.0.0.0:%d" % port)
    _log("[peer] WAITING for console to dial in, giving up after %ds" % wait_s)

    # Any resident agent on the console reconnects on a loop, so the first
    # caller is not necessarily the one we want. Identify before use: a stale
    # diag app answering "ERR what" must not be mistaken for the agent.
    conn = None
    while conn is None:
        remaining = deadline - time.time()
        if remaining <= 0:
            _log("[JOB BLOCKED] no matching agent within %ds" % wait_s)
            srv.close()
            return 2
        srv.settimeout(remaining)
        try:
            s, addr = srv.accept()
        except socket.timeout:
            continue
        _log("[peer] CONNECTED from %s:%d" % addr)
        s.settimeout(30)
        probe = Console(s)
        try:
            who = probe.cmd("HELLO")
        except Exception as e:
            who = "(%s)" % e
        if expect in who:
            _log("[peer] identified: %s" % who)
            conn, port_from = s, addr
        else:
            _log("[peer] REJECTED %s - not %s, said %r" % (addr, expect, who))
            try:
                s.close()
            except Exception:
                pass

    conn.settimeout(90)
    c = Console(conn)
    rc = 0
    try:
        if once:
            # ';'-separated commands run in one connection, so a redeploy plus a
            # verification costs a single console interaction.
            script = once if isinstance(once, str) else " ".join(once)
            for part in [p.strip() for p in script.split(";") if p.strip()]:
                _log("[peer] RUN %s" % part)
                try:
                    print(run_command(c, part), flush=True)
                except Exception as e:
                    # One failing probe must not abort the rest of the script.
                    _log("[peer] FAILED %s -> %s" % (part, e))
                    print({"command": part, "error": str(e)}, flush=True)
        else:
            _log("[peer] interactive: type commands, 'quit' to leave")
            repl(c)
    except Exception as e:
        rc = 1
        _log("[peer] ERROR %s" % e)
    finally:
        try:
            c.s.close()
        except Exception:
            pass
        srv.close()
        _log("[JOB DONE rc=%d]" % rc)


def run_command(c, words):
    if isinstance(words, str):
        words = words.split()
    verb = words[0].lower()
    if verb == "ls":
        return op_ls(c, words[1] if len(words) > 1 else "/")
    if verb == "get":
        return op_get(c, words[1], words[2] if len(words) > 2 else None)
    if verb == "put":
        return op_put(c, words[1], words[2])
    if verb == "rm":
        return {"rm": c.cmd("RM " + words[1])}
    if verb == "mkdir":
        return {"mkdir": c.cmd("MKDIR " + words[1])}
    if verb == "hello":
        return op_hello(c)
    if verb == "hash":
        return op_hash(c, words[1])
    if verb == "stat":
        return op_stat(c, words[1])
    if verb == "verify":
        # compare the console's digest of a remote file against a local build
        remote, local = words[1], words[2]
        got = op_hash(c, remote)
        h = 2166136261
        n = 0
        with open(local, "rb") as fh:
            while True:
                block = fh.read(65536)
                if not block:
                    break
                n += len(block)
                for x in block:
                    h = ((h ^ x) * 16777619) & 0xFFFFFFFF
        want = "%08x" % h
        got["local"] = os.path.abspath(local)
        got["expected"] = want
        got["local_size"] = n
        got["match"] = got["fnv1a32"] == want and got["size"] == n
        return got
    if verb == "probe":
        n = int(c.cmd("PROBE") or 0)
        return {"probe": c.read_until_end()}
    raise SystemExit("unknown command: %s" % verb)


def repl(c):
    print("commands: ls get put rm mkdir hello quit")
    while True:
        try:
            line = input("3ds> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not line:
            continue
        if line in ("quit", "exit"):
            return
        try:
            print(run_command(c, line))
        except Exception as e:
            print("ERROR: %s" % e)


# ----------------------------------------------------------------- selftest


def _fake_console(files):
    """A tiny loopback that answers the protocol, so the peer can be tested
    with no hardware."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    return srv, srv.getsockname()[1]


def selftest():
    import threading

    tree = {"/": [("D", 0, "Aurora")], "/Aurora": [("T", 11, "test.txt")]}
    blobs = {"/Aurora/test.txt": b"hello world"}

    def handler(conn):
        buf = b""

        def readln():
            nonlocal buf
            while b"\n" not in buf:
                d = conn.recv(4096)
                if not d:
                    return None
                buf += d
            line, buf = buf.split(b"\n", 1)
            return line.decode().strip()

        while True:
            line = readln()
            if line is None:
                return
            parts = line.split(" ")
            verb = parts[0]
            if verb == "HELLO":
                conn.sendall(b"OK AuroraAgent 0.1 sdmc:/\n")
            elif verb == "LS":
                rows = tree.get(parts[1], [])
                conn.sendall(("OK %d\n" % len(rows)).encode())
                for kind, size, name in rows:
                    conn.sendall(("%s %d %s\n" % (kind, size, name)).encode())
                conn.sendall(b"END\n")
            elif verb == "GET":
                path, off, want = parts[1], int(parts[2]), int(parts[3])
                data = blobs.get(path, b"")[off : off + want]
                conn.sendall(("OK %d\n" % len(data)).encode())
                conn.sendall(data.hex().encode() + b"\n" + b"END\n")
            else:
                conn.sendall(b"ERR unsupported\n")

    srv, port = _fake_console(tree)
    t = threading.Thread(target=lambda: handler(srv.accept()[0]), daemon=True)
    t.start()

    s = socket.socket()
    s.connect(("127.0.0.1", port))
    c = Console(s)

    out = {}
    out["hello"] = op_hello(c)["hello"]
    ls = op_ls(c, "/")
    out["ls_root"] = [(e["name"], e["dir"]) for e in ls["entries"]]
    got = op_get(
        c,
        "/Aurora/test.txt",
        os.path.join(os.environ.get("TEMP", "."), "peer-selftest.bin"),
    )
    out["get_bytes"] = got["bytes"]
    with open(got["local"], "rb") as fh:
        out["get_content"] = fh.read().decode()
    s.close()
    srv.close()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["serve", "selftest"])
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--once", nargs=argparse.REMAINDER)
    ap.add_argument(
        "--wait",
        type=int,
        default=300,
        dest="wait_s",
        help="seconds to wait for the console before giving up (default 300)",
    )
    a = ap.parse_args()
    if a.mode == "selftest":
        import json

        print(json.dumps(selftest(), indent=2))
    else:
        once = None
        if a.once:
            once = " ".join(a.once) if isinstance(a.once, list) else a.once
        serve(a.port, once, a.wait_s)


if __name__ == "__main__":
    main()
