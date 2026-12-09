#!/usr/bin/env python3
"""
3DS MCP server - control a hacked Nintendo 3DS from an MCP client.

Transport : stdio, newline-delimited JSON-RPC 2.0 (MCP stdio transport)
Deps      : none. Python 3.8+ standard library only.

Channels it wraps:
  * ftpd  (mtheall) running on the console, default port 5000, anonymous auth
  * Rosalina GDB stub (Luma3DS), port 4000 normal / 4001-4002 other slots /
    4003 break-at-launch, driven through gdb-multiarch

Environment:
  RSHELL_3DS_IP     console IP (required for device tools)
  RSHELL_FTP_PORT   default 5000
  RSHELL_GDB_PORT   default 4000
  RSHELL_GDB        path to gdb-multiarch
  RSHELL_STAGING    local dir for ftp_get / ftp_put, default CWD

Hard-won details encoded here so they are not rediscovered:
  * GDB needs `target extended-remote`; plain `remote` fails with
    "The target is not running (try extended-remote?)".
  * The Rosalina process selection is ONE-SHOT. If nothing is selected the
    stub answers "The program has no registers now." every session, so the
    user must press A on the process in Rosalina > Process List before attach.
  * `info os processes` works with no selection; registers/threads do not.
  * ftpd accepts any username with anonymous-style auth.
  * Rosalina on ARM11 is little-endian ARM (ARMv6K); gdb-multiarch can target it.
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import traceback
from ftplib import FTP, error_perm

# ---------------------------------------------------------------- configuration


def cfg():
    return {
        "ip": os.environ.get("RSHELL_3DS_IP", "").strip(),
        "ftp_port": int(os.environ.get("RSHELL_FTP_PORT", "5000")),
        "gdb_port": int(os.environ.get("RSHELL_GDB_PORT", "4000")),
        "gdb": os.environ.get("RSHELL_GDB", r"C:\msys64\mingw64\bin\gdb-multiarch.exe"),
        "staging": os.environ.get("RSHELL_STAGING", os.getcwd()),
    }


def log(msg):
    try:
        sys.stderr.write("[3ds-mcp] %s\n" % msg)
        sys.stderr.flush()
    except Exception:
        pass


# ------------------------------------------------------------------------ ftp


def ftp_connect():
    c = cfg()
    if not c["ip"]:
        raise RuntimeError("RSHELL_3DS_IP is not set")
    f = FTP()
    f.connect(c["ip"], c["ftp_port"], timeout=20)
    f.login("anonymous", "anonymous")
    return f


def ftp_guard(fn):
    def inner(**kw):
        f = ftp_connect()
        try:
            return fn(f, **kw)
        finally:
            try:
                f.quit()
            except Exception:
                try:
                    f.close()
                except Exception:
                    pass

    return inner


@ftp_guard
def t_ftp_list(f, path="/"):
    lines = []
    f.retrlines("LIST " + path, lines.append)
    entries = []
    for ln in lines:
        parts = ln.split(None, 8)
        if len(parts) >= 9:
            entries.append(
                {
                    "mode": parts[0],
                    "size": int(parts[4]) if parts[4].isdigit() else None,
                    "name": parts[8],
                }
            )
        elif ln.strip():
            entries.append({"raw": ln})
    return {"path": path, "count": len(entries), "entries": entries}


@ftp_guard
def t_ftp_nlst(f, path="/"):
    names = f.nlst(path)
    return {"path": path, "count": len(names), "names": names}


@ftp_guard
def t_ftp_get(f, remote, local=None):
    c = cfg()
    if local is None:
        local = os.path.join(
            c["staging"], os.path.basename(remote.rstrip("/")) or "download.bin"
        )
    os.makedirs(os.path.dirname(os.path.abspath(local)) or ".", exist_ok=True)
    total = 0
    with open(local, "wb") as fh:

        def sink(chunk):
            nonlocal total
            fh.write(chunk)
            total += len(chunk)

        f.retrbinary("RETR " + remote, sink)
    return {"remote": remote, "local": os.path.abspath(local), "bytes": total}


@ftp_guard
def t_ftp_put(f, local, remote):
    if not os.path.isfile(local):
        raise RuntimeError("local file not found: %s" % local)
    size = os.path.getsize(local)
    with open(local, "rb") as fh:
        f.storbinary("STOR " + remote, fh)
    return {"local": os.path.abspath(local), "remote": remote, "bytes": size}


@ftp_guard
def t_ftp_delete(f, remote):
    f.delete(remote)
    return {"deleted": remote}


@ftp_guard
def t_ftp_mkdir(f, remote):
    try:
        f.mkd(remote)
    except error_perm as e:
        if not str(e).startswith("550"):
            raise
    return {"mkdir": remote}


@ftp_guard
def t_ftp_probe(f):
    try:
        names = f.nlst("/")
    except Exception as e:
        return {"reachable": False, "error": str(e)}
    return {
        "reachable": True,
        "root_entries": len(names),
        "has_boot_firm": any(
            n.rstrip("/").endswith("/boot.firm") or n == "boot.firm" for n in names
        ),
        "has_nintendo3ds": any("Nintendo 3DS" in n for n in names),
        "has_aurora": any(
            "AURORAOS.BIN" in n or n.rstrip("/").endswith("Aurora") for n in names
        ),
    }


# ------------------------------------------------------------------------ gdb


def gdb_run(commands, timeout=60):
    c = cfg()
    if not c["ip"]:
        raise RuntimeError("RSHELL_3DS_IP is not set")
    if not os.path.isfile(c["gdb"]):
        raise RuntimeError("gdb-multiarch not found at %s (set RSHELL_GDB)" % c["gdb"])

    preamble = [
        "set pagination off",
        "set confirm off",
        "set architecture arm",
        "set remotetimeout 15",
        "target extended-remote %s:%d" % (c["ip"], c["gdb_port"]),
    ]
    script = "\n".join(preamble + commands + ["detach", "quit"]) + "\n"

    fd, path = tempfile.mkstemp(suffix=".gdbcmd")
    try:
        with os.fdopen(fd, "w", encoding="ascii", errors="replace") as fh:
            fh.write(script)
        p = subprocess.run(
            [c["gdb"], "-batch", "-nx", "-x", path],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (p.stdout or "") + (p.stderr or "")
        return {"returncode": p.returncode, "output": out.strip()}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def t_gdb_processes(**kw):
    return gdb_run(
        ["echo MARK_PROC_BEGIN\\n", "info os processes", "echo MARK_PROC_END\\n"]
    )


def t_gdb_registers(**kw):
    return gdb_run(["echo MARK_REG_BEGIN\\n", "info registers", "echo MARK_REG_END\\n"])


def t_gdb_threads(**kw):
    return gdb_run(["echo MARK_THR_BEGIN\\n", "info threads", "echo MARK_THR_END\\n"])


def t_gdb_read(addr, length=64):
    n = max(1, int(length) // 4)
    return gdb_run(
        ["echo MARK_READ_BEGIN\\n", "x/%dxw %s" % (n, addr), "echo MARK_READ_END\\n"]
    )


def t_gdb_write(addr, value):
    cmds = [
        "echo MARK_WRITE_BEGIN\\n",
        "set *(unsigned int*)%s = %s" % (addr, value),
        'printf "readback=0x%%08x\\n", *(unsigned int*)%s' % addr,
        "echo MARK_WRITE_END\\n",
    ]
    return gdb_run(cmds)


def t_gdb_shellcode_ready(**kw):
    """Report whether the stub exposes what code injection would need."""
    res = gdb_run(
        [
            'printf "pc=0x%08x\\n", $pc',
            'printf "sp=0x%08x\\n", $sp',
            "echo write-support-probe-begin\\n",
            "set $t = $sp - 0x40",
            "set *(unsigned int*)$t = 0x41DEAD42",
            'printf "probe=0x%08x\\n", *(unsigned int*)$t',
        ]
    )
    res["note"] = (
        "readback 0x41dead42 means memory write commits; anything else means "
        "read-only or the process selection is missing"
    )
    return res


def t_doctor(**kw):
    """End-to-end diagnostics: config, gdb binary, and each port, separately."""
    c = cfg()
    import socket

    report = {
        "ip": c["ip"] or "(unset)",
        "ftp_port": c["ftp_port"],
        "gdb_port": c["gdb_port"],
        "aurora_port": int(os.environ.get("RSHELL_AURORA_PORT", "6000")),
        "gdb_path": c["gdb"],
        "gdb_exists": os.path.isfile(c["gdb"]),
        "checks": {},
    }
    if not c["ip"]:
        report["verdict"] = "RSHELL_3DS_IP not set - device tools cannot work"
        return report

    def tcp(port, timeout=2.0):
        s = socket.socket()
        s.settimeout(timeout)
        try:
            s.connect((c["ip"], port))
            return True, "open"
        except Exception as e:
            return False, "%s" % e
        finally:
            try:
                s.close()
            except Exception:
                pass

    for label, port in (("ftp", c["ftp_port"]), ("gdb", c["gdb_port"])):
        ok, why = tcp(port)
        report["checks"][label] = {"port": port, "open": ok, "detail": why}

    if report["checks"]["ftp"]["open"]:
        try:
            f = ftp_connect()
            try:
                n = f.nlst("/")
                report["checks"]["ftp"]["root_entries"] = len(n)
                report["checks"]["ftp"]["login"] = "anonymous OK"
            finally:
                f.quit()
        except Exception as e:
            report["checks"]["ftp"]["login"] = "FAILED: %s" % e

    if report["checks"]["gdb"]["open"]:
        res = gdb_run(
            ["echo DOCTOR_BEGIN\\n", "info os processes", "echo DOCTOR_END\\n"],
            timeout=30,
        )
        text = res.get("output", "")
        report["checks"]["gdb"]["connected"] = "DOG" not in text and "MARK" not in text
        report["checks"]["gdb"]["has_registers"] = "no registers" not in text.lower()
        report["checks"]["gdb"]["processes_visible"] = "rosalina" in text
        report["checks"]["gdb"]["detail"] = text[-400:]

    # The Aurora agent is REVERSE-CONNECT: the console dials OUT to us, so it
    # cannot be probed by connecting to the console. The only honest test is to
    # listen briefly and speak HELLO. The agent retries continuously, so a
    # running agent answers within about a second.
    aurora_port = report["aurora_port"]
    try:
        wait = float(os.environ.get("RSHELL_AURORA_WAIT", "3"))
        a = Aurora.connect(aurora_port, wait)
        try:
            report["checks"]["aurora"] = {
                "port": aurora_port,
                "open": True,
                "hello": a.cmd("HELLO"),
            }
        finally:
            a.close()
    except Rc3dsError as e:
        report["checks"]["aurora"] = {
            "port": aurora_port,
            "open": False,
            "detail": str(e),
        }

    up, down = [], []
    for label, ok in (
        ("aurora agent (%d)" % aurora_port, report["checks"]["aurora"]["open"]),
        ("ftpd (%d)" % c["ftp_port"], report["checks"]["ftp"]["open"]),
        ("gdb stub (%d)" % c["gdb_port"], report["checks"]["gdb"]["open"]),
    ):
        (up if ok else down).append(label)

    if not up:
        report["verdict"] = (
            "no channel up - console off, asleep, off the network, or no "
            "Aurora app running"
        )
    elif not down:
        report["verdict"] = "all channels up: " + ", ".join(up)
    else:
        report["verdict"] = "up: %s | down: %s" % (", ".join(up), ", ".join(down))
    return report


# --------------------------------------------------------------- error taxonomy
# Borrowed in spirit from rc3ds (MIT, SergioDeIscarValera/3ds-remote-controller):
# a caller should learn *why* a call failed from a stable code, not from prose.
# Bare "ERR unknown" told us nothing when the agent misbehaved.
class Rc3dsError(Exception):
    code = "operation_failed"


class NotPaired(Rc3dsError):
    code = "not_paired"


class InvalidState(Rc3dsError):
    code = "invalid_state"


class InvalidArgument(Rc3dsError):
    code = "invalid_argument"


class Malformed(Rc3dsError):
    code = "malformed_payload"


def fail(code, message):
    e = Rc3dsError(message)
    e.code = code
    raise e


# ------------------------------------------------------------------ aurora agent
# The console dials OUT (its SDK had no listen/accept when this was written), so a
# tool call binds, waits briefly for the next retry, runs one command, hangs up.
# The agent retries continuously, so the wait is normally under a second.


class Aurora:
    """One connection to the AuroraAgent reverse-connect channel."""

    def __init__(self, sock):
        self.s = sock
        self.s.settimeout(30)
        self.rx = b""

    @staticmethod
    def connect(port=6000, wait=8.0):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("0.0.0.0", port))
            srv.listen(1)
            srv.settimeout(wait)
            conn, _addr = srv.accept()
        except socket.timeout:
            fail("invalid_state", "no AuroraAgent dialled in within %.0fs" % wait)
        except OSError as e:
            fail("invalid_state", "cannot listen on %d: %s" % (port, e))
        finally:
            srv.close()

        # Any resident agent reconnects on a loop, so the first caller is not
        # necessarily ours. Identify before use: a stale diagnostic app answers
        # "ERR what" and must not be mistaken for the agent.
        a = Aurora(conn)
        try:
            who = a.cmd("HELLO")
        except Exception:
            a.close()
            fail("invalid_state", "connected but not an AuroraAgent")
        if "AuroraAgent" not in who:
            a.close()
            fail("invalid_state", "wrong agent: %r" % who)
        return a

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    def _line(self):
        while b"\n" not in self.rx:
            chunk = self.s.recv(4096)
            if not chunk:
                fail("operation_failed", "agent closed the connection")
            self.rx += chunk
        line, self.rx = self.rx.split(b"\n", 1)
        return line.rstrip(b"\r").decode("utf-8", "replace")

    def cmd(self, text):
        self.s.sendall((text + "\n").encode())
        line = self._line()
        if line.startswith("ERR "):
            fail("operation_failed", line[4:])
        if not line.startswith("OK"):
            fail("malformed_payload", "unexpected reply %r" % line)
        return line[3:].strip()

    def until_end(self):
        rows = []
        while True:
            ln = self._line()
            if ln == "END":
                return rows
            rows.append(ln)


def aurora_session(fn):
    def inner(**kw):
        a = Aurora.connect(kw.pop("port", 6000), kw.pop("wait", 8.0))
        try:
            return fn(a, **kw)
        finally:
            a.close()

    return inner


@aurora_session
def t_aurora_probe(a):
    count = int(a.cmd("PROBE") or 0)
    return {"aurora": a.until_end()}


@aurora_session
def t_aurora_ls(a, path="/"):
    a.cmd("LS " + path)  # reply count is a cap (128), not the total
    rows = a.until_end()
    entries = []
    for ln in rows:
        parts = ln.split(" ", 2)
        if len(parts) == 3:
            entries.append(
                {"name": parts[2], "dir": parts[0] == "D", "size": int(parts[1])}
            )
    return {"path": path, "count": len(entries), "entries": entries}


@aurora_session
def t_aurora_get(a, remote, local=None, chunk=200):
    """Fetch in <=200-byte chunks.

    chunk must stay at or under the agent's GET_CHUNK (200): a bigger request is
    capped, and treating the short reply as EOF silently truncates the file.
    Small replies also stay under the 442-byte send cliff (AuroraOS #58).
    """
    if local is None:
        local = os.path.join(
            cfg()["staging"], os.path.basename(remote.rstrip("/")) or "aurora.bin"
        )
    os.makedirs(os.path.dirname(os.path.abspath(local)) or ".", exist_ok=True)
    offset = 0
    with open(local, "wb") as fh:
        while True:
            n = int(a.cmd("GET %s %d %d" % (remote, offset, chunk)) or 0)
            block = b""
            while True:
                ln = a._line()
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


@aurora_session
def t_aurora_put(a, local, remote, chunk=128):
    """PUT chunks, then PUTEND commits once and re-reads the file to prove it.

    128-byte chunks stay clear of the 442-byte TCP data cliff (AuroraOS #58/#59).
    PUTEND answers "OK <n> MATCH" only after the agent has reopened the file and
    compared it byte for byte, so a success here is evidence, not an assertion.
    """
    total = 0
    with open(local, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            a.s.sendall(("PUT %s %d\n" % (remote, total)).encode())
            if a._line() != "SENDFILE":
                fail("malformed_payload", "expected SENDFILE")
            a.s.sendall(block.hex().encode() + b"\n")
            ack = a._line()
            if not ack.startswith("OK"):
                fail("operation_failed", ack)
            wrote = int(ack[3:].strip() or 0)
            if wrote != len(block):
                fail("operation_failed", "short write %d of %d" % (wrote, len(block)))
            total += wrote
    parts = (a.cmd("PUTEND") or "").split()
    committed = int(parts[0]) if parts else 0
    if committed != total:
        fail("operation_failed", "PUTEND committed %d, sent %d" % (committed, total))
    if len(parts) < 2 or parts[1] != "MATCH":
        fail("operation_failed", "PUTEND did not verify: %r" % (parts,))
    return {
        "local": os.path.abspath(local),
        "remote": remote,
        "bytes": committed,
        "verified": True,
    }


def _fnv1a32(path):
    h = 2166136261
    n = 0
    with open(path, "rb") as fh:
        while True:
            block = fh.read(65536)
            if not block:
                break
            n += len(block)
            for x in block:
                h = ((h ^ x) * 16777619) & 0xFFFFFFFF
    return "%08x" % h, n


@aurora_session
def t_aurora_hash(a, remote):
    """FNV-1a 32 of a file, computed ON THE CONSOLE.

    This is how a large remote file is proven without sending it back: this
    build cannot send TCP segments above ~442 bytes (AuroraOS #58).
    """
    parts = a.cmd("HASH " + remote).split()
    a.until_end()
    return {"remote": remote, "fnv1a32": parts[0], "size": int(parts[1])}


@aurora_session
def t_aurora_stat(a, remote):
    fields = dict(kv.split("=", 1) for kv in a.cmd("STAT " + remote).split())
    a.until_end()
    return {
        "remote": remote,
        "size": int(fields.get("size", 0)),
        "dir": fields.get("isdir") == "1",
    }


@aurora_session
def t_aurora_verify(a, remote, local):
    """Compare the console's digest of a remote file against a local build.

    The deploy-and-prove step: after aurora_put, this is the only thing that
    turns "the agent said OK" into "the card holds those exact bytes".
    """
    parts = a.cmd("HASH " + remote).split()
    a.until_end()
    want, want_n = _fnv1a32(local)
    got_n = int(parts[1])
    return {
        "remote": remote,
        "local": os.path.abspath(local),
        "fnv1a32": parts[0],
        "expected": want,
        "size": got_n,
        "local_size": want_n,
        "match": parts[0] == want and got_n == want_n,
    }


@aurora_session
def t_aurora_rm(a, remote):
    a.cmd("RM " + remote)
    return {"deleted": remote}


@aurora_session
def t_aurora_mkdir(a, remote):
    a.cmd("MKDIR " + remote)
    return {"mkdir": remote}


# ------------------------------------------------------------------ discovery
def t_discover(**kw):
    """Find consoles on the LAN by probing the ports these channels use.
    rc3ds does this properly with a broadcast discovery protocol; this is the
    cheap version: a parallel TCP sweep of the local /24."""
    import concurrent.futures

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local = s.getsockname()[0]
    except OSError:
        local = ""
    finally:
        s.close()
    if not local or local.startswith("127."):
        fail("invalid_state", "no LAN address found")
    prefix = local.rsplit(".", 1)[0]

    ports = {"aurora": 6000, "ftpd": 5000, "gdb": 4000}

    def probe(ip, port):
        sk = socket.socket()
        sk.settimeout(0.25)
        try:
            sk.connect((ip, port))
            return True
        except OSError:
            return False
        finally:
            sk.close()

    def scan(ip):
        found = {}
        for name, port in ports.items():
            if probe(ip, port):
                found[name] = port
        return ip, found

    hits = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        for ip, found in pool.map(scan, ["%s.%d" % (prefix, i) for i in range(1, 255)]):
            if found:
                hits[ip] = found
    return {"local_ip": local, "subnet": prefix + ".0/24", "consoles": hits}


# ------------------------------------------------------- tool annotations
# Adopted from rc3ds: tell the client what a tool does to the world before it
# calls it, so a destructive verb cannot be invoked by accident.
ANNOTATIONS = {
    "doctor": {"read_only_hint": True, "idempotent_hint": True},
    "discover_consoles": {"read_only_hint": True, "idempotent_hint": True},
    "probe_3ds": {"read_only_hint": True, "idempotent_hint": True},
    "ftp_list": {"read_only_hint": True, "idempotent_hint": True},
    "ftp_names": {"read_only_hint": True, "idempotent_hint": True},
    "ftp_get": {"read_only_hint": True, "idempotent_hint": True},
    "ftp_put": {"read_only_hint": False, "destructive_hint": False},
    "ftp_delete": {"read_only_hint": False, "destructive_hint": True},
    "ftp_mkdir": {"read_only_hint": False, "destructive_hint": False},
    "gdb_processes": {"read_only_hint": True, "idempotent_hint": True},
    "gdb_threads": {"read_only_hint": True, "idempotent_hint": True},
    "gdb_registers": {"read_only_hint": True, "idempotent_hint": True},
    "gdb_read": {"read_only_hint": True, "idempotent_hint": True},
    "gdb_write": {"read_only_hint": False, "destructive_hint": True},
    "gdb_write_probe": {"read_only_hint": False, "destructive_hint": False},
    "aurora_probe": {"read_only_hint": True, "idempotent_hint": True},
    "aurora_ls": {"read_only_hint": True, "idempotent_hint": True},
    "aurora_get": {"read_only_hint": True, "idempotent_hint": True},
    "aurora_put": {"read_only_hint": False, "destructive_hint": False},
    "aurora_rm": {"read_only_hint": False, "destructive_hint": True},
    "aurora_mkdir": {"read_only_hint": False, "destructive_hint": False},
    "aurora_hash": {"read_only_hint": True, "idempotent_hint": True},
    "aurora_verify": {"read_only_hint": True, "idempotent_hint": True},
    "aurora_stat": {"read_only_hint": True, "idempotent_hint": True},
}

TOOLS = [
    (
        "doctor",
        "Diagnose every link separately: config, gdb binary, ftp port, gdb port, and name what is broken. Start here.",
        {},
        lambda **kw: t_doctor(**kw),
    ),
    (
        "probe_3ds",
        "Check the console: reachable, root listing, boot.firm / Nintendo 3DS / Aurora present. No args.",
        {},
        lambda **kw: t_ftp_probe(**kw),
    ),
    (
        "ftp_list",
        "List a directory on the console SD card.",
        {"path": {"type": "string", "description": "remote path, default /"}},
        lambda path="/", **kw: t_ftp_list(path=path, **kw),
    ),
    (
        "ftp_names",
        "Plain name listing of a directory (faster, no metadata).",
        {"path": {"type": "string"}},
        lambda path="/", **kw: t_ftp_nlst(path=path, **kw),
    ),
    (
        "ftp_get",
        "Download a file from the console to the PC.",
        {"remote": {"type": "string"}, "local": {"type": "string"}},
        lambda remote, local=None, **kw: t_ftp_get(remote=remote, local=local, **kw),
    ),
    (
        "ftp_put",
        "Upload a PC file to the console SD card.",
        {"local": {"type": "string"}, "remote": {"type": "string"}},
        lambda local, remote, **kw: t_ftp_put(local=local, remote=remote, **kw),
    ),
    (
        "ftp_delete",
        "Delete a file on the console SD card.",
        {"remote": {"type": "string"}},
        lambda remote, **kw: t_ftp_delete(remote=remote, **kw),
    ),
    (
        "ftp_mkdir",
        "Create a directory on the console SD card.",
        {"remote": {"type": "string"}},
        lambda remote, **kw: t_ftp_mkdir(remote=remote, **kw),
    ),
    (
        "gdb_processes",
        "List running processes via the Rosalina GDB stub. Works with no process selected.",
        {},
        lambda **kw: t_gdb_processes(**kw),
    ),
    (
        "gdb_threads",
        "List threads of the attached process. Requires a process selected in Rosalina > Process List.",
        {},
        lambda **kw: t_gdb_threads(**kw),
    ),
    (
        "gdb_registers",
        "Read registers of the attached process. Requires a selection.",
        {},
        lambda **kw: t_gdb_registers(**kw),
    ),
    (
        "gdb_read",
        "Read memory words at an address in the attached process.",
        {
            "addr": {"type": "string", "description": "e.g. 0x0804bdb8"},
            "length": {"type": "integer", "description": "bytes, default 64"},
        },
        lambda addr, length=64, **kw: t_gdb_read(addr=addr, length=length, **kw),
    ),
    (
        "gdb_write",
        "Write one 32-bit word to an address and read it back. Requires a selection.",
        {
            "addr": {"type": "string"},
            "value": {"type": "string", "description": "e.g. 0xDEADBEEF"},
        },
        lambda addr, value, **kw: t_gdb_write(addr=addr, value=value, **kw),
    ),
    (
        "gdb_write_probe",
        "Test whether memory write actually commits, using a safe scratch slot below sp.",
        {},
        lambda **kw: t_gdb_shellcode_ready(**kw),
    ),
    (
        "discover_consoles",
        "Sweep the local /24 for consoles listening on the Aurora agent (6000), ftpd (5000) or the GDB stub (4000).",
        {},
        lambda **kw: t_discover(**kw),
    ),
    (
        "aurora_probe",
        "AuroraAgent PROBE: fs_available, app_dir, app_path, and existence/listing for key paths. Waits up to 8s for the agent to dial in.",
        {"port": {"type": "integer"}, "wait": {"type": "number"}},
        lambda **kw: t_aurora_probe(**kw),
    ),
    (
        "aurora_ls",
        "List a directory through the Aurora agent.",
        {
            "path": {"type": "string"},
            "port": {"type": "integer"},
            "wait": {"type": "number"},
        },
        lambda path="/", **kw: t_aurora_ls(path=path, **kw),
    ),
    (
        "aurora_get",
        "Download a file from the console via the Aurora agent.",
        {
            "remote": {"type": "string"},
            "local": {"type": "string"},
            "port": {"type": "integer"},
        },
        lambda remote, local=None, **kw: t_aurora_get(remote=remote, local=local, **kw),
    ),
    (
        "aurora_put",
        "Upload a PC file via the Aurora agent: 128-byte chunks, then a single verified commit.",
        {
            "local": {"type": "string"},
            "remote": {"type": "string"},
            "port": {"type": "integer"},
        },
        lambda local, remote, **kw: t_aurora_put(local=local, remote=remote, **kw),
    ),
    (
        "aurora_rm",
        "Delete a file on the console via the Aurora agent.",
        {"remote": {"type": "string"}},
        lambda remote, **kw: t_aurora_rm(remote=remote, **kw),
    ),
    (
        "aurora_mkdir",
        "Create a directory on the console via the Aurora agent.",
        {"remote": {"type": "string"}},
        lambda remote, **kw: t_aurora_mkdir(remote=remote, **kw),
    ),
    (
        "aurora_hash",
        "FNV-1a 32 of a file on the console, computed on the console. Use instead of aurora_get to prove a large file without sending it back (this build cannot send TCP segments above ~442 bytes).",
        {"remote": {"type": "string"}},
        lambda remote, **kw: t_aurora_hash(remote=remote, **kw),
    ),
    (
        "aurora_verify",
        "Deploy-and-prove: compare the console's digest of a remote file against a local build. Returns match=true only when the card holds those exact bytes.",
        {"remote": {"type": "string"}, "local": {"type": "string"}},
        lambda remote, local, **kw: t_aurora_verify(remote=remote, local=local, **kw),
    ),
    (
        "aurora_stat",
        "Size and directory flag for one path on the console, via the Aurora agent.",
        {"remote": {"type": "string"}},
        lambda remote, **kw: t_aurora_stat(remote=remote, **kw),
    ),
]


def tool_specs():
    out = []
    for n, d, p, _f in TOOLS:
        spec = {
            "name": n,
            "description": d,
            "inputSchema": {
                "type": "object",
                "properties": p,
                "additionalProperties": False,
            },
        }
        ann = ANNOTATIONS.get(n)
        if ann:
            spec["annotations"] = ann
        out.append(spec)
    return out


def call_tool(name, args):
    for n, _d, _p, fn in TOOLS:
        if n == name:
            return fn(**(args or {}))
    raise RuntimeError("unknown tool: %s" % name)


# ------------------------------------------------------------------- MCP glue

PROTOCOL = "2024-11-05"


def handle(req):
    method = req.get("method")
    rid = req.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "3ds-mcp", "version": "0.1.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": tool_specs()}}
    if method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            data = call_tool(name, args)
            text = json.dumps(data, indent=2) if not isinstance(data, str) else data
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                },
            }
        except Rc3dsError as e:
            log("tool %s failed [%s]: %s" % (name, e.code, e))
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {"error": e.code, "message": str(e)}, indent=2
                            ),
                        }
                    ],
                    "isError": True,
                },
            }
        except Exception as e:
            log("tool %s failed [operation_failed]: %s" % (name, e))
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {"error": "operation_failed", "message": str(e)},
                                indent=2,
                            ),
                        }
                    ],
                    "isError": True,
                },
            }
    if rid is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": rid,
        "error": {"code": -32601, "message": "method not found: %s" % method},
    }


def main():
    log(
        "starting; ip=%r ftp=%s gdb=%s"
        % (cfg()["ip"], cfg()["ftp_port"], cfg()["gdb_port"])
    )
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            log("bad json on stdin")
            continue
        resp = handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception:
        log(traceback.format_exc())
        raise
