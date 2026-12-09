# Remote deployment channel to the 3DS (AuroraAgent `rc`)

Status: **working and verified on hardware, 2026-12-09**
Console: New 3DS, AuroraOS Beta 8, SD card FAT32 32 KB clusters (`CAMERA`), `192.168.2.120`.
Agent: `rc.bin` v0.9 at `SD:/Aurora/Apps/C/rc.bin`, FNV-1a 32 `79364e60`, 138,372 B.

What this gives you: **install apps, scripts and files on the console over Wi-Fi with no card
swap, no hbmenu, no FTP client and no signing.** The card does not move.

## Why it is reverse-connect

The console dials OUT to the PC and the PC listens on port 6000. This direction is proven on
this hardware; the console side has no listener we can rely on. So every PC-side tool binds
:6000, waits for `rc` to reconnect, runs one command, hangs up.

`rc` retries continuously, so the wait is normally well under a second. It also means the
agent survives the PC disappearing: close the laptop, reopen it, and the next tool call gets a
fresh connection.

## Identity check (do not skip)

Any resident app on the console reconnects on a loop, so **the first caller is not necessarily
the agent you want**. A diagnostic app will connect and answer `ERR what`. Both `aurora_peer.py`
and `3ds_mcp.py` now send `HELLO` and reject anything that does not answer `AuroraAgent`.
Without that check, every command in the session reads the wrong app's error replies.

## Use it from an agent session

MCP tools (server `3ds_mcp.py`, `RSHELL_3DS_IP=192.168.2.120`):

| Tool | Purpose |
|---|---|
| `aurora_probe` | mount state, `app_dir`, `app_path`, write backend, path table |
| `aurora_ls` | real directory listing (direct FatFs, no deadlock) |
| `aurora_put` | upload a PC file; commits once and verifies on the console |
| `aurora_verify` | **deploy-and-prove**: console digest vs local build, `match: true` |
| `aurora_hash` | FNV-1a 32 computed on the console (small reply, safe over #58) |
| `aurora_stat` | size + directory flag |
| `aurora_get` | download in 200-byte chunks |
| `aurora_rm` / `aurora_mkdir` | delete / create |

Standard deploy is two calls:

```
aurora_put   local=<build>  remote=0:/Aurora/Apps/C/foo.bin
aurora_verify remote=0:/Aurora/Apps/C/foo.bin  local=<build>   -> match: true
```

## Use it from a shell

```powershell
cd Y:\Archive\Data\Games\3ds\3ds-sd-firstpass\aurora-app\pc
python aurora_peer.py serve --once "probe ; ls /Aurora/Apps/C ; put <local> 0:/x.bin ; verify 0:/x.bin <local>"
```

`--once` takes `;`-separated commands and runs them in one connection, so a deploy plus its
verification costs one console interaction.

## Protocol (plain text lines, hex for binary)

```
HELLO                     -> OK AuroraAgent <ver>
PROBE                     -> OK <n> / key=value / END
LS <path>                 -> OK 128 / <T|D> <size> <name> ... / END
STAT <path>               -> OK size=<n> isdir=<d> / END
HASH <path>               -> OK <fnv1a32-hex> <size> / END
GET <path> <offset> <len> -> OK <n> / <hex line> / END        (len <= 200)
PUT <path> <offset>       -> SENDFILE / <hex line> / OK <n>
PUTEND                    -> OK <n> MATCH|DIFFERS
RM <path> / MKDIR <path>  -> OK
BYE                       -> OK
```

Two protocol rules that each cost an hour to learn:

1. **Every multi-line reply must end with `END`, and the client must consume it.** Leaving a
   stray `END` in the socket desynchronises every later command: the next one reads `END` as its
   reply. `HASH` and `STAT` answered with `OK` + `END`, and that broke `ls` and `put` until the
   client drained it.
2. **Replies must stay under ~442 bytes.** See AuroraOS #58 below. `GET` is capped at 200 bytes
   per request for this reason. The `LS` reply count is a cap (128), not a total; count lines.

## Build and deploy the agent itself

```powershell
# from aurora-src/
py sdk/aurcc.py build sdk/examples/AuroraAgent -o AuroraAgent09.bin -I include
```

`-I include` is required so `ff.h` resolves. Then `aurora_put` it to
`0:/Aurora/Apps/C/rc.bin`, `aurora_verify` it, and relaunch `rc` on the console.

## Bugs this channel had to work around

- **`app_fs.c` is broken for apps** — `fs_write_file` reports success and writes nothing,
  `fs_read_file` hangs forever on large files, `fs_dir_*` can deadlock. See
  [aurora-app-file-write-bug.md](aurora-app-file-write-bug.md). The agent uses FatFs directly.
- **AuroraOS #58 (fixed in PR #59, after Beta 8)** — this build cannot send TCP segments above
  roughly 442 bytes. PC→console deployment is unaffected; console→PC transfers are. Hence
  console-side digests and 200-byte reads.
- **v0.8's own `PUT` was writing to the wrong filename.** It copied the destination path *after*
  reading the payload, and the payload read overwrites the same buffer the path pointed into. It
  wrote to a file named after hex payload garbage while reporting success. Path is now copied
  first. Lesson: a success reply proves nothing until something independent agrees.
