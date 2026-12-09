# 3DS AuroraOS remote file agent

Install files on a Nintendo 3DS running [AuroraOS](https://github.com/AuroraOS-3DS) over Wi-Fi.
No SD card swap, no FTP client, no homebrew menu, no title signing.

The console dials **out** to your PC and the PC drives it. Deployment takes about a second for a
150 KB app, and every write is verified by re-reading the file on the console.

```
PC  (listens on :6000)           3DS (dials out, runs rc)
aurora_peer.py / 3ds_mcp.py  <---  AuroraAgent, 138 KB
```

## Why this exists

AuroraOS Beta 8 has a bug in its app-runtime file layer. Inside an app:

| Call | Reports | Reality |
|---|---|---|
| `fs_write_file()` | success | file never appears |
| `fopen`/`fwrite`/`fclose` | success | never commits, wedges the next directory read |
| `fs_read_file()` | fails / hangs | hangs forever on large files |
| `fs_dir_*` | hangs | deadlocks if it is the first filesystem call |

Calling FatFs directly, the way Aurora's own OS code does, works perfectly. So this agent owns
its own `f_mount` and never touches `app_fs.c`. Full investigation in
[docs/aurora-app-file-write-bug.md](docs/aurora-app-file-write-bug.md).

A second constraint shaped the protocol: AuroraOS Beta 8 cannot **send** TCP segments above
roughly 442 bytes (upstream issue #58, fixed after this build). Receiving large payloads works
fine, so deployment is unaffected, but reading a file back had to be chunked to 200 bytes and
large-file verification is done with a digest computed on the console.

## What works

Verified on hardware: New 3DS, AuroraOS Beta 8, FAT32 card with 32 KB clusters.

```
aurora_ls     -> real directory listing (direct FatFs, no deadlock)
aurora_put    -> upload, commit once, re-read and compare
aurora_verify -> console digest vs local build -> match: true
aurora_hash   -> FNV-1a 32 computed on the console
aurora_stat   -> size / directory flag
aurora_get    -> download in 200-byte chunks
aurora_rm     -> delete
aurora_mkdir  -> create directory
```

Deploy-and-prove, two calls:

```
aurora_put    local=build/foo.bin  remote=0:/Aurora/Apps/C/foo.bin
aurora_verify remote=0:/Aurora/Apps/C/foo.bin  local=build/foo.bin
```

`match: true` means the card holds those exact bytes, proven by a digest the console computed
from the file it wrote. It is not an acknowledgement from the writer.

## Layout

```
src/AuroraAgent.c   the on-console agent (C, AuroraOS SDK)
pc/aurora_peer.py   PC side: listener, CLI, one-shot scripts
mcp/3ds_mcp.py      MCP server exposing the channel as tools
docs/               the bug investigation and the protocol reference
```

## Build the agent

Requires devkitPro with devkitARM.

```sh
# inside an AuroraOS SDK checkout (aurcc.py build <source dir> -o <out> -I include)
py sdk/aurcc.py build sdk/examples/AuroraAgent -o AuroraAgent.bin -I include
```

`-I include` is required so `ff.h` resolves. Drop the result at
`SD:/Aurora/Apps/C/rc.bin`; the filename minus `.bin` is the display name and the terminal
command. No ticket, no signing, no AM involvement.

## Protocol

Plain text lines, hex for binary. Full reference in
[docs/remote-deploy-channel.md](docs/remote-deploy-channel.md).

```
HELLO                     -> OK AuroraAgent <ver>
PROBE                     -> OK <n> / key=value / END
LS <path>                 -> OK 128 / <T|D> <size> <name> ... / END
STAT <path>               -> OK size=<n> isdir=<d> / END
HASH <path>               -> OK <fnv1a32> <size> / END
GET <path> <offset> <len> -> OK <n> / <hex line> / END          (len <= 200)
PUT <path> <offset>       -> SENDFILE / <hex line> / OK <n>
PUTEND                    -> OK <n> MATCH|DIFFERS
RM <path> / MKDIR <path>  -> OK
BYE                       -> OK
```

## Three lessons, all the same lesson

Every silent failure in this project had the same shape: something reported success, and nobody
independent checked.

1. `fs_write_file()` said OK and wrote nothing.
2. The agent's first `PUT` said OK and wrote to a filename made of hex payload, because it copied
   the destination path *after* the payload read overwrote the buffer it pointed into.
3. The PC peer said OK because it had accepted a diagnostic app's `ERR what` as the agent's reply.

Hence: queue identity is checked with `HELLO` before use, writes are re-read and compared, and
deploys end with a digest comparison.

## Licence

GPL-3.0. AuroraOS is GPL-3.0 and this code is built against its SDK.

## Not included

No game install support. AuroraOS has no AM/title-install path, and an AuroraOS app has no
`amInit` or install API, so installing a CIA needs a separate on-console installer. See
[docs/remote-deploy-channel.md](docs/remote-deploy-channel.md) for what the channel can and
cannot do.
