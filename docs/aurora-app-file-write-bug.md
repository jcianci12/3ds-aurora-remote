# AuroraOS app file-write bug — root cause and workaround

Status: **solved on our side (workaround), upstream PR not yet opened**
Verified on hardware: **2026-12-09**, AuroraOS Beta 8, New 3DS, 32 KB FAT32 cluster card (`CAMERA`).

Deployment verified end to end on **2026-12-09 19:48** local time: 176,648 B pushed to
`0:/Aurora/Apps/C/WTest3.bin` over Wi-Fi, console-computed FNV-1a 32 `b669a548` matched the
local build's `b669a548`. No card swap, no byte transfer back (#58 workaround).

## Symptom

Inside an AuroraOS C app, these all reported success but the file never appeared:

- `fs_write_file()` returned non-zero ("ok")
- `fopen(..., "wb")` + `fwrite` + `fclose` returned success
- The file was absent from `fs_dir_*` listings **and** from Aurora's own **Files** app — two
  independent directory readers agree, so it is not a caching illusion.

Sizes tested: 23 B, 128 B, 1 KB, 8 KB, 138 KB. All reported success, none persisted.

Reading was worse than writing:

- small pre-existing file (`/version.txt`) -> `read failed`
- large pre-existing file (`rc.bin`, 143 KB) -> **hung forever**, no timeout, no recovery
  (HOME does not break the app out of it; relaunch required)

Meanwhile the OS-side file commands (`TermCmds.c`: `curl`, `cp`, `touch`, `mkdir`) worked fine,
and so did single-sector operations like directory listing and `mkdir` from an app.

## Root cause

The bug is **in the SDK wrapper `sdk/runtime/app_fs.c`**, not in FatFs, not in the disk driver,
not in the `f_mount` configuration, and not in the SD card.

Calling FatFs **directly** from an app works perfectly, first try:

```
M mount        FR=0
A f_open       FR=0      (FA_WRITE | FA_CREATE_ALWAYS)
A f_write      FR=0      bw=64
A f_close      FR=0
A f_stat       FR=0      size=64        <- file exists on disk
A read open    FR=0
A f_read       FR=0      br=64          <- reads back identically
A *** WORKS ***
```

So `fs_write_file()` and `app_fs_open()` corrupt or misdirect the transfer while still
returning `FR_OK`. Writing 176 KB to the card over Wi-Fi through direct FatFs took about
one second, so throughput was never the issue.

### Ruled out by source reading (do not re-investigate)

| Candidate | Verdict |
|---|---|
| `ffconf.h` settings | `FF_FS_READONLY 0`, `FF_FS_TINY 0`, `FF_MAX_SS 512`, `FF_FS_LOCK 0`, `FF_FS_RPATH 0` — all fine |
| `fs_write_file` implementation reading | looks correct, yet misbehaves |
| `app_fs_path`, `app_fs_open` | looks correct |
| `disk_write`, `CTRL_SYNC` | present and correct |
| `sdmmc_sdcard_writesectors` | issues a real CMD25 multi-block write |
| sector cache | none, writes go straight through |
| `sdmmc_sdcard_init()` running twice per app launch (`src/main.c:977` and `src/diskio.c:30` via delayed `f_mount(...,1)`) | **not the cause** — direct FatFs works after the same double init |
| write flag (`FA_CREATE_ALWAYS` vs `FA_CREATE_NEW`) | **not the cause** — `CREATE_ALWAYS` works directly |
| card format / card health | not the cause |

## Workaround (what we ship)

Do not use `fs_write_file()` or the `fopen` write path from an app.

```c
#include "ff.h"

static FATFS gfs;
static FIL   gfil;

f_mount(&gfs, "0:", 1);
f_unlink(path);                                   /* FR_NO_FILE expected */
if (f_open(&gfil, path, FA_WRITE | FA_CREATE_ALWAYS) == FR_OK) {
    UINT bw = 0;
    f_write(&gfil, buf, len, &bw);
    f_close(&gfil);
}
```

This is the pattern Aurora's own OS code uses (`src/os/Screenshot.c`, `src/os/FwDump.c`).
Prefer `FA_CREATE_ALWAYS` and `f_unlink` first rather than relying on `FA_CREATE_NEW`
returning `FR_EXIST`.

Build note: an app using FatFs directly needs `-I include` so `ff.h` resolves.

## Second bug found: the console cannot SEND large payloads

AuroraOS issue **#58**, fixed by PR **#59** on **2026-12-08** — after Beta 8 shipped.
TCP segments carrying more than roughly 442 bytes of data are lost on send. Effect:

- PC -> console (deployment, large writes): **works**
- console -> PC (large reads, file download): **hangs or corrupts**

Workaround: never stream large payloads off the console. Compute a digest on the console and
send only the digest. FNV-1a 32 over the file -> 8 hex characters -> always arrives.

## Verification recipe (post-deploy, no card swap)

1. Push file with direct FatFs.
2. Console computes FNV-1a 32 of the file it just wrote.
3. Compare against the PC-side FNV-1a 32 of the local build.

Equal digest = deployment verified end to end. A byte transfer back would be blocked by #58.

## Related files

- `sdk/runtime/app_fs.c` — the broken wrapper (`fs_write_file` ~569, `fs_read_file` ~531,
  `app_fs_open` ~189, `app_fs_mount` ~40)
- `src/diskio.c` — `disk_initialize` / second `sdmmc_sdcard_init()` at line 30
- `src/sdmmc.c` — `sdmmc_sdcard_writesectors` (320), `sdmmc_send_command` (31), `sdmmc_sdcard_init` (500)
- `src/os/Screenshot.c` — reference **working** writer, `FA_CREATE_NEW`, mount-only-if-needed
- `src/os/TermCmds.c` — OS terminal file ops (712, 746, 774, 2284)
- `sdk/examples/WTest/main.c` — the diagnostic that found this; probes strategies, then acts
  as a file agent (`W` write, `R` read, `L` list, `H` hash, `P` probe, `Q` quit)
- `sdk/runtime/app.ld` — needs `__exidx_start`/`__exidx_end` defined for C++/libstdc++ code
