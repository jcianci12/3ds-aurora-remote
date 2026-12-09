// AuroraAgent v0.9 - reverse-connect file agent for AuroraOS.
//
// Screen: static. Every field is drawn in place and redrawn only when its value
// changes. The bottom screen keeps the last few events, newest first.
//
// Reverse-connect on purpose: the console dials OUT and the PC listens, which is
// the direction proven to work on this console.
//
// ---------------------------------------------------------------------------
// WHY THIS VERSION DROPS app_fs
//
// Measured on hardware 2026-12-09 (AuroraOS Beta 8, New 3DS, FAT32 32 KB
// clusters). Inside an app:
//
//   fs_write_file()  -> returns success, file never appears. Two independent
//                       readers agree (fs_dir_* and Aurora's own Files app).
//   fopen/fwrite     -> returns success, never commits, and wedges the next
//                       directory enumeration forever.
//   fs_read_file()   -> fails on small files, HANGS FOREVER on large ones.
//   fs_dir_*         -> hangs if it is the first filesystem call of the session.
//
// Calling FatFs directly, exactly as Aurora's own OS code does
// (src/os/Screenshot.c, src/os/FwDump.c), works first time, every time:
//   f_open(FA_WRITE|FA_CREATE_ALWAYS) / f_write / f_close / f_stat / re-open /
//   f_read -> all FR_OK, contents identical.
//
// So this agent owns its FatFs mount and never calls app_fs.c.
// Full write-up: docs/aurora-app-file-write-bug.md
//
// ---------------------------------------------------------------------------
// SECOND CONSTRAINT: this build cannot SEND large TCP segments
//
// AuroraOS issue #58, fixed upstream by PR #59 on 2026-12-08, i.e. after Beta 8.
// Segments carrying more than roughly 442 bytes are lost on send. PC -> console
// (large writes) is fine; console -> PC (large reads) is not.
//
// Practical rules obeyed here:
//   * every reply line stays well under 400 bytes
//   * GET returns at most 200 bytes per request, as 400 hex chars + newline
//   * integrity is verified by a digest computed ON THE CONSOLE (HASH), so a
//     large file never has to travel back to the PC to be proven correct
//
// ---------------------------------------------------------------------------
// Protocol: plain text lines, hex for binary.
//   HELLO                     -> OK AuroraAgent <ver>
//   PROBE                     -> OK <n> / key=value / END
//   LS <path>                 -> OK <count> / <T|D> <size> <name> / END
//   STAT <path>               -> OK size=<n> / END
//   HASH <path>               -> OK <fnv1a-32 hex> <size> / END
//   GET <path> <offset> <len> -> OK <n> / <hex> / END          (len <= 200)
//   PUT <path> <offset>       -> SENDFILE -> <hex line> -> OK <n>
//   PUTEND                    -> OK <n> MATCH|DIFFERS
//   RM <path> / MKDIR <path>  -> OK
//   BYE                       -> OK
//   anything else             -> ERR <reason>
//
// Build:
//   py sdk/aurcc.py build sdk/examples/AuroraAgent -o AuroraAgent.bin -I include
//   (-I include is required so ff.h resolves)

#include <aurora_app.h>

#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ff.h"

#define AGENT_VERSION "0.9"
#define DEFAULT_HOST  "192.168.2.108"
#define DEFAULT_PORT  "6000"
#define LINE_MAX_     4096
#define LOG_LINES     7
#define GET_CHUNK     200u        /* 400 hex chars + newline, under the #58 cliff */

/* ------------------------------------------------------------------ state */

static char rx[LINE_MAX_];
static int  rx_len;
static int  fd = -1;
static int  idle;

static char st_pc[64] = DEFAULT_HOST ":" DEFAULT_PORT;
static char st_state[32] = "idle";
static char st_cmd[64] = "-";
static char st_result[48] = "-";
static unsigned st_cmds, st_tx, st_rx;
static unsigned st_t0;

static char logbuf[LOG_LINES][56];
static int  logcount;
static int  dirty = 1;

/* Our own mount. app_fs.c is not used at all. */
static FATFS gfs;
static FIL   gfil;
static int   fs_mounted;

/* PUT buffers in RAM and commits once on PUTEND, so a 32 KB file is one write
 * instead of 256 rewrites of a growing file. */
#define PUT_MAX (8u * 1024u * 1024u)
static unsigned char *putbuf;
static unsigned putlen;
static char putpath[300];

/* --------------------------------------------------------------- utilities */

static void ev(const char *fmt, ...);

/* app_dir() gives "/Aurora/Apps/C" with no drive. FatFs wants "0:...". */
static const char *fatpath(const char *in, char *out, int cap) {
    if (!in || !*in) in = "/";
    if (in[0] == '0' && in[1] == ':') snprintf(out, cap, "%s", in);
    else if (in[0] == '/')           snprintf(out, cap, "0:%s", in);
    else                             snprintf(out, cap, "0:/%s", in);
    return out;
}

static int mount_fs(void) {
    if (fs_mounted) return 1;
    if (f_mount(&gfs, "0:", 1) == FR_OK) fs_mounted = 1;
    return fs_mounted;
}

/* Write a whole file with direct FatFs, then prove it by reading it back. */
static int write_file_verified(const char *path, const void *data, unsigned len,
                               const char **why) {
    char fp[300];
    UINT bw = 0, br = 0;
    FRESULT r;
    unsigned char *back;
    int same;

    if (!mount_fs()) { *why = "no mount"; return 0; }
    fatpath(path, fp, sizeof(fp));

    if (f_stat(fp, NULL) == FR_OK) f_unlink(fp);   /* replace, never append */

    r = f_open(&gfil, fp, FA_WRITE | FA_CREATE_ALWAYS);
    if (r != FR_OK) { *why = "f_open"; ev("open FR=%d", (int)r); return 0; }

    r = f_write(&gfil, data, len, &bw);
    if (r != FR_OK) { f_close(&gfil); *why = "f_write"; ev("write FR=%d", (int)r); return 0; }

    r = f_close(&gfil);
    if (r != FR_OK) { *why = "f_close"; ev("close FR=%d", (int)r); return 0; }

    if (bw != len) { *why = "short write"; ev("short %u/%u", bw, len); return 0; }

    /* Verify: reopen and compare. This is what fs_write_file() never did. */
    r = f_open(&gfil, fp, FA_READ);
    if (r != FR_OK) { *why = "verify open"; return 0; }
    if (f_size(&gfil) != len) { f_close(&gfil); *why = "size"; return 0; }

    back = malloc(len ? len : 1);
    if (!back) { f_close(&gfil); *why = "oom"; return 0; }
    r = f_read(&gfil, back, len, &br);
    f_close(&gfil);
    same = (r == FR_OK && br == len && memcmp(back, data, len) == 0);
    free(back);

    if (!same) { *why = "verify differs"; return 0; }
    return 1;
}

static unsigned long fnv1a_file(const char *path, unsigned long *size_out) {
    char fp[300];
    UINT br = 0;
    unsigned long h = 2166136261UL, total = 0;
    unsigned i;
    unsigned char *buf;

    *size_out = 0;
    if (!mount_fs()) return 0;
    fatpath(path, fp, sizeof(fp));
    if (f_open(&gfil, fp, FA_READ) != FR_OK) return 0;

    buf = malloc(4096);
    if (!buf) { f_close(&gfil); return 0; }
    while (f_read(&gfil, buf, 4096, &br) == FR_OK && br) {
        for (i = 0; i < br; i++) { h ^= buf[i]; h *= 16777619UL; }
        total += br;
    }
    free(buf);
    f_close(&gfil);
    *size_out = total;
    return h;
}

static void ev(const char *fmt, ...) {
    char line[56];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    for (int i = LOG_LINES - 1; i > 0; i--)
        memcpy(logbuf[i], logbuf[i - 1], sizeof(logbuf[0]));
    memcpy(logbuf[0], line, sizeof(logbuf[0]));
    logbuf[0][sizeof(logbuf[0]) - 1] = 0;
    if (logcount < LOG_LINES) logcount++;
    dirty = 1;
}

/* ------------------------------------------------------------------ screen */

static void draw(void) {
    gfx_clear(SCREEN_TOP, RGB(16, 18, 24));
    gfx_print(SCREEN_TOP, 8, 6, FONT_BOLD, COLOR_AURORA, "AuroraAgent %s", AGENT_VERSION);
    gfx_print(SCREEN_TOP, 8, 26, FONT_BOLD, COLOR_WHITE, "state   %s", st_state);
    gfx_print(SCREEN_TOP, 8, 44, FONT_BOLD, COLOR_WHITE, "pc      %s", st_pc);
    gfx_print(SCREEN_TOP, 8, 62, FONT_BOLD, COLOR_WHITE, "cmd     %s", st_cmd);
    gfx_print(SCREEN_TOP, 8, 80, FONT_BOLD, COLOR_WHITE, "result  %s", st_result);
    gfx_print(SCREEN_TOP, 8, 98, FONT_BOLD, COLOR_WHITE,
              "cmds %u   tx %u B   rx %u B", st_cmds, st_tx, st_rx);
    gfx_print(SCREEN_TOP, 8, 116, FONT_BOLD, COLOR_WHITE,
              "up %us  fs %s  fatfs direct", (unsigned)((sys_millis() - st_t0) / 1000),
              fs_mounted ? "ok" : "NO");
    gfx_print(SCREEN_TOP, 8, 134, FONT_BOLD, COLOR_WHITE, "dir %s", app_dir());
    gfx_print(SCREEN_TOP, 8, 158, FONT_BOLD, RGB(150, 154, 164), "START = quit");

    gfx_clear(SCREEN_BOTTOM, RGB(16, 18, 24));
    gfx_print(SCREEN_BOTTOM, 8, 6, FONT_BOLD, RGB(150, 154, 164), "recent");
    for (int i = 0; i < logcount; i++)
        gfx_print(SCREEN_BOTTOM, 8, 24 + i * 16, FONT_BOLD, COLOR_WHITE, "%s", logbuf[i]);
    gfx_present();
    dirty = 0;
}

/* ------------------------------------------------------------ hex helpers */

static const char HEX[] = "0123456789abcdef";

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* ------------------------------------------------------------ line output */

static void send_all(const char *p, int n) {
    int sent = n;
    while (n > 0) {
        int w = (int)send(fd, p, n, 0);
        if (w <= 0) { st_tx += (unsigned)(sent - n); return; }
        p += w; n -= w;
    }
    st_tx += (unsigned)sent;
}

static void sendf(const char *fmt, ...) {
    char buf[400];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) send_all(buf, n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1);
}

static void ok(const char *what) { sendf("OK %s\n", what ? what : ""); }
static void err(const char *why)  { sendf("ERR %s\n", why ? why : "error"); }

/* --------------------------------------------------------- line reception */

static int read_line(void) {
    for (;;) {
        for (int i = 0; i < rx_len; i++) {
            if (rx[i] == '\n') {
                int n = i;
                rx[n] = 0;
                if (n > 0 && rx[n - 1] == '\r') rx[--n] = 0;
                memmove(rx, rx + i + 1, rx_len - i - 1);
                rx_len -= i + 1;
                return n;
            }
        }
        if (rx_len >= (int)sizeof(rx) - 1) rx_len = 0;

        fd_set rf;
        struct timeval tv;
        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        tv.tv_sec = 0;
        tv.tv_usec = 500000;
        int r = select(fd + 1, &rf, NULL, NULL, &tv);
        if (r == 0) return 0;
        if (r < 0) return -1;

        int got = (int)recv(fd, rx + rx_len, sizeof(rx) - 1 - rx_len, 0);
        if (got <= 0) return -1;
        rx_len += got;
        st_rx += (unsigned)got;
        dirty = 1;
    }
}

static char *next_tok(char **p) {
    while (**p == ' ') (*p)++;
    if (!**p) return NULL;
    char *s = *p;
    while (**p && **p != ' ') (*p)++;
    if (**p) { **p = 0; (*p)++; }
    return s;
}

/* --------------------------------------------------------------- commands */

static void cmd_probe(void) {
    static const char *paths[] = { "/", "/Aurora", "/Aurora/Apps",
                                   "/Aurora/Apps/C", "/boot.firm", "/AURORAOS.BIN" };
    const int n = (int)(sizeof(paths) / sizeof(paths[0]));
    unsigned long size = 0;
    sendf("OK %d\n", 6 + n);
    sendf("agent=AuroraAgent %s\n", AGENT_VERSION);
    sendf("fs_mounted=%d\n", fs_mounted ? 1 : 0);
    sendf("app_dir=%s\n", app_dir());
    sendf("app_path=%s\n", app_path());
    sendf("write_backend=fatfs-direct\n");
    for (int i = 0; i < n; i++) {
        char fp[300];
        FILINFO fno;
        int exists = (f_stat(fatpath(paths[i], fp, sizeof(fp)), &fno) == FR_OK);
        sendf("path=%s exists=%d isdir=%d size=%u\n",
              paths[i], exists, (exists && (fno.fattrib & AM_DIR)) ? 1 : 0,
              (unsigned)fno.fsize);
    }
    (void)size;
    send_all("END\n", 4);
    ev("PROBE done");
}

static void cmd_ls(char *path) {
    char fp[300];
    DIR d;
    FILINFO fno;
    FRESULT r;
    int count = 0;

    if (!mount_fs()) { err("no mount"); return; }

    r = f_opendir(&d, fatpath(path ? path : "/", fp, sizeof(fp)));
    if (r != FR_OK) { sendf("ERR dir open FR=%d\n", (int)r); return; }

    sendf("OK 128\n");
    while (f_readdir(&d, &fno) == FR_OK && fno.fname[0]) {
        sendf("%c %u %s\n", (fno.fattrib & AM_DIR) ? 'D' : 'T',
              (unsigned)fno.fsize, fno.fname);
        if (++count >= 128) break;
    }
    /* Drain to the end even when capped: closing a half-read directory blocks. */
    while (f_readdir(&d, &fno) == FR_OK && fno.fname[0]) { }
    f_closedir(&d);
    send_all("END\n", 4);
}

static void cmd_stat(char *path) {
    char fp[300];
    FILINFO fno;
    if (!mount_fs()) { err("no mount"); return; }
    if (f_stat(fatpath(path, fp, sizeof(fp)), &fno) != FR_OK) { err("no file"); return; }
    sendf("OK size=%u isdir=%d\n", (unsigned)fno.fsize, (fno.fattrib & AM_DIR) ? 1 : 0);
    send_all("END\n", 4);
}

static void cmd_hash(char *path) {
    unsigned long size = 0;
    unsigned long h = fnv1a_file(path, &size);
    if (!h && !size) { err("hash failed"); return; }
    sendf("OK %08lx %lu\n", h, size);
    send_all("END\n", 4);
}

static void cmd_get(char *path, long offset, long want) {
    char fp[300];
    UINT br = 0;
    FRESULT r;

    if (!mount_fs()) { err("no mount"); return; }
    if (want <= 0 || want > (long)GET_CHUNK) want = (long)GET_CHUNK;
    if (offset < 0) offset = 0;

    r = f_open(&gfil, fatpath(path, fp, sizeof(fp)), FA_READ);
    if (r != FR_OK) { sendf("ERR f_open FR=%d\n", (int)r); return; }

    if (f_lseek(&gfil, (FSIZE_t)offset) != FR_OK) { f_close(&gfil); err("seek"); return; }

    {
        unsigned char buf[GET_CHUNK];
        char hex[GET_CHUNK * 2 + 2];
        r = f_read(&gfil, buf, (UINT)want, &br);
        f_close(&gfil);
        if (r != FR_OK) { sendf("ERR f_read FR=%d\n", (int)r); return; }

        sendf("OK %u\n", br);
        for (UINT i = 0; i < br; i++) {
            hex[i * 2] = HEX[buf[i] >> 4];
            hex[i * 2 + 1] = HEX[buf[i] & 15];
        }
        hex[br * 2] = '\n';
        send_all(hex, (int)(br * 2 + 1));
    }
    send_all("END\n", 4);
}

/* PUT chunks arrive as hex lines. NOTE: read_line() overwrites rx, and `path`
 * points into rx, so the path MUST be copied out before reading the payload.
 * v0.8 copied it afterwards, which wrote to a file named by hex payload. */
static void cmd_put(char *path, long offset) {
    char target[300];
    int n, written = 0;

    snprintf(target, sizeof(target), "%s", path);   /* copy BEFORE read_line */
    send_all("SENDFILE\n", 9);
    n = read_line();
    if (n < 0) return;
    if (n == 0) { err("no payload"); return; }

    int payload = n / 2;
    size_t need = (size_t)offset + (size_t)payload;
    if (need > PUT_MAX) { err("too big"); return; }
    if (need > putlen) {
        unsigned char *grown = realloc(putbuf, need);
        if (!grown) { err("oom"); return; }
        putbuf = grown;
        memset(putbuf + putlen, 0, need - putlen);
        putlen = (unsigned)need;
    }
    if (offset == 0) snprintf(putpath, sizeof(putpath), "%s", target);

    for (int i = 0; i + 1 < n; i += 2) {
        int hi = hexval(rx[i]), lo = hexval(rx[i + 1]);
        if (hi < 0 || lo < 0) break;
        putbuf[(size_t)offset + written] = (unsigned char)((hi << 4) | lo);
        written++;
    }
    sendf("OK %d\n", written);
}

static void cmd_putend(void) {
    const char *why = "?";
    if (!putbuf || !putlen) { err("nothing buffered"); return; }
    if (!write_file_verified(putpath, putbuf, putlen, &why)) {
        sendf("ERR write %s\n", why);
        ev("write FAIL %s", why);
        return;
    }
    sendf("OK %u MATCH\n", putlen);
    ev("wrote %u B MATCH", putlen);
    putlen = 0;
}

static void cmd_rm(char *path) {
    char fp[300];
    FRESULT r;
    if (!mount_fs()) { err("no mount"); return; }
    r = f_unlink(fatpath(path, fp, sizeof(fp)));
    if (r == FR_OK) { ok(""); return; }
    sendf("ERR unlink FR=%d\n", (int)r);
}

static void cmd_mkdir(char *path) {
    char fp[300];
    FRESULT r;
    if (!mount_fs()) { err("no mount"); return; }
    r = f_mkdir(fatpath(path, fp, sizeof(fp)));
    if (r == FR_OK || r == FR_EXIST) { ok(""); return; }
    sendf("ERR mkdir FR=%d\n", (int)r);
}

static void dispatch(void) {
    char *p = rx;
    char *verb = next_tok(&p);
    if (!verb) { err("empty"); return; }

    st_cmds++;
    snprintf(st_cmd, sizeof(st_cmd), "%.60s", verb);
    dirty = 1;

    if (!strcmp(verb, "HELLO"))  { sendf("OK AuroraAgent %s\n", AGENT_VERSION); return; }
    if (!strcmp(verb, "PROBE"))  { cmd_probe(); return; }
    if (!strcmp(verb, "BYE"))    { ok(""); fd = -1; return; }
    if (!strcmp(verb, "LS"))     { cmd_ls(next_tok(&p)); return; }
    if (!strcmp(verb, "STAT"))   { char *a = next_tok(&p); if (!a) { err("path"); return; } cmd_stat(a); return; }
    if (!strcmp(verb, "HASH"))   { char *a = next_tok(&p); if (!a) { err("path"); return; } cmd_hash(a); return; }
    if (!strcmp(verb, "RM"))     { char *a = next_tok(&p); if (!a) { err("path"); return; } cmd_rm(a); return; }
    if (!strcmp(verb, "MKDIR"))  { char *a = next_tok(&p); if (!a) { err("path"); return; } cmd_mkdir(a); return; }
    if (!strcmp(verb, "GET")) {
        char *a = next_tok(&p), *o = next_tok(&p), *l = next_tok(&p);
        if (!a || !o || !l) { err("args"); return; }
        cmd_get(a, atol(o), atol(l));
        return;
    }
    if (!strcmp(verb, "PUT")) {
        char *a = next_tok(&p), *o = next_tok(&p);
        if (!a || !o) { err("args"); return; }
        cmd_put(a, atol(o));
        return;
    }
    if (!strcmp(verb, "PUTEND")) { cmd_putend(); return; }
    err("unknown");
}

/* ------------------------------------------------------------- connection */

static int dial(const char *host, const char *port) {
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res)) return -1;
    int s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s < 0) { freeaddrinfo(res); return -1; }
    if (connect(s, res->ai_addr, res->ai_addrlen) < 0) {
        freeaddrinfo(res); close(s); return -1;
    }
    freeaddrinfo(res);
    return s;
}

int main(void) {
    char host[64] = DEFAULT_HOST, port[16] = DEFAULT_PORT;
    st_t0 = sys_millis();
    ev("boot v%s", AGENT_VERSION);
    ev("dir %s", app_dir());
    mount_fs();
    ev("mount %s", fs_mounted ? "ok" : "FAIL");
    draw();

    while (app_loop()) {
        if (hid_keys_down() & KEY_START) break;

        if (fd < 0) {
            if (!net_available()) { snprintf(st_state, sizeof(st_state), "no wifi"); dirty = 1; continue; }
            snprintf(st_state, sizeof(st_state), "connecting"); dirty = 1; draw();
            if (!net_connected() && !net_connect()) {
                snprintf(st_state, sizeof(st_state), "wifi fail"); dirty = 1; continue;
            }
            fd = dial(host, port);
            rx_len = 0;
            idle = 0;
            if (fd >= 0) {
                snprintf(st_state, sizeof(st_state), "connected");
                ev("connected %s:%s", host, port);
            } else {
                snprintf(st_state, sizeof(st_state), "no pc");
            }
            dirty = 1;
            continue;
        }

        int n = read_line();
        if (n < 0) { close(fd); fd = -1; snprintf(st_state, sizeof(st_state), "closed"); ev("disconnected"); continue; }
        if (n == 0) {
            if (hid_keys_down() & KEY_START) { close(fd); fd = -1; break; }
            if (++idle > 240) { close(fd); fd = -1; idle = 0; snprintf(st_state, sizeof(st_state), "idle timeout"); ev("idle timeout"); }
            if (dirty) draw();
            continue;
        }
        idle = 0;
        dispatch();
        draw();
    }

    if (fd >= 0) close(fd);
    return 0;
}
