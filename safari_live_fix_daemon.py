import sys
import time
import frida

WC_JS = r"""
const wc = Process.findModuleByName('WebCore');
const cm = new CModule(`
#include <stdint.h>
#include <stddef.h>

extern void *x_malloc(size_t);
extern void x_free(void *);

static const uint8_t *find_static_brace(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i + 7 <= len; i++) {
        if (buf[i] == 's' && buf[i+1] == 't' && buf[i+2] == 'a' && buf[i+3] == 't' &&
            buf[i+4] == 'i' && buf[i+5] == 'c' && buf[i+6] == '{') {
            return buf + i;
        }
    }
    return NULL;
}

static int is_ident(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '$';
}

void *patch_static_blocks_8(const uint8_t *src, size_t len, int *out_count) {
    *out_count = 0;
    if (!src || len < 16) return NULL;
    if (!find_static_brace(src, len)) return NULL;

    uint8_t *buf = (uint8_t *)x_malloc(len);
    if (!buf) return NULL;
    for (size_t k = 0; k < len; k++) buf[k] = src[k];

    int count = 0;
    size_t i = 0;
    while (i + 16 < len) {
        const uint8_t *hit = find_static_brace(buf + i, len - i);
        if (!hit) break;
        size_t pos = (size_t)(hit - buf);
        size_t j = pos + 7;
        size_t id_start = j;
        while (j < len && is_ident(buf[j])) j++;
        if (j == id_start || j + 7 >= len) { i = pos + 7; continue; }
        if (!(buf[j]=='(' && buf[j+1]=='t' && buf[j+2]=='h' && buf[j+3]=='i' && buf[j+4]=='s' && buf[j+5]==',' && buf[j+6]==34)) {
            i = pos + 7; continue;
        }
        j += 7;
        size_t str_start = j;
        while (j < len && buf[j] != 34 && (j - str_start) < 256) {
            if (buf[j] == 92 && j + 1 < len) j += 2;
            else j++;
        }
        if (j + 2 < len && buf[j] == 34 && buf[j + 1] == ')' && buf[j + 2] == '}') {
            size_t block_end = j + 3;
            for (size_t k = pos; k < block_end; k++) buf[k] = ' ';
            count++;
            i = block_end;
        } else {
            i = pos + 7;
        }
    }
    if (count == 0) {
        x_free(buf);
        return NULL;
    }
    *out_count = count;
    return buf;
}

void *patch_static_blocks_16(const uint16_t *src, size_t len, int *out_count) {
    *out_count = 0;
    if (!src || len < 16) return NULL;
    int found = 0;
    for (size_t i = 0; i + 7 <= len; i++) {
        if (src[i] == 's' && src[i+1] == 't' && src[i+2] == 'a' && src[i+3] == 't' &&
            src[i+4] == 'i' && src[i+5] == 'c' && src[i+6] == '{') {
            found = 1; break;
        }
    }
    if (!found) return NULL;

    uint16_t *buf = (uint16_t *)x_malloc(len * 2);
    if (!buf) return NULL;
    for (size_t k = 0; k < len; k++) buf[k] = src[k];

    int count = 0;
    size_t i = 0;
    while (i + 16 < len) {
        size_t pos = len;
        for (size_t p = i; p + 7 <= len; p++) {
            if (buf[p] == 's' && buf[p+1] == 't' && buf[p+2] == 'a' && buf[p+3] == 't' &&
                buf[p+4] == 'i' && buf[p+5] == 'c' && buf[p+6] == '{') {
                pos = p; break;
            }
        }
        if (pos == len) break;
        size_t j = pos + 7;
        size_t id_start = j;
        while (j < len && buf[j] < 128 && is_ident((uint8_t)buf[j])) j++;
        if (j == id_start || j + 7 >= len) { i = pos + 7; continue; }
        if (!(buf[j]=='(' && buf[j+1]=='t' && buf[j+2]=='h' && buf[j+3]=='i' && buf[j+4]=='s' && buf[j+5]==',' && buf[j+6]==34)) {
            i = pos + 7; continue;
        }
        j += 7;
        size_t str_start = j;
        while (j < len && buf[j] != 34 && (j - str_start) < 256) {
            if (buf[j] == 92 && j + 1 < len) j += 2;
            else j++;
        }
        if (j + 2 < len && buf[j] == 34 && buf[j + 1] == ')' && buf[j + 2] == '}') {
            size_t block_end = j + 3;
            for (size_t k = pos; k < block_end; k++) buf[k] = ' ';
            count++;
            i = block_end;
        } else {
            i = pos + 7;
        }
    }
    if (count == 0) {
        x_free(buf);
        return NULL;
    }
    *out_count = count;
    return buf;
}

void free_buf(void *p) {
    if (p) x_free(p);
}
`, {
    x_malloc: Module.getGlobalExportByName('malloc'),
    x_free: Module.getGlobalExportByName('free')
});

const patch8 = new NativeFunction(cm.patch_static_blocks_8, 'pointer', ['pointer', 'ulong', 'pointer']);
const patch16 = new NativeFunction(cm.patch_static_blocks_16, 'pointer', ['pointer', 'ulong', 'pointer']);
const freeFn = new NativeFunction(cm.free_buf, 'void', ['pointer']);
const countBuf = Memory.alloc(4);

let hookCount = 0;

// 1. Hook CachedScriptSourceProvider::source() const (covers ALL cached/uncached, ASCII/UTF-16 external scripts & ES modules)
const srcSyms = DebugSymbol.findFunctionsMatching('*CachedScriptSourceProvider::source*');
const patchedCache = new Map(); // "ptr:len:is8" -> patchedPtr (or null if clean)
if (srcSyms.length > 0) {
    Interceptor.attach(srcSyms[0], {
        onLeave(retval) {
            const ptrChars = this.context.x0;
            if (ptrChars.isNull()) return;
            const x1 = this.context.x1;
            const len = x1.and(0xffffffff).toUInt32();
            const is8 = x1.shr(32).and(1).toUInt32();
            if (len < 16 || len > 20000000) return;

            const key = ptrChars.toString() + ':' + len + ':' + is8;
            if (patchedCache.has(key)) {
                const cached = patchedCache.get(key);
                if (cached) this.context.x0 = cached;
                return;
            }
            const res = is8 ? patch8(ptrChars, len, countBuf) : patch16(ptrChars, len, countBuf);
            if (!res.isNull()) {
                const cnt = countBuf.readS32();
                patchedCache.set(key, res);
                this.context.x0 = res;
                send({kind: 'patched', fn: 'CachedScriptSourceProvider::source', is8, len, count: cnt});
            } else {
                patchedCache.set(key, null);
            }
            // Prevent unbounded cache growth
            if (patchedCache.size > 512) {
                const firstKey = patchedCache.keys().next().value;
                const oldPtr = patchedCache.get(firstKey);
                patchedCache.delete(firstKey);
                if (oldPtr) freeFn(oldPtr);
            }
        }
    });
    hookCount++;
}

// 2. Also hook TextResourceDecoder::decodeAndFlush as belt-and-suspenders
const symDecodeFlush = wc.findExportByName('_ZN7WebCore19TextResourceDecoder14decodeAndFlushEPKcm');
if (symDecodeFlush) {
    Interceptor.attach(symDecodeFlush, {
        onEnter(args) {
            this.patched = ptr(0);
            const data = args[1];
            const len = args[2].toUInt32();
            if (len >= 16 && len < 20000000 && !data.isNull()) {
                const patched = patch8(data, len, countBuf);
                if (!patched.isNull()) {
                    const cnt = countBuf.readS32();
                    this.patched = patched;
                    args[1] = patched;
                    send({kind: 'patched', fn: 'decodeAndFlush', len, count: cnt});
                }
            }
        },
        onLeave(retval) {
            if (!this.patched.isNull()) freeFn(this.patched);
        }
    });
    hookCount++;
}

send({kind: 'attached', hookCount});
"""

def main():
    dev = frida.get_remote_device()
    attached = {}
    print("[daemon] Started. Watching com.apple.WebKit.WebContent processes...", flush=True)

    while True:
        try:
            procs = dev.enumerate_processes()
            alive_wc = {p.pid for p in procs if p.name == "com.apple.WebKit.WebContent"}

            for pid in list(attached.keys()):
                if pid not in alive_wc:
                    attached.pop(pid, None)
                    print(f"[daemon] PID {pid} exited.", flush=True)

            for pid in sorted(alive_wc):
                if pid in attached:
                    continue
                try:
                    sess = dev.attach(pid)
                    sc = sess.create_script(WC_JS)
                    def make_cb(p):
                        def on_msg(msg, data):
                            if msg.get("type") == "send":
                                pl = msg["payload"]
                                if pl.get("kind") == "patched":
                                    print(f"[PID {p}] {pl.get('fn')}: patched {pl['count']} static blocks (len={pl['len']})", flush=True)
                                elif pl.get("kind") == "attached":
                                    print(f"[PID {p}] hooks active ({pl.get('hookCount')})", flush=True)
                        return on_msg
                    sc.on("message", make_cb(pid))
                    sc.load()
                    attached[pid] = (sess, sc)
                except Exception as e:
                    print(f"[daemon] attach PID {pid} skipped: {e}", flush=True)
        except Exception as e:
            print(f"[daemon] loop error: {e}", flush=True)
        time.sleep(1.0)

if __name__ == "__main__":
    main()
