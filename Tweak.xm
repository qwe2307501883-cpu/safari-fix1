#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <substrate.h>

// ARM64 ABI (AAPCS64): WTF::StringView is a 16-byte trivially copyable struct
// returned in registers x0 (const void *m_characters) and x1 (uint32_t m_length | (bool m_is8Bit << 32)).
struct WTFStringViewRaw {
    const void *characters;
    uint64_t lengthAndFlags;
};

// ARM64 C++ ABI (AAPCS64): WTF::String has a non-trivial destructor, so it is returned
// via indirect sret pointer in x8. Under C++17 guaranteed copy elision, `return orig(...)`
// forwards x8 directly without invoking SretWTFString's destructor.
struct SretWTFString {
    void *m_impl;
    SretWTFString() = default;
    SretWTFString(const SretWTFString &) = delete;
    ~SretWTFString() {}
};

struct AutoFree {
    void *ptr;
    ~AutoFree() {
        if (ptr) free(ptr);
    }
};

static inline int is_js_ident(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '$';
}

// Replace esbuild/Vite keepNames static initialization blocks:
//   static{<ident>(this,"<name>")}
// with equal-length ASCII spaces (0x20) so iOS 16.3 Safari JSC can parse ES modules.
static void *patch_keepname_8(const uint8_t *src, size_t len) {
    if (!src || len < 16 || len > 20000000) return nullptr;
    if (!memmem(src, len, "static{", 7)) return nullptr;

    uint8_t *buf = static_cast<uint8_t *>(malloc(len));
    if (!buf) return nullptr;
    memcpy(buf, src, len);

    size_t count = 0;
    size_t i = 0;
    while (i + 16 < len) {
        uint8_t *hit = static_cast<uint8_t *>(memmem(buf + i, len - i, "static{", 7));
        if (!hit) break;
        size_t pos = static_cast<size_t>(hit - buf);
        size_t j = pos + 7;

        size_t id_start = j;
        while (j < len && is_js_ident(buf[j])) j++;
        if (j == id_start || j + 7 >= len) {
            i = pos + 7;
            continue;
        }
        if (memcmp(buf + j, "(this,\"", 7) != 0) {
            i = pos + 7;
            continue;
        }
        j += 7;

        size_t str_start = j;
        while (j < len && buf[j] != '"' && (j - str_start) < 256) {
            if (buf[j] == '\\' && j + 1 < len) j += 2;
            else j++;
        }
        if (j + 2 < len && buf[j] == '"' && buf[j + 1] == ')' && buf[j + 2] == '}') {
            size_t block_end = j + 3;
            memset(buf + pos, ' ', block_end - pos);
            count++;
            i = block_end;
        } else {
            i = pos + 7;
        }
    }

    if (count == 0) {
        free(buf);
        return nullptr;
    }
    return buf;
}

static void *patch_keepname_16(const uint16_t *src, size_t len) {
    if (!src || len < 16 || len > 20000000) return nullptr;
    bool found = false;
    for (size_t i = 0; i + 7 <= len; i++) {
        if (src[i] == 's' && src[i + 1] == 't' && src[i + 2] == 'a' && src[i + 3] == 't' &&
            src[i + 4] == 'i' && src[i + 5] == 'c' && src[i + 6] == '{') {
            found = true;
            break;
        }
    }
    if (!found) return nullptr;

    uint16_t *buf = static_cast<uint16_t *>(malloc(len * sizeof(uint16_t)));
    if (!buf) return nullptr;
    memcpy(buf, src, len * sizeof(uint16_t));

    size_t count = 0;
    size_t i = 0;
    while (i + 16 < len) {
        size_t pos = len;
        for (size_t p = i; p + 7 <= len; p++) {
            if (buf[p] == 's' && buf[p + 1] == 't' && buf[p + 2] == 'a' && buf[p + 3] == 't' &&
                buf[p + 4] == 'i' && buf[p + 5] == 'c' && buf[p + 6] == '{') {
                pos = p;
                break;
            }
        }
        if (pos == len) break;
        size_t j = pos + 7;

        size_t id_start = j;
        while (j < len && buf[j] < 128 && is_js_ident(static_cast<uint8_t>(buf[j]))) j++;
        if (j == id_start || j + 7 >= len) {
            i = pos + 7;
            continue;
        }
        if (!(buf[j] == '(' && buf[j + 1] == 't' && buf[j + 2] == 'h' && buf[j + 3] == 'i' &&
              buf[j + 4] == 's' && buf[j + 5] == ',' && buf[j + 6] == '"')) {
            i = pos + 7;
            continue;
        }
        j += 7;

        size_t str_start = j;
        while (j < len && buf[j] != '"' && (j - str_start) < 256) {
            if (buf[j] == '\\' && j + 1 < len) j += 2;
            else j++;
        }
        if (j + 2 < len && buf[j] == '"' && buf[j + 1] == ')' && buf[j + 2] == '}') {
            size_t block_end = j + 3;
            for (size_t k = pos; k < block_end; k++) buf[k] = ' ';
            count++;
            i = block_end;
        } else {
            i = pos + 7;
        }
    }

    if (count == 0) {
        free(buf);
        return nullptr;
    }
    return buf;
}

// Simple bounded ring-buffer cache for patched CachedScriptSourceProvider buffers
struct PatchEntry {
    const void *origPtr;
    uint32_t len;
    uint8_t is8;
    uint8_t hasPatch;
    void *patchedPtr;
};

static constexpr size_t kCacheCap = 512;
static PatchEntry g_cache[kCacheCap];
static size_t g_cacheCount = 0;
static size_t g_cacheNext = 0;
static pthread_mutex_t g_cacheLock = PTHREAD_MUTEX_INITIALIZER;

using SourceFn = WTFStringViewRaw (*)(const void *);
static SourceFn orig_cachedScriptSource = nullptr;

static WTFStringViewRaw hook_cachedScriptSource(const void *self) {
    WTFStringViewRaw ret = orig_cachedScriptSource(self);
    if (!ret.characters) return ret;

    uint32_t len = static_cast<uint32_t>(ret.lengthAndFlags & 0xffffffffULL);
    uint8_t is8 = static_cast<uint8_t>((ret.lengthAndFlags >> 32) & 1ULL);
    if (len < 16 || len > 20000000) return ret;

    pthread_mutex_lock(&g_cacheLock);
    for (size_t i = 0; i < g_cacheCount; i++) {
        if (g_cache[i].origPtr == ret.characters && g_cache[i].len == len && g_cache[i].is8 == is8) {
            if (g_cache[i].hasPatch && g_cache[i].patchedPtr) {
                ret.characters = g_cache[i].patchedPtr;
            }
            pthread_mutex_unlock(&g_cacheLock);
            return ret;
        }
    }
    pthread_mutex_unlock(&g_cacheLock);

    void *patched = is8
        ? patch_keepname_8(static_cast<const uint8_t *>(ret.characters), len)
        : patch_keepname_16(static_cast<const uint16_t *>(ret.characters), len);

    pthread_mutex_lock(&g_cacheLock);
    size_t slot = g_cacheNext;
    if (g_cacheCount == kCacheCap && g_cache[slot].patchedPtr) {
        free(g_cache[slot].patchedPtr);
    }
    g_cache[slot] = PatchEntry{ret.characters, len, is8, static_cast<uint8_t>(patched != nullptr ? 1 : 0), patched};
    g_cacheNext = (g_cacheNext + 1) % kCacheCap;
    if (g_cacheCount < kCacheCap) g_cacheCount++;
    pthread_mutex_unlock(&g_cacheLock);

    if (patched) {
        ret.characters = patched;
    }
    return ret;
}

using DecodeAndFlushFn = SretWTFString (*)(void *, const char *, size_t);
static DecodeAndFlushFn orig_decodeAndFlush = nullptr;

static SretWTFString hook_decodeAndFlush(void *self, const char *data, size_t len) {
    void *patched = nullptr;
    if (data && len >= 16) {
        patched = patch_keepname_8(reinterpret_cast<const uint8_t *>(data), len);
    }
    AutoFree guard{patched};
    return orig_decodeAndFlush(self, patched ? static_cast<const char *>(patched) : data, len);
}

__attribute__((constructor))
static void init_safari_static_block_fix(void) {
    // 1. Hook WebCore::CachedScriptSourceProvider::source() const (private symbol via MSFindSymbol)
    MSImageRef wcImg = MSGetImageByName("/System/Library/PrivateFrameworks/WebCore.framework/WebCore");
    if (wcImg) {
        void *srcFn = MSFindSymbol(wcImg, "__ZNK7WebCore26CachedScriptSourceProvider6sourceEv");
        if (!srcFn) srcFn = MSFindSymbol(wcImg, "_ZNK7WebCore26CachedScriptSourceProvider6sourceEv");
        if (srcFn) {
            MSHookFunction(srcFn,
                           reinterpret_cast<void *>(hook_cachedScriptSource),
                           reinterpret_cast<void **>(&orig_cachedScriptSource));
        }
    }

    // 2. Also hook WebCore::TextResourceDecoder::decodeAndFlush(const char*, size_t)
    const char *decSym = "_ZN7WebCore19TextResourceDecoder14decodeAndFlushEPKcm";
    void *decFn = dlsym(RTLD_DEFAULT, decSym);
    if (!decFn) {
        void *wc = dlopen("/System/Library/PrivateFrameworks/WebCore.framework/WebCore", RTLD_LAZY | RTLD_NOLOAD);
        if (wc) decFn = dlsym(wc, decSym);
    }
    if (decFn) {
        MSHookFunction(decFn,
                       reinterpret_cast<void *>(hook_decodeAndFlush),
                       reinterpret_cast<void **>(&orig_decodeAndFlush));
    }
}
