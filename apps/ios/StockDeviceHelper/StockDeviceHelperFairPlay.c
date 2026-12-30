#include "StockDeviceHelper-Bridging-Header.h"

#include <dlfcn.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

typedef int (*sd_mremap_fn)(void *, size_t, uint32_t, uint32_t, uint32_t);

static sd_mremap_fn resolved_mremap;
static int attempted_resolution;

/*
 * `mremap_encrypted` is the documented BSD syscall used by FairPlay's protected
 * memory mappings. Prefer a dyld export when present, otherwise issue the
 * arm64 syscall directly. cryptid 2 selects FairPlay's non-executable model
 * mapping path, so a read-only mapping is sufficient.
 */
long sd_mremap_encrypted(void *addr, size_t len, uint32_t cryptid, uint32_t cputype, uint32_t cpusubtype) {
    if (!attempted_resolution) {
        attempted_resolution = 1;
        resolved_mremap = (sd_mremap_fn)dlsym(RTLD_DEFAULT, "mremap_encrypted");
    }
    if (resolved_mremap != NULL) {
        return resolved_mremap(addr, len, cryptid, cputype, cpusubtype);
    }
#if defined(__arm64__)
    register uint64_t x0 __asm__("x0") = (uint64_t)(uintptr_t)addr;
    register uint64_t x1 __asm__("x1") = (uint64_t)len;
    register uint64_t x2 __asm__("x2") = cryptid;
    register uint64_t x3 __asm__("x3") = cputype;
    register uint64_t x4 __asm__("x4") = cpusubtype;
    register uint64_t x16 __asm__("x16") = 489; /* SYS_mremap_encrypted */
    uint64_t failed = 0;
    __asm__ volatile("svc #0x80\n\tcset %[f], cs"
                     : "+r"(x0), "+r"(x1), [f] "=r"(failed)
                     : "r"(x2), "r"(x3), "r"(x4), "r"(x16)
                     : "memory", "cc");
    if (failed) {
        errno = (int)x0;
        return -1;
    }
    return (long)x0;
#else
    errno = ENOTSUP;
    return -1;
#endif
}
