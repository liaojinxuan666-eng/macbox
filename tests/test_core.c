#include "macbox_config.h"
#include "macho_patch.h"
#include "path_map.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Minimal synthetic ARM64 Mach-O builder for unit testing */
typedef struct {
    uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved;
} test_mh64_t;

typedef struct {
    uint32_t cmd, cmdsize, platform, minos, sdk, ntools;
} test_bv_t;

typedef struct {
    uint32_t cmd, cmdsize, name_offset, timestamp, cur_ver, compat_ver;
} test_dylib_t;

typedef struct {
    uint32_t cmd, cmdsize, dataoff, datasize;
} test_sig_t;

static void test_path_mapping(void) {
    char out[512];
    const char *rootfs = "/var/jb/var/macbox/rootfs";
    const char *cache  = "/var/jb/var/cache/macbox";

    /* Container prefixes must be rewritten */
    assert(macbox_map_path(rootfs, cache, "/opt/homebrew/bin/jq", out, sizeof(out)) == true);
    assert(strcmp(out, "/var/jb/var/macbox/rootfs/opt/homebrew/bin/jq") == 0);

    /* Lexical normalization with '..' */
    assert(macbox_map_path(rootfs, cache, "/opt/homebrew/bin/../lib/libonig.dylib", out, sizeof(out)) == true);
    assert(strcmp(out, "/var/jb/var/macbox/rootfs/opt/homebrew/lib/libonig.dylib") == 0);

    /* Host passthrough directories must stay untouched */
    assert(macbox_map_path(rootfs, cache, "/System/Library/Frameworks/Foundation.framework/Foundation", out, sizeof(out)) == false);
    assert(strcmp(out, "/System/Library/Frameworks/Foundation.framework/Foundation") == 0);

    assert(macbox_map_path(rootfs, cache, "/dev/null", out, sizeof(out)) == false);
    assert(strcmp(out, "/dev/null") == 0);

    /* Already-mapped paths must not double-prefix */
    assert(macbox_map_path(rootfs, cache, "/var/jb/var/macbox/rootfs/opt/homebrew/bin/jq", out, sizeof(out)) == false);
    assert(strcmp(out, "/var/jb/var/macbox/rootfs/opt/homebrew/bin/jq") == 0);

    printf("[PASS] test_path_mapping\n");
}

static void test_macho_patch_and_sha256(void) {
    const char *src = "/tmp/macbox_test_src.bin";
    const char *dst = "/tmp/macbox_test_dst.bin";

    const char *mac_fw = "/System/Library/Frameworks/CoreServices.framework/CoreServices";
    uint32_t dylib_cmdsize = (uint32_t)(((sizeof(test_dylib_t) + strlen(mac_fw) + 1) + 7u) & ~7u);
    uint32_t total_cmds = (uint32_t)(sizeof(test_bv_t) + dylib_cmdsize + sizeof(test_sig_t));
    uint32_t sig_off = (uint32_t)(sizeof(test_mh64_t) + total_cmds + 64u);
    uint32_t sig_sz  = 32u;
    size_t total_sz  = sig_off + sig_sz;

    uint8_t *buf = (uint8_t *)calloc(1, total_sz);
    assert(buf != NULL);

    test_mh64_t mh = {
        .magic = 0xfeedfacfu,
        .cputype = 0x0100000cu,
        .cpusubtype = 0,
        .filetype = 2,
        .ncmds = 3,
        .sizeofcmds = total_cmds,
        .flags = 0,
        .reserved = 0
    };
    memcpy(buf, &mh, sizeof(mh));

    size_t off = sizeof(mh);
    test_bv_t bv = {
        .cmd = 0x32u,
        .cmdsize = sizeof(test_bv_t),
        .platform = 1u, /* PLATFORM_MACOS */
        .minos = (14u << 16),
        .sdk = (15u << 16),
        .ntools = 0
    };
    memcpy(buf + off, &bv, sizeof(bv));
    off += sizeof(bv);

    test_dylib_t dl = {
        .cmd = 0x0cu,
        .cmdsize = dylib_cmdsize,
        .name_offset = sizeof(test_dylib_t),
        .timestamp = 2,
        .cur_ver = 0x00010000u,
        .compat_ver = 0x00010000u
    };
    memcpy(buf + off, &dl, sizeof(dl));
    memcpy(buf + off + sizeof(dl), mac_fw, strlen(mac_fw) + 1);
    off += dylib_cmdsize;

    test_sig_t sg = {
        .cmd = 0x1du,
        .cmdsize = sizeof(test_sig_t),
        .dataoff = sig_off,
        .datasize = sig_sz
    };
    memcpy(buf + off, &sg, sizeof(sg));

    FILE *fp = fopen(src, "wb");
    assert(fp != NULL);
    assert(fwrite(buf, 1, total_sz, fp) == total_sz);
    fclose(fp);
    free(buf);

    assert(macbox_is_macos_macho(src) == true);

    char sha[65];
    assert(macbox_sha256_file(src, sha) == 0);
    assert(strlen(sha) == 64);

    macho_patch_opts_t opts = {
        .rootfs_dir = "/var/jb/var/macbox/rootfs",
        .shim_dylib = MACBOX_DEFAULT_SHIM_PATH,
        .ios_minos = MACBOX_IOS_MINOS_PACKED,
        .ios_sdk = MACBOX_IOS_SDK_PACKED,
        .strip_code_sig = true,
        .verbose = false
    };
    macho_patch_report_t report;
    assert(macbox_patch_macho_file(src, dst, &opts, &report) == MACHO_PATCH_OK);
    assert(report.patched_platform == true);
    assert(report.stripped_signature == true);
    assert(report.redirected_dylibs == 1);
    assert(macbox_is_macos_macho(dst) == false);

    unlink(src);
    unlink(dst);
    printf("[PASS] test_macho_patch_and_sha256 (sha256=%.16s...)\n", sha);
}

int main(void) {
    test_path_mapping();
    test_macho_patch_and_sha256();
    printf("All MacBox core unit tests passed.\n");
    return 0;
}
