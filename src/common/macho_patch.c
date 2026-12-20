#include "macho_patch.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Portable Mach-O constants & structs (no Darwin-only headers required) */
#define MH_MAGIC_64               0xfeedfacfu
#define FAT_MAGIC                 0xcafebabeu
#define FAT_CIGAM                 0xbebafecau

#define CPU_TYPE_ARM64            0x0100000cu
#define CPU_SUBTYPE_ARM64_ALL     0x00000000u
#define CPU_SUBTYPE_MASK          0x00ffffffu

#define LC_REQ_DYLD               0x80000000u
#define LC_LOAD_DYLIB             0x0000000cu
#define LC_LOAD_WEAK_DYLIB        (0x18u | LC_REQ_DYLD)
#define LC_REEXPORT_DYLIB         (0x1fu | LC_REQ_DYLD)
#define LC_CODE_SIGNATURE         0x0000001du
#define LC_VERSION_MIN_MACOSX     0x00000024u
#define LC_VERSION_MIN_IPHONEOS   0x00000025u
#define LC_BUILD_VERSION          0x00000032u

#define PLATFORM_MACOS            1u
#define PLATFORM_IOS              2u
#define PLATFORM_MACCATALYST      6u

typedef struct {
    uint32_t magic;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
} mb_mach_header_64_t;

typedef struct {
    uint32_t magic;
    uint32_t nfat_arch;
} mb_fat_header_t;

typedef struct {
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t offset;
    uint32_t size;
    uint32_t align;
} mb_fat_arch_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
} mb_load_command_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t platform;
    uint32_t minos;
    uint32_t sdk;
    uint32_t ntools;
} mb_build_version_cmd_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t version;
    uint32_t sdk;
} mb_version_min_cmd_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t name_offset;
    uint32_t timestamp;
    uint32_t current_version;
    uint32_t compatibility_version;
} mb_dylib_cmd_t;

typedef struct {
    uint32_t cmd;
    uint32_t cmdsize;
    uint32_t dataoff;
    uint32_t datasize;
} mb_linkedit_data_cmd_t;

static uint32_t bswap32(uint32_t x) {
    return ((x & 0x000000ffu) << 24) |
           ((x & 0x0000ff00u) << 8)  |
           ((x & 0x00ff0000u) >> 8)  |
           ((x & 0xff000000u) >> 24);
}

/* ---------------- Compact zero-dependency SHA-256 ---------------- */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx_t;

static const uint32_t kSha256K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; i++) {
        m[i] = ((uint32_t)data[i * 4] << 24) |
               ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) |
               ((uint32_t)data[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kSha256K[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    ctx->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0x00;

    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    for (int j = 7; j >= 0; j--) {
        ctx->data[56 + (7 - j)] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xffu);
    }
    sha256_transform(ctx, ctx->data);

    for (int j = 0; j < 8; j++) {
        hash[j * 4 + 0] = (uint8_t)((ctx->state[j] >> 24) & 0xffu);
        hash[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xffu);
        hash[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xffu);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xffu);
    }
}

int macbox_sha256_file(const char *path, char out_hex[65]) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return -1;
    }
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    uint8_t buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        sha256_update(&ctx, buf, n);
    }
    if (ferror(fp)) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    uint8_t digest[32];
    sha256_final(&ctx, digest);
    static const char kHex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2 + 0] = kHex[(digest[i] >> 4) & 0x0f];
        out_hex[i * 2 + 1] = kHex[digest[i] & 0x0f];
    }
    out_hex[64] = '\0';
    return 0;
}

/* ---------------- Mach-O Inspection & Patching ---------------- */

static bool should_redirect_to_shim(const char *dylib_path) {
    static const char *const kMacOnlyFrameworks[] = {
        "/System/Library/Frameworks/CoreServices.framework/",
        "/System/Library/Frameworks/ApplicationServices.framework/",
        "/System/Library/Frameworks/Carbon.framework/",
        "/System/Library/Frameworks/AppKit.framework/",
        "/System/Library/Frameworks/OpenDirectory.framework/",
        "/System/Library/Frameworks/Cocoa.framework/",
        NULL
    };
    for (size_t i = 0; kMacOnlyFrameworks[i] != NULL; i++) {
        size_t len = strlen(kMacOnlyFrameworks[i]);
        if (strncmp(dylib_path, kMacOnlyFrameworks[i], len) == 0) {
            return true;
        }
    }
    return false;
}

static bool find_arm64_slice(
    const uint8_t *buf,
    size_t file_size,
    size_t *slice_off,
    size_t *slice_size,
    bool *was_fat
) {
    if (file_size < sizeof(mb_mach_header_64_t)) {
        return false;
    }
    uint32_t magic;
    memcpy(&magic, buf, sizeof(magic));

    if (magic == MH_MAGIC_64) {
        mb_mach_header_64_t hdr;
        memcpy(&hdr, buf, sizeof(hdr));
        if (hdr.cputype != CPU_TYPE_ARM64) {
            return false;
        }
        *slice_off = 0;
        *slice_size = file_size;
        *was_fat = false;
        return true;
    }

    if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        bool swap = (magic == FAT_CIGAM);
        mb_fat_header_t fhdr;
        memcpy(&fhdr, buf, sizeof(fhdr));
        uint32_t nfat = swap ? bswap32(fhdr.nfat_arch) : fhdr.nfat_arch;
        if (nfat == 0 || nfat > 32) {
            return false;
        }
        if (sizeof(mb_fat_header_t) + (size_t)nfat * sizeof(mb_fat_arch_t) > file_size) {
            return false;
        }

        bool found = false;
        size_t best_off = 0, best_size = 0;
        uint32_t best_subtype = 0xffffffffu;

        for (uint32_t i = 0; i < nfat; i++) {
            mb_fat_arch_t arch;
            memcpy(&arch, buf + sizeof(mb_fat_header_t) + i * sizeof(mb_fat_arch_t), sizeof(arch));
            uint32_t cputype = swap ? bswap32(arch.cputype) : arch.cputype;
            uint32_t subtype = (swap ? bswap32(arch.cpusubtype) : arch.cpusubtype) & CPU_SUBTYPE_MASK;
            uint32_t off = swap ? bswap32(arch.offset) : arch.offset;
            uint32_t sz = swap ? bswap32(arch.size) : arch.size;

            if (cputype == CPU_TYPE_ARM64 && (size_t)off + (size_t)sz <= file_size) {
                /* Prefer standard arm64 (subtype 0) over arm64e on A12 */
                if (!found || subtype == CPU_SUBTYPE_ARM64_ALL || best_subtype != CPU_SUBTYPE_ARM64_ALL) {
                    found = true;
                    best_off = off;
                    best_size = sz;
                    best_subtype = subtype;
                    if (subtype == CPU_SUBTYPE_ARM64_ALL) {
                        break;
                    }
                }
            }
        }
        if (found) {
            *slice_off = best_off;
            *slice_size = best_size;
            *was_fat = true;
            return true;
        }
    }
    return false;
}

bool macbox_is_macos_macho(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return false;
    }
    uint8_t head[8192];
    size_t n = fread(head, 1, sizeof(head), fp);
    if (n < sizeof(mb_mach_header_64_t)) {
        fclose(fp);
        return false;
    }

    uint32_t magic;
    memcpy(&magic, head, sizeof(magic));
    size_t slice_off = 0;

    if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        bool swap = (magic == FAT_CIGAM);
        mb_fat_header_t fhdr;
        memcpy(&fhdr, head, sizeof(fhdr));
        uint32_t nfat = swap ? bswap32(fhdr.nfat_arch) : fhdr.nfat_arch;
        if (nfat == 0 || nfat > 32 ||
            sizeof(mb_fat_header_t) + nfat * sizeof(mb_fat_arch_t) > n) {
            fclose(fp);
            return false;
        }
        bool found = false;
        for (uint32_t i = 0; i < nfat; i++) {
            mb_fat_arch_t arch;
            memcpy(&arch, head + sizeof(mb_fat_header_t) + i * sizeof(mb_fat_arch_t), sizeof(arch));
            uint32_t cputype = swap ? bswap32(arch.cputype) : arch.cputype;
            uint32_t off = swap ? bswap32(arch.offset) : arch.offset;
            if (cputype == CPU_TYPE_ARM64) {
                slice_off = off;
                found = true;
                break;
            }
        }
        if (!found) {
            fclose(fp);
            return false;
        }
        if (fseek(fp, (long)slice_off, SEEK_SET) != 0) {
            fclose(fp);
            return false;
        }
        n = fread(head, 1, sizeof(head), fp);
    }
    fclose(fp);

    if (n < sizeof(mb_mach_header_64_t)) {
        return false;
    }
    mb_mach_header_64_t hdr;
    memcpy(&hdr, head, sizeof(hdr));
    if (hdr.magic != MH_MAGIC_64 || hdr.cputype != CPU_TYPE_ARM64) {
        return false;
    }

    size_t pos = sizeof(mb_mach_header_64_t);
    size_t limit = pos + hdr.sizeofcmds;
    if (limit > n) {
        limit = n;
    }
    for (uint32_t i = 0; i < hdr.ncmds && pos + sizeof(mb_load_command_t) <= limit; i++) {
        mb_load_command_t lc;
        memcpy(&lc, head + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(mb_load_command_t) || pos + lc.cmdsize > limit) {
            break;
        }
        if (lc.cmd == LC_BUILD_VERSION && lc.cmdsize >= sizeof(mb_build_version_cmd_t)) {
            mb_build_version_cmd_t bv;
            memcpy(&bv, head + pos, sizeof(bv));
            return (bv.platform == PLATFORM_MACOS || bv.platform == PLATFORM_MACCATALYST);
        }
        if (lc.cmd == LC_VERSION_MIN_MACOSX) {
            return true;
        }
        pos += lc.cmdsize;
    }
    return false;
}

macho_patch_status_t macbox_patch_macho_file(
    const char *src_path,
    const char *dst_path,
    const macho_patch_opts_t *opts,
    macho_patch_report_t *report
) {
    if (!src_path || !dst_path || !opts) {
        return MACHO_PATCH_ERR_IO;
    }
    if (report) {
        memset(report, 0, sizeof(*report));
    }

    FILE *fp = fopen(src_path, "rb");
    if (!fp) {
        return MACHO_PATCH_ERR_IO;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return MACHO_PATCH_ERR_IO;
    }
    long fsize_long = ftell(fp);
    if (fsize_long < (long)sizeof(mb_mach_header_64_t)) {
        fclose(fp);
        return MACHO_PATCH_NOT_MACHO;
    }
    size_t file_size = (size_t)fsize_long;
    rewind(fp);

    uint8_t *raw = (uint8_t *)malloc(file_size);
    if (!raw) {
        fclose(fp);
        return MACHO_PATCH_ERR_NOMEM;
    }
    if (fread(raw, 1, file_size, fp) != file_size) {
        free(raw);
        fclose(fp);
        return MACHO_PATCH_ERR_IO;
    }
    fclose(fp);

    size_t slice_off = 0, slice_size = 0;
    bool was_fat = false;
    if (!find_arm64_slice(raw, file_size, &slice_off, &slice_size, &was_fat)) {
        free(raw);
        return MACHO_PATCH_ERR_NO_ARM64;
    }

    uint8_t *img = raw + slice_off;
    mb_mach_header_64_t hdr;
    memcpy(&hdr, img, sizeof(hdr));
    if (hdr.magic != MH_MAGIC_64 || hdr.cputype != CPU_TYPE_ARM64) {
        free(raw);
        return MACHO_PATCH_ERR_CORRUPT;
    }

    size_t cmds_start = sizeof(mb_mach_header_64_t);
    size_t cmds_end = cmds_start + hdr.sizeofcmds;
    if (cmds_end > slice_size) {
        free(raw);
        return MACHO_PATCH_ERR_CORRUPT;
    }

    bool patched_platform = false;
    bool already_ios = false;
    bool stripped_sig = false;
    uint32_t redirected_dylibs = 0;
    uint32_t orig_platform = 0;

    size_t sig_cmd_pos = 0;
    uint32_t sig_cmd_size = 0;
    uint32_t sig_data_off = 0;
    uint32_t sig_data_size = 0;

    size_t pos = cmds_start;
    for (uint32_t i = 0; i < hdr.ncmds; i++) {
        if (pos + sizeof(mb_load_command_t) > cmds_end) {
            free(raw);
            return MACHO_PATCH_ERR_CORRUPT;
        }
        mb_load_command_t lc;
        memcpy(&lc, img + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(mb_load_command_t) || pos + lc.cmdsize > cmds_end) {
            free(raw);
            return MACHO_PATCH_ERR_CORRUPT;
        }

        if (lc.cmd == LC_BUILD_VERSION && lc.cmdsize >= sizeof(mb_build_version_cmd_t)) {
            mb_build_version_cmd_t bv;
            memcpy(&bv, img + pos, sizeof(bv));
            orig_platform = bv.platform;
            if (bv.platform == PLATFORM_IOS) {
                already_ios = true;
            } else if (bv.platform == PLATFORM_MACOS || bv.platform == PLATFORM_MACCATALYST) {
                bv.platform = PLATFORM_IOS;
                if (opts->ios_minos) bv.minos = opts->ios_minos;
                if (opts->ios_sdk) bv.sdk = opts->ios_sdk;
                memcpy(img + pos, &bv, sizeof(bv));
                patched_platform = true;
            }
        } else if (lc.cmd == LC_VERSION_MIN_MACOSX && lc.cmdsize >= sizeof(mb_version_min_cmd_t)) {
            mb_version_min_cmd_t vm;
            memcpy(&vm, img + pos, sizeof(vm));
            orig_platform = PLATFORM_MACOS;
            vm.cmd = LC_VERSION_MIN_IPHONEOS;
            if (opts->ios_minos) vm.version = opts->ios_minos;
            if (opts->ios_sdk) vm.sdk = opts->ios_sdk;
            memcpy(img + pos, &vm, sizeof(vm));
            patched_platform = true;
        } else if (lc.cmd == LC_LOAD_DYLIB ||
                   lc.cmd == LC_LOAD_WEAK_DYLIB ||
                   lc.cmd == LC_REEXPORT_DYLIB) {
            if (lc.cmdsize >= sizeof(mb_dylib_cmd_t) && opts->shim_dylib && opts->shim_dylib[0] != '\0') {
                mb_dylib_cmd_t dc;
                memcpy(&dc, img + pos, sizeof(dc));
                if (dc.name_offset < lc.cmdsize) {
                    char *name_ptr = (char *)(img + pos + dc.name_offset);
                    size_t max_name_space = lc.cmdsize - dc.name_offset;
                    if (memchr(name_ptr, '\0', max_name_space) != NULL &&
                        should_redirect_to_shim(name_ptr)) {
                        size_t shim_len = strlen(opts->shim_dylib) + 1;
                        if (shim_len <= max_name_space) {
                            memset(name_ptr, 0, max_name_space);
                            memcpy(name_ptr, opts->shim_dylib, shim_len);
                            redirected_dylibs++;
                        }
                    }
                }
            }
        } else if (lc.cmd == LC_CODE_SIGNATURE && lc.cmdsize >= sizeof(mb_linkedit_data_cmd_t)) {
            mb_linkedit_data_cmd_t sig;
            memcpy(&sig, img + pos, sizeof(sig));
            sig_cmd_pos = pos;
            sig_cmd_size = lc.cmdsize;
            sig_data_off = sig.dataoff;
            sig_data_size = sig.datasize;
        }

        pos += lc.cmdsize;
    }

    if (opts->strip_code_sig && sig_cmd_size > 0) {
        size_t tail_start = sig_cmd_pos + sig_cmd_size;
        size_t tail_len = cmds_end - tail_start;
        if (tail_len > 0) {
            memmove(img + sig_cmd_pos, img + tail_start, tail_len);
        }
        memset(img + cmds_end - sig_cmd_size, 0, sig_cmd_size);
        hdr.ncmds -= 1;
        hdr.sizeofcmds -= sig_cmd_size;
        memcpy(img, &hdr, sizeof(hdr));
        if ((size_t)sig_data_off + (size_t)sig_data_size == slice_size && sig_data_off < slice_size) {
            slice_size = sig_data_off;
        }
        stripped_sig = true;
    }

    if (report) {
        report->was_fat = was_fat;
        report->patched_platform = patched_platform;
        report->stripped_signature = stripped_sig;
        report->redirected_dylibs = redirected_dylibs;
        report->orig_platform = orig_platform;
    }

    if (!patched_platform && already_ios && !was_fat) {
        free(raw);
        return MACHO_PATCH_ALREADY_IOS;
    }

    FILE *out = fopen(dst_path, "wb");
    if (!out) {
        free(raw);
        return MACHO_PATCH_ERR_IO;
    }
    if (fwrite(img, 1, slice_size, out) != slice_size) {
        fclose(out);
        free(raw);
        return MACHO_PATCH_ERR_IO;
    }
    fclose(out);
    free(raw);
    return MACHO_PATCH_OK;
}
