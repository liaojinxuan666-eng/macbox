#ifndef MACBOX_MACHO_PATCH_H
#define MACBOX_MACHO_PATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    MACHO_PATCH_OK = 0,
    MACHO_PATCH_NOT_MACHO = 1,
    MACHO_PATCH_ALREADY_IOS = 2,
    MACHO_PATCH_ERR_IO = -1,
    MACHO_PATCH_ERR_NO_ARM64 = -2,
    MACHO_PATCH_ERR_CORRUPT = -3,
    MACHO_PATCH_ERR_NOMEM = -4
} macho_patch_status_t;

typedef struct {
    const char *rootfs_dir;   /* Container rootfs prefix (optional) */
    const char *shim_dylib;   /* Path to libmacshim.dylib for redirected macOS-only frameworks */
    uint32_t ios_minos;       /* Packed (major<<16 | minor<<8 | patch) */
    uint32_t ios_sdk;         /* Packed (major<<16 | minor<<8 | patch) */
    bool strip_code_sig;      /* Strip LC_CODE_SIGNATURE so ad-hoc/ldid signing succeeds */
    bool verbose;
} macho_patch_opts_t;

typedef struct {
    bool was_fat;
    bool patched_platform;
    bool stripped_signature;
    uint32_t redirected_dylibs;
    uint32_t orig_platform;
} macho_patch_report_t;

/* Compute lowercase hex SHA-256 digest of a file (out_hex must hold >= 65 bytes). */
int macbox_sha256_file(const char *path, char out_hex[65]);

/* Quick check: returns true if path is a Mach-O or Fat Mach-O targeting macOS. */
bool macbox_is_macos_macho(const char *path);

/*
 * Convert an ARM64 (or Universal) macOS Mach-O at src_path into an iOS-loadable
 * ARM64 Mach-O at dst_path. Safe to run on both iOS and Linux/macOS hosts.
 */
macho_patch_status_t macbox_patch_macho_file(
    const char *src_path,
    const char *dst_path,
    const macho_patch_opts_t *opts,
    macho_patch_report_t *report
);

#ifdef __cplusplus
}
#endif

#endif /* MACBOX_MACHO_PATCH_H */
