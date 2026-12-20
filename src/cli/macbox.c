#include "macbox_config.h"
#include "macho_patch.h"
#include "path_map.h"

#include <errno.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__APPLE__)
extern int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t buffersize);
#define MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT 6u
#endif

static void usage(const char *prog) {
    fprintf(stderr,
        "MacBox %s - Native ARM64 macOS Userland Container for Jailbroken iOS\n"
        "Usage: %s [options] <macos_binary> [args...]\n\n"
        "Options:\n"
        "  --rootfs <dir>     Container macOS rootfs directory (default: %s)\n"
        "  --cache <dir>      Converted Mach-O cache directory (default: %s)\n"
        "  --shim <dylib>     Path to libmacshim.dylib (default: %s)\n"
        "  --ldid <path>      Path to ldid binary (default: %s)\n"
        "  --no-jetsam        Skip raising Jetsam memory limit\n"
        "  --verbose          Enable debug logs in launcher and libmacshim\n"
        "  -h, --help         Show this help\n",
        MACBOX_VERSION, prog,
        MACBOX_DEFAULT_ROOTFS_DIR,
        MACBOX_DEFAULT_CACHE_DIR,
        MACBOX_DEFAULT_SHIM_PATH,
        MACBOX_DEFAULT_LDID_PATH);
}

static int mkdir_p(const char *path) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) return -1;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static void try_raise_jetsam_limit(bool verbose) {
#if defined(__APPLE__)
    int rc = memorystatus_control(MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT, getpid(), 0, NULL, 0);
    if (verbose) {
        fprintf(stderr, "[macbox] memorystatus_control(JETSAM_LIMIT=0) -> %d (errno=%d)\n", rc, errno);
    }
#else
    (void)verbose;
#endif
}

static int sign_with_ldid(const char *ldid_path, const char *target_path, bool verbose) {
    if (!ldid_path || access(ldid_path, X_OK) != 0) {
        if (verbose) {
            fprintf(stderr, "[macbox] ldid not found at %s (skipping sign)\n", ldid_path ? ldid_path : "(null)");
        }
        return -1;
    }
    pid_t pid = 0;
    char *argv[] = { (char *)ldid_path, "-S", (char *)target_path, NULL };
    int rc = posix_spawn(&pid, ldid_path, NULL, NULL, argv, NULL);
    if (rc != 0) return -1;
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *rootfs = getenv(MACBOX_ENV_ROOTFS);
    const char *cache = getenv(MACBOX_ENV_CACHE);
    const char *shim = getenv(MACBOX_ENV_SHIM);
    const char *ldid = getenv(MACBOX_ENV_LDID);
    bool raise_jetsam = true;
    bool verbose = false;

    if (!rootfs) rootfs = MACBOX_DEFAULT_ROOTFS_DIR;
    if (!cache) cache = MACBOX_DEFAULT_CACHE_DIR;
    if (!shim) shim = MACBOX_DEFAULT_SHIM_PATH;
    if (!ldid) ldid = MACBOX_DEFAULT_LDID_PATH;

    int argi = 1;
    while (argi < argc && argv[argi][0] == '-') {
        if (strcmp(argv[argi], "--rootfs") == 0 && argi + 1 < argc) {
            rootfs = argv[++argi];
        } else if (strcmp(argv[argi], "--cache") == 0 && argi + 1 < argc) {
            cache = argv[++argi];
        } else if (strcmp(argv[argi], "--shim") == 0 && argi + 1 < argc) {
            shim = argv[++argi];
        } else if (strcmp(argv[argi], "--ldid") == 0 && argi + 1 < argc) {
            ldid = argv[++argi];
        } else if (strcmp(argv[argi], "--no-jetsam") == 0) {
            raise_jetsam = false;
        } else if (strcmp(argv[argi], "--verbose") == 0) {
            verbose = true;
        } else if (strcmp(argv[argi], "-h") == 0 || strcmp(argv[argi], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if (strcmp(argv[argi], "--") == 0) {
            argi++;
            break;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[argi]);
            usage(argv[0]);
            return 2;
        }
        argi++;
    }

    if (argi >= argc) {
        usage(argv[0]);
        return 2;
    }

    mkdir_p(rootfs);
    mkdir_p(cache);

    if (raise_jetsam) {
        try_raise_jetsam_limit(verbose);
    }

    const char *req_bin = argv[argi];
    char resolved_bin[2048];
    if (!macbox_map_path(rootfs, cache, req_bin, resolved_bin, sizeof(resolved_bin))) {
        snprintf(resolved_bin, sizeof(resolved_bin), "%s", req_bin);
    }

    if (access(resolved_bin, R_OK) != 0) {
        fprintf(stderr, "[macbox] cannot access binary: %s (%s)\n", resolved_bin, strerror(errno));
        return 1;
    }

    const char *exec_target = resolved_bin;
    char cached_path[1200];

    if (macbox_is_macos_macho(resolved_bin)) {
        char sha[65];
        if (macbox_sha256_file(resolved_bin, sha) != 0) {
            fprintf(stderr, "[macbox] failed to hash %s\n", resolved_bin);
            return 1;
        }
        snprintf(cached_path, sizeof(cached_path), "%s/%s", cache, sha);

        struct stat st;
        if (stat(cached_path, &st) != 0 || st.st_size == 0) {
            macho_patch_opts_t opts;
            memset(&opts, 0, sizeof(opts));
            opts.rootfs_dir = rootfs;
            opts.shim_dylib = shim;
            opts.ios_minos = MACBOX_IOS_MINOS_PACKED;
            opts.ios_sdk = MACBOX_IOS_SDK_PACKED;
            opts.strip_code_sig = true;
            opts.verbose = verbose;

            macho_patch_report_t report;
            macho_patch_status_t st_code = macbox_patch_macho_file(resolved_bin, cached_path, &opts, &report);
            if (st_code != MACHO_PATCH_OK) {
                fprintf(stderr, "[macbox] Mach-O conversion failed (code=%d) for %s\n", (int)st_code, resolved_bin);
                return 1;
            }
            chmod(cached_path, 0755);
            sign_with_ldid(ldid, cached_path, verbose);
            if (verbose) {
                fprintf(stderr, "[macbox] converted %s -> %s (fat=%d, redir=%u, stripped_sig=%d)\n",
                        resolved_bin, cached_path, report.was_fat, report.redirected_dylibs, report.stripped_signature);
            }
        } else if (verbose) {
            fprintf(stderr, "[macbox] cache hit: %s\n", cached_path);
        }
        exec_target = cached_path;
    }

    setenv(MACBOX_ENV_ROOTFS, rootfs, 1);
    setenv(MACBOX_ENV_CACHE, cache, 1);
    setenv(MACBOX_ENV_SHIM, shim, 1);
    setenv(MACBOX_ENV_LDID, ldid, 1);
    setenv(MACBOX_ENV_VERBOSE, verbose ? "1" : "0", 1);

    if (access(shim, R_OK) == 0) {
        const char *existing = getenv("DYLD_INSERT_LIBRARIES");
        if (existing && existing[0] != '\0') {
            char merged[2048];
            snprintf(merged, sizeof(merged), "%s:%s", shim, existing);
            setenv("DYLD_INSERT_LIBRARIES", merged, 1);
        } else {
            setenv("DYLD_INSERT_LIBRARIES", shim, 1);
        }
    } else if (verbose) {
        fprintf(stderr, "[macbox] warning: shim dylib not found at %s\n", shim);
    }

    argv[argi] = (char *)exec_target;
    execv(exec_target, &argv[argi]);
    fprintf(stderr, "[macbox] execv(%s) failed: %s\n", exec_target, strerror(errno));
    return 127;
}
