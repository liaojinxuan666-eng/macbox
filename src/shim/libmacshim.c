#include "macbox_config.h"
#include "macho_patch.h"
#include "path_map.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern void macbox_a12_sigill_install(void);

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { \
        const void *replacement; \
        const void *replacee; \
    } _interpose_##_replacee \
    __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_replacement, \
        (const void *)(unsigned long)&_replacee \
    }

static char g_rootfs[1024];
static char g_cache[1024];
static char g_shim_path[1024];
static char g_ldid_path[1024];
static bool g_verbose = false;
static __thread int g_reentry_guard = 0;

static void shim_log(const char *fmt, ...) {
    if (!g_verbose) return;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[libmacshim] ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

static void ensure_dir_exists(const char *dir) {
    struct stat st;
    if (stat(dir, &st) == 0) return;
    mkdir(dir, 0755);
}

static int run_ldid_sign(const char *binary_path) {
    if (g_ldid_path[0] == '\0' || access(g_ldid_path, X_OK) != 0) {
        return -1;
    }
    pid_t pid = 0;
    char *argv[] = { g_ldid_path, "-S", (char *)binary_path, NULL };
    int rc = posix_spawn(&pid, g_ldid_path, NULL, NULL, argv, NULL);
    if (rc != 0) {
        return -1;
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static bool prepare_cached_macho(const char *host_path, char *out_path, size_t out_size) {
    if (!host_path || g_cache[0] == '\0') {
        return false;
    }
    if (!macbox_is_macos_macho(host_path)) {
        return false;
    }

    char sha[65];
    if (macbox_sha256_file(host_path, sha) != 0) {
        return false;
    }

    ensure_dir_exists(g_cache);
    snprintf(out_path, out_size, "%s/%s", g_cache, sha);

    struct stat st;
    if (stat(out_path, &st) == 0 && st.st_size > 0) {
        shim_log("cache hit: %s -> %s", host_path, out_path);
        return true;
    }

    char tmp_path[1200];
    snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp_%s_%d", g_cache, sha, (int)getpid());

    macho_patch_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.rootfs_dir = g_rootfs;
    opts.shim_dylib = g_shim_path;
    opts.ios_minos = MACBOX_IOS_MINOS_PACKED;
    opts.ios_sdk = MACBOX_IOS_SDK_PACKED;
    opts.strip_code_sig = true;
    opts.verbose = g_verbose;

    macho_patch_report_t report;
    macho_patch_status_t status = macbox_patch_macho_file(host_path, tmp_path, &opts, &report);
    if (status != MACHO_PATCH_OK) {
        unlink(tmp_path);
        return false;
    }

    chmod(tmp_path, 0755);
    run_ldid_sign(tmp_path);

    if (rename(tmp_path, out_path) != 0) {
        unlink(tmp_path);
        return false;
    }

    shim_log("converted: %s -> %s (fat=%d, redir=%u)",
             host_path, out_path, report.was_fat, report.redirected_dylibs);
    return true;
}

static const char *resolve_path(const char *path, char *buf, size_t bufsz) {
    if (!path || g_reentry_guard > 0 || g_rootfs[0] == '\0') {
        return path;
    }
    if (macbox_map_path(g_rootfs, g_cache, path, buf, bufsz)) {
        return buf;
    }
    return path;
}

static int mb_open(const char *path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    char mapped[2048];
    const char *target = resolve_path(path, mapped, sizeof(mapped));
    return (oflag & O_CREAT) ? open(target, oflag, mode) : open(target, oflag);
}

static int mb_openat(int fd, const char *path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    char mapped[2048];
    const char *target = resolve_path(path, mapped, sizeof(mapped));
    return (oflag & O_CREAT) ? openat(fd, target, oflag, mode) : openat(fd, target, oflag);
}

static int mb_stat(const char *path, struct stat *buf) {
    char mapped[2048];
    return stat(resolve_path(path, mapped, sizeof(mapped)), buf);
}

static int mb_lstat(const char *path, struct stat *buf) {
    char mapped[2048];
    return lstat(resolve_path(path, mapped, sizeof(mapped)), buf);
}

static int mb_access(const char *path, int mode) {
    char mapped[2048];
    return access(resolve_path(path, mapped, sizeof(mapped)), mode);
}

static int mb_chdir(const char *path) {
    char mapped[2048];
    return chdir(resolve_path(path, mapped, sizeof(mapped)));
}

static DIR *mb_opendir(const char *path) {
    char mapped[2048];
    return opendir(resolve_path(path, mapped, sizeof(mapped)));
}

static void *mb_dlopen(const char *path, int mode) {
    if (!path || g_reentry_guard > 0) {
        return dlopen(path, mode);
    }
    g_reentry_guard++;
    char mapped[2048];
    const char *host_path = resolve_path(path, mapped, sizeof(mapped));
    char cached[1200];
    if (prepare_cached_macho(host_path, cached, sizeof(cached))) {
        host_path = cached;
    }
    void *handle = dlopen(host_path, mode);
    g_reentry_guard--;
    return handle;
}

static int mb_posix_spawn(
    pid_t *pid,
    const char *path,
    const posix_spawn_file_actions_t *file_actions,
    const posix_spawnattr_t *attrp,
    char *const argv[],
    char *const envp[]
) {
    if (!path || g_reentry_guard > 0) {
        return posix_spawn(pid, path, file_actions, attrp, argv, envp);
    }
    g_reentry_guard++;
    char mapped[2048];
    const char *host_path = resolve_path(path, mapped, sizeof(mapped));
    char cached[1200];
    if (prepare_cached_macho(host_path, cached, sizeof(cached))) {
        host_path = cached;
    }
    int rc = posix_spawn(pid, host_path, file_actions, attrp, argv, envp);
    g_reentry_guard--;
    return rc;
}

static int mb_execve(const char *path, char *const argv[], char *const envp[]) {
    if (!path || g_reentry_guard > 0) {
        return execve(path, argv, envp);
    }
    g_reentry_guard++;
    char mapped[2048];
    const char *host_path = resolve_path(path, mapped, sizeof(mapped));
    char cached[1200];
    if (prepare_cached_macho(host_path, cached, sizeof(cached))) {
        host_path = cached;
    }
    g_reentry_guard--;
    return execve(host_path, argv, envp);
}

#if defined(__APPLE__)
DYLD_INTERPOSE(mb_open, open);
DYLD_INTERPOSE(mb_openat, openat);
DYLD_INTERPOSE(mb_stat, stat);
DYLD_INTERPOSE(mb_lstat, lstat);
DYLD_INTERPOSE(mb_access, access);
DYLD_INTERPOSE(mb_chdir, chdir);
DYLD_INTERPOSE(mb_opendir, opendir);
DYLD_INTERPOSE(mb_dlopen, dlopen);
DYLD_INTERPOSE(mb_posix_spawn, posix_spawn);
DYLD_INTERPOSE(mb_execve, execve);
#endif

__attribute__((visibility("default")))
const char *macbox_shim_version(void) {
    return MACBOX_VERSION;
}

__attribute__((constructor))
static void macbox_shim_init(void) {
    const char *r = getenv(MACBOX_ENV_ROOTFS);
    const char *c = getenv(MACBOX_ENV_CACHE);
    const char *s = getenv(MACBOX_ENV_SHIM);
    const char *l = getenv(MACBOX_ENV_LDID);
    const char *v = getenv(MACBOX_ENV_VERBOSE);

    snprintf(g_rootfs, sizeof(g_rootfs), "%s", r ? r : MACBOX_DEFAULT_ROOTFS_DIR);
    snprintf(g_cache, sizeof(g_cache), "%s", c ? c : MACBOX_DEFAULT_CACHE_DIR);
    snprintf(g_shim_path, sizeof(g_shim_path), "%s", s ? s : MACBOX_DEFAULT_SHIM_PATH);
    snprintf(g_ldid_path, sizeof(g_ldid_path), "%s", l ? l : MACBOX_DEFAULT_LDID_PATH);
    g_verbose = (v && strcmp(v, "1") == 0);

    macbox_a12_sigill_install();
    shim_log("initialized (rootfs=%s, cache=%s)", g_rootfs, g_cache);
}
