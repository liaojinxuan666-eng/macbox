#include "path_map.h"

#include <stdio.h>
#include <string.h>

static bool has_prefix_dir(const char *path, const char *prefix) {
    if (!path || !prefix || prefix[0] == '\0') {
        return false;
    }
    size_t plen = strlen(prefix);
    while (plen > 1 && prefix[plen - 1] == '/') {
        plen--;
    }
    if (strncmp(path, prefix, plen) != 0) {
        return false;
    }
    return path[plen] == '\0' || path[plen] == '/';
}

bool macbox_normalize_path(const char *in_path, char *out_buf, size_t out_size) {
    if (!in_path || !out_buf || out_size < 2 || in_path[0] != '/') {
        return false;
    }

    const char *segments[256];
    size_t seg_lens[256];
    size_t depth = 0;

    const char *p = in_path;
    while (*p) {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p && *p != '/') {
            p++;
        }
        size_t len = (size_t)(p - start);
        if (len == 1 && start[0] == '.') {
            continue;
        }
        if (len == 2 && start[0] == '.' && start[1] == '.') {
            if (depth > 0) {
                depth--;
            }
            continue;
        }
        if (depth < 256) {
            segments[depth] = start;
            seg_lens[depth] = len;
            depth++;
        } else {
            return false;
        }
    }

    if (depth == 0) {
        out_buf[0] = '/';
        out_buf[1] = '\0';
        return true;
    }

    size_t pos = 0;
    for (size_t i = 0; i < depth; i++) {
        if (pos + 1 + seg_lens[i] + 1 > out_size) {
            return false;
        }
        out_buf[pos++] = '/';
        memcpy(out_buf + pos, segments[i], seg_lens[i]);
        pos += seg_lens[i];
    }
    out_buf[pos] = '\0';
    return true;
}

bool macbox_map_path(
    const char *rootfs_dir,
    const char *cache_dir,
    const char *in_path,
    char *out_buf,
    size_t out_size
) {
    if (!in_path || !out_buf || out_size == 0) {
        return false;
    }

    /* Leave relative paths or unset rootfs untouched. */
    if (!rootfs_dir || rootfs_dir[0] == '\0' || in_path[0] != '/') {
        snprintf(out_buf, out_size, "%s", in_path);
        return false;
    }

    char norm[2048];
    if (!macbox_normalize_path(in_path, norm, sizeof(norm))) {
        snprintf(out_buf, out_size, "%s", in_path);
        return false;
    }

    /* Never double-prefix already mapped paths or cache/host system directories. */
    if (has_prefix_dir(norm, rootfs_dir) ||
        (cache_dir && has_prefix_dir(norm, cache_dir))) {
        snprintf(out_buf, out_size, "%s", norm);
        return false;
    }

    static const char *const kPassthroughPrefixes[] = {
        "/System/Library",
        "/usr/lib",
        "/dev",
        "/tmp",
        "/private/tmp",
        "/var/jb",
        "/var/mobile",
        NULL
    };
    for (size_t i = 0; kPassthroughPrefixes[i] != NULL; i++) {
        if (has_prefix_dir(norm, kPassthroughPrefixes[i])) {
            snprintf(out_buf, out_size, "%s", norm);
            return false;
        }
    }

    static const char *const kContainerPrefixes[] = {
        "/opt/homebrew",
        "/opt",
        "/usr/local",
        "/Library",
        "/Applications",
        "/Users",
        "/private/etc",
        "/etc",
        NULL
    };
    for (size_t i = 0; kContainerPrefixes[i] != NULL; i++) {
        if (has_prefix_dir(norm, kContainerPrefixes[i])) {
            size_t rlen = strlen(rootfs_dir);
            while (rlen > 1 && rootfs_dir[rlen - 1] == '/') {
                rlen--;
            }
            int written = snprintf(out_buf, out_size, "%.*s%s", (int)rlen, rootfs_dir, norm);
            return written > 0 && (size_t)written < out_size;
        }
    }

    snprintf(out_buf, out_size, "%s", norm);
    return false;
}
