#ifndef MACBOX_PATH_MAP_H
#define MACBOX_PATH_MAP_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Translate a virtual macOS path into a host iOS path under rootfs_dir.
 *
 * Rules:
 *  - Relative paths or NULL are copied unchanged (returns false).
 *  - Host passthrough prefixes (/dev, /tmp, /private/tmp, /System/Library,
 *    /usr/lib, /var/jb, and rootfs_dir/cache_dir themselves) pass through unchanged.
 *  - Container prefixes (/opt/homebrew, /usr/local, /Library, /Applications,
 *    /Users, /etc, /private/etc, /opt) are rewritten to <rootfs_dir><normalized>.
 *
 * Returns true if the path was rewritten into out_buf, false if unchanged.
 */
bool macbox_map_path(
    const char *rootfs_dir,
    const char *cache_dir,
    const char *in_path,
    char *out_buf,
    size_t out_size
);

/* Normalize lexical '.' and '..' components in an absolute POSIX path. */
bool macbox_normalize_path(const char *in_path, char *out_buf, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* MACBOX_PATH_MAP_H */
