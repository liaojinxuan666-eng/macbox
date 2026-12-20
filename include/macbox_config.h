#ifndef MACBOX_CONFIG_H
#define MACBOX_CONFIG_H

#define MACBOX_VERSION "0.1.0-mvp"

/* Environment variable names propagated across child processes */
#define MACBOX_ENV_ROOTFS   "MACBOX_ROOTFS"
#define MACBOX_ENV_CACHE    "MACBOX_CACHE"
#define MACBOX_ENV_SHIM     "MACBOX_SHIM_PATH"
#define MACBOX_ENV_LDID     "MACBOX_LDID_PATH"
#define MACBOX_ENV_VERBOSE  "MACBOX_VERBOSE"

/* Default paths for rootless jailbreak (/var/jb) */
#define MACBOX_DEFAULT_SHIM_PATH  "/var/jb/usr/lib/libmacshim.dylib"
#define MACBOX_DEFAULT_LDID_PATH  "/var/jb/usr/bin/ldid"
#define MACBOX_DEFAULT_CACHE_DIR  "/var/jb/var/cache/macbox"
#define MACBOX_DEFAULT_ROOTFS_DIR "/var/jb/var/macbox/rootfs"

/* Target iOS version stamped into LC_BUILD_VERSION (15.0.0 / SDK 18.0.0) */
#define MACBOX_IOS_MINOS_PACKED   ((15u << 16) | (0u << 8) | 0u)
#define MACBOX_IOS_SDK_PACKED     ((18u << 16) | (0u << 8) | 0u)

#endif /* MACBOX_CONFIG_H */
