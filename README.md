# MacBox

**Native ARM64 macOS Userland Container Runtime for Jailbroken iOS (A12+ / XNU)**

MacBox 采用 **A+B 混合架构**：复用宿主 iOS 的原生 XNU 内核与 `dyld`（零虚拟化、零硬件 EL2 依赖、完整保留 ObjC/Swift/C++ 异常与 `dyld_shared_cache` 内存共享），同时通过按需 Mach-O 转换缓存与注入式运行时（`libmacshim.dylib`）实现类似容器的 macOS ARM64 用户态执行环境。

## 核心架构（Phase 1 MVP）

1. **按需透明转换缓存 (`src/common/macho_patch.c`)**
   - 自动识别 Thin ARM64 / Universal Fat Mach-O（在 A12 上优先提取标准 `arm64` 切片以避开 `arm64e` PAC ABI 差异）。
   - 将 `LC_BUILD_VERSION` 的 `PLATFORM_MACOS`（及旧版 `LC_VERSION_MIN_MACOSX`）改写为 `PLATFORM_IOS`。
   - 将 iOS 缺失的 macOS 专属框架依赖（如 `CoreServices` / `AppKit` / `Carbon` 等）原地重定向至 `libmacshim.dylib`。
   - 剥离原 `LC_CODE_SIGNATURE` 并使用 SHA-256 内容寻址缓存，配合 `ldid -S` 自动重签。
2. **注入式容器运行时 (`src/shim/libmacshim.c`)**
   - 通过 `DYLD_INSERT_LIBRARIES` 随进程树传播。
   - **RootFS 路径虚拟化 (`src/common/path_map.c`)**：使用 `DYLD_INTERPOSE` 拦截 `open`/`openat`/`stat`/`lstat`/`access`/`chdir`/`opendir`，将 `/opt/homebrew`、`/usr/local`、`/Library`、`/etc`、`/Users` 等路径映射到容器 RootFS，同时直通 `/System/Library`、`/usr/lib`、`/dev`、`/tmp`。
   - **子进程无缝接管**：拦截 `posix_spawn` / `execve` / `dlopen`，对运行时拉起的新 macOS 二进制自动触发按需转换并落盘缓存。
3. **A12 指令集 `SIGILL` 兜底 (`src/shim/a12_sigill.c`)**
   - 面向 A12（ARMv8.3-A）硬件，捕获 M1+ 编译产物中常见的 ARMv8.5-A 指令（`SB`、`BTI`、`FRINT32Z`/`FRINT32X`/`FRINT64Z`/`FRINT64X`）并在用户态无损模拟执行，不破坏代码段与 `__unwind_info`。
4. **CLI 启动器 (`src/cli/macbox.c`)**
   - 越狱环境下自动尝试通过 `memorystatus_control` 放宽 Jetsam 内存上限（适配 4GB RAM A12 设备）。

## 目录结构

```text
MacBox/
├── .github/workflows/build-ios.yml  # macos-15 自动交叉编译 + 打包 rootless .deb
├── include/                         # 公共头文件 (macbox_config.h, macho_patch.h, path_map.h)
├── src/
│   ├── common/                      # 跨平台 Mach-O 转换器与路径虚拟化核心
│   ├── shim/                        # libmacshim.dylib + A12 SIGILL 指令模拟
│   └── cli/                         # macbox 启动器
├── scripts/package-rootless-deb.sh  # 打包 /var/jb rootless .deb
└── tests/test_core.c                # 宿主机核心单元测试
```

## 构建与安装

### 方式一：GitHub Actions 自动构建（推荐）
推送到 GitHub 后，`.github/workflows/build-ios.yml` 会在 `macos-15` 上自动运行单元测试、交叉编译 iOS ARM64 产物，并输出 `com.macbox.runtime_0.1.0_iphoneos-arm64.deb` 与 `MacBox-ios-arm64.tar.gz`。

### 方式二：macOS 本地构建
```bash
make test
make ios IOS_MIN_VER=15.0
make deb
```

### 越狱 iPhone 安装与运行（Rootless `/var/jb`）
```bash
# 安装 .deb（需已安装 ldid）
dpkg -i com.macbox.runtime_0.1.0_iphoneos-arm64.deb

# 将 macOS ARM64 工具/Homebrew 目录放入容器 RootFS，例如：
# /var/jb/var/macbox/rootfs/opt/homebrew/bin/jq

# 首次运行会自动转换、重签并缓存，后续命中缓存秒开
macbox --verbose /opt/homebrew/bin/jq --version
```

## 路线图
- **Phase 1（当前）**：CLI / Homebrew 工具链按需转换 + RootFS 路径虚拟化 + A12 `SIGILL` 兜底 + Jetsam 放宽。
- **Phase 2（规划）**：支持 Go 等内联 `svc #0` 跳板重写、`libmacshim` 常见 macOS 缺失符号扩展，以及 X11/Wayland → Metal 桌面渲染前端。
