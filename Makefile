# MacBox Makefile - iOS ARM64 (Jailbroken) + Host Unit Tests

IOS_MIN_VER ?= 15.0
BUILD_DIR   ?= build

IOS_SDK     := $(shell xcrun --sdk iphoneos --show-sdk-path 2>/dev/null)
IOS_CC      := xcrun --sdk iphoneos clang
IOS_CFLAGS  := -arch arm64 -isysroot $(IOS_SDK) -miphoneos-version-min=$(IOS_MIN_VER) \
               -std=c11 -O2 -Wall -Wextra -Iinclude

HOST_CC     ?= cc
HOST_CFLAGS := -std=c11 -O2 -Wall -Wextra -Iinclude

COMMON_SRCS := src/common/macho_patch.c src/common/path_map.c
SHIM_SRCS   := src/shim/libmacshim.c src/shim/a12_sigill.c $(COMMON_SRCS)
CLI_SRCS    := src/cli/macbox.c $(COMMON_SRCS)

.PHONY: all ios test clean deb

all: ios

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

ios: $(BUILD_DIR)/macbox $(BUILD_DIR)/libmacshim.dylib

$(BUILD_DIR)/macbox: $(CLI_SRCS) | $(BUILD_DIR)
	$(IOS_CC) $(IOS_CFLAGS) -o $@ $(CLI_SRCS)
	@if command -v ldid >/dev/null 2>&1; then ldid -S $@; fi

$(BUILD_DIR)/libmacshim.dylib: $(SHIM_SRCS) | $(BUILD_DIR)
	$(IOS_CC) $(IOS_CFLAGS) -dynamiclib -install_name /var/jb/usr/lib/libmacshim.dylib \
		-o $@ $(SHIM_SRCS) -lm
	@if command -v ldid >/dev/null 2>&1; then ldid -S $@; fi

test: $(BUILD_DIR)/test_core
	./$(BUILD_DIR)/test_core

$(BUILD_DIR)/test_core: tests/test_core.c $(COMMON_SRCS) | $(BUILD_DIR)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ tests/test_core.c $(COMMON_SRCS)

deb: ios
	bash scripts/package-rootless-deb.sh $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)
