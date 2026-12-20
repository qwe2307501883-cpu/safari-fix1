THEOS_PACKAGE_SCHEME = rootless
TARGET := iphone:clang:latest:15.0
ARCHS = arm64 arm64e

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = SafariStaticBlockFix

SafariStaticBlockFix_FILES = Tweak.xm
SafariStaticBlockFix_CFLAGS = -fobjc-arc -O2
SafariStaticBlockFix_CCFLAGS = -std=c++17 -O2 -fno-exceptions
SafariStaticBlockFix_OBJCCFLAGS = -std=c++17 -O2 -fno-exceptions

include $(THEOS_MAKE_PATH)/tweak.mk
