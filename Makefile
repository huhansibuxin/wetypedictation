TARGET = iphone:clang:latest:16.0
ARCHS = arm64 arm64e
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = wetypedictation
wetypedictation_FILES = Tweak.xm
wetypedictation_CFLAGS = -fobjc-arc -w
wetypedictation_LDFLAGS = \
	-framework AVFoundation -framework AudioToolbox \
	-framework CoreAudio -framework Foundation

include $(THEOS_MAKE_PATH)/tweak.mk

# 把自包含的 petdfy-voice helper 一起打包进 deb, 装到布局目录,
# 运行时 tweak 从该路径 posix_spawn。rootless 下 /var/jb 前缀由
# THEOS_PACKAGE_SCHEME=rootless 自动处理为 $THEOS_PACKAGE_INSTALL_PREFIX。
