TARGET = iphone:clang:latest:16.0
ARCHS = arm64 arm64e
# 设备是 roothide 隐根 (NathanLR), rootless 包装不上: 只编 roothide
THEOS_PACKAGE_SCHEME = roothide

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = wetypedictation
wetypedictation_FILES = Tweak.xm
wetypedictation_CFLAGS = -fobjc-arc -w
wetypedictation_LDFLAGS = \
	-framework AVFoundation -framework AudioToolbox \
	-framework CoreAudio -framework Foundation

include $(THEOS_MAKE_PATH)/tweak.mk

# 把自包含的 petdfy-voice helper 一起打包进 deb, 装到布局目录,
# 运行时 tweak 用 jbroot("/Library/Application Support/WetypeDictation/petdfy-voice")
# 解析 roothide 真实路径后 posix_spawn (隐根下硬写 /Library 找不到文件)。
