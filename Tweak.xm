// WeTypeDictation — 劫持系统听写键, 用微信输入法私有云 ASR 识别并回填输入框
//
// 原理:
//   点键盘麦克风 -> UIDictationController start 系列 -> 我们接管(不调 %orig)
//   -> AVAudioEngine 采 16k mono PCM -> 通过 socketpair 喂给自包含 helper
//   -> helper 内嵌 OpenSSL+Opus, 直连 wetype.weixin.qq.com 完成云 ASR
//   -> 结果 JSON 帧回传 -> insertText: 注入当前 first responder
//
// 帧协议 (静态逆向 com.rein.petdfyvoice 1.2.1 petdfy-voice + PetDFY.dylib 得出):
//   [4字节大端长度 = payload长度+1][1字节类型][payload]
//   类型 1 = 命令帧(JSON), 如 {"model":"iPhone","traditional":false}
//   类型 2 = PCM 音频块
//   类型 3 = finish (结束录音)
//   类型 4 = 第二条命令帧 (asset 场景, 本 tweak 未用)
//   结果帧 = JSON: {type:"ready"|"final"|"partial"|"error", final/partial:"文字", ...}
//
// 全局注入 (空 plist), 任意 App 点系统麦克风即生效。

#import <UIKit/UIKit.h>
#import <AVFoundation/AVFoundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <spawn.h>
#include <signal.h>
#include <errno.h>
#include <string.h>
#include <stdarg.h>
#include <arpa/inet.h>
#include <sys/stat.h>
// roothide 隐根: /Library/... 只是逻辑路径, 必须用 jbroot() 换成真实路径
#import <roothide.h>

extern char **environ;

#ifndef MIN
#define MIN(a,b) (((a)<(b))?(a):(b))
#endif

// ---------- 配置 ----------
static const double  kAutoStopSeconds = 60.0;   // 安全自动停止, 防止卡在录音

// 全局日志: 写进目标进程自有目录优先, 兜底 /var/mobile, 再兜底 App Documents
// roothide 下 /var/mobile 也需经 jbroot() 映射到可见路径
static NSString *WTGlobalLogPath(void) {
    static NSString *p = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *real = jbroot("/var/mobile/wetypedictation.log");
        p = real ? [NSString stringWithUTF8String:real] : @"/var/mobile/wetypedictation.log";
    });
    return p;
}

// ---------- 状态 ----------
static BOOL        gRecording    = NO;
static AVAudioEngine      *gEngine     = nil;
static AVAudioConverter   *gConverter  = nil;
static NSMutableData      *gPCM        = nil;   // float32 16k mono (累积, 停止后一次喂入)
static dispatch_queue_t    gWorkerQueue = NULL;

static int         gChildPid    = -1;
static int         gWriteFd     = -1;   // 我们 -> helper (socketpair[0])
static int         gReadFd      = -1;   // helper -> 我们 (socketpair[1] 在子进程, 父用另一端)
static NSFileHandle *gReadHandle = nil;
static BOOL        gHelperReady = NO;
static NSMutableString *gPartial = nil;
// 一次听写流程只接管一次: UIKit 会连发 setupForDictationStart + startDictationWithContinuation:
static BOOL        gStartClaimed = NO;

// ---------- 前向声明 ----------
static void WTLog(NSString *fmt, ...);
static BOOL TakeoverStart(NSString *from);
static BOOL TakeoverStop(NSString *from, BOOL transcribe);
static void StartRecording(void);
static void StopRecordingAndTranscribe(BOOL transcribe);
static void InjectText(NSString *text);
static BOOL SpawnHelper(void);
static void KillHelper(void);
static void SendFrame(uint8_t type, NSData *payload);
static void HandleInboundData(NSData *chunk);

// ---------- 日志 ----------
static void WTLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSString *line = [NSString stringWithFormat:@"%@ %@\n", [NSDate date], msg];

    NSData *lineData = [line dataUsingEncoding:NSUTF8StringEncoding];
    // 1) 首选: 目标 App 自己的沙盒 Documents (沙盒进程唯一确定可写的位置, 见铁律 0-G)
    BOOL wrote = NO;
    @try {
        NSString *home = NSHomeDirectory();
        if (home.length) {
            NSString *p = [home stringByAppendingPathComponent:@"Documents/wetypedictation.log"];
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:p];
            if (fh) { [fh seekToEndOfFile]; [fh writeData:lineData]; wrote = YES; }
            else if ([line writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil]) { wrote = YES; }
        }
    } @catch (id e) {}
    // 2) 兜底: roothide jbroot 映射后的 /var/mobile (SpringBoard 等非沙盒进程可写)
    if (!wrote) {
        NSString *globalLog = WTGlobalLogPath();
        NSFileHandle *gfh = [NSFileHandle fileHandleForWritingAtPath:globalLog];
        if (gfh) { [gfh seekToEndOfFile]; [gfh writeData:lineData]; }
        else     { [line writeToFile:globalLog atomically:YES encoding:NSUTF8StringEncoding error:nil]; }
    }
    NSLog(@"[WeTypeDictation] %@", msg);
}

// ---------- helper 候选路径 ----------
// 关键教训: 沙盒 App 里 access(path, X_OK) 对 jbroot/外部路径恒 EPERM/ENOENT,
// 不能拿它当判据(上一版就是这个误判导致三次全放弃)。改为直接 posix_spawn
// 实测, 用内核真实返回值判定。helper 已重签去掉 platform-application,
// 普通 ad-hoc 二进制在沙盒内可被 exec。
static NSArray <NSString *> *HelperCandidates(void) {
    NSMutableArray *c = [NSMutableArray array];

    // 候选 1: jbroot 物理路径 (roothide 隐根真实位置, deb 安装点)
    NSString *phys = [NSString stringWithUTF8String:jbroot("/Library/Application Support/WetypeDictation/petdfy-voice") ?: ""];
    if (phys.length) [c addObject:phys];

    // 候选 2: 逻辑路径 (若 roothide syscall hook 在注入进程内重定向)
    [c addObject:@"/Library/Application Support/WetypeDictation/petdfy-voice"];

    // 候选 3: 复制进 App 沙盒 Documents (物理路径若被沙盒拦, 这里一定可 access)
    @try {
        NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/wetypedictation"];
        NSString *dst = [dir stringByAppendingPathComponent:@"petdfy-voice"];
        NSFileManager *fm = [NSFileManager defaultManager];
        [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *src = phys.length ? phys : @"/Library/Application Support/WetypeDictation/petdfy-voice";
        NSError *e = nil;
        // 源存在才复制; 用 NSData 读进来再写, 避免 preserve 属性导致签名/权限问题
        NSData *bin = [NSData dataWithContentsOfFile:src];
        if (bin.length > 0) {
            if ([fm fileExistsAtPath:dst]) [fm removeItemAtPath:dst error:nil];
            if ([bin writeToFile:dst atomically:YES]) {
                chmod([dst UTF8String], 0755);
                WTLog(@"helper 沙盒副本已就绪: %@ (%lu bytes, mode=%o)", dst,
                      (unsigned long)bin.length,
                      [[fm attributesOfItemAtPath:dst error:nil][NSFilePosixPermissions] unsignedIntValue]);
                [c addObject:dst];
            } else {
                WTLog(@"helper 写入沙盒副本失败: %@", e.localizedDescription);
            }
        } else {
            WTLog(@"helper 源不可读, 跳过沙盒副本 (src=%@)", src);
        }
    } @catch (id ex) {
        WTLog(@"helper 沙盒复制异常: %@", ex);
    }
    return c;
}

// ---------- spawn helper + socketpair (逐候选实测) ----------
static BOOL SpawnHelper(void) {
    if (gChildPid > 0) return YES;

    NSArray *cands = HelperCandidates();
    WTLog(@"helper 候选 %lu 个, 逐个 posix_spawn 实测", (unsigned long)cands.count);

    for (NSString *helper in cands) {
        int fds[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
            WTLog(@"socketpair 失败: %s", strerror(errno));
            return NO;
        }
        int childFd = fds[1];

        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, childFd, STDIN_FILENO);
        posix_spawn_file_actions_adddup2(&actions, childFd, STDOUT_FILENO);
        posix_spawn_file_actions_addclose(&actions, childFd);

        // 与原始 PetDFY 一致: argv 传 model/traditional, 同时后续也发 type=1 命令帧(双保险)
        const char *argv[] = { [helper UTF8String], "model", "iPhone", "traditional", "0", NULL };
        pid_t pid = -1;
        int rc = posix_spawn(&pid, [helper UTF8String], &actions, NULL, (char *const *)argv, environ);
        posix_spawn_file_actions_destroy(&actions);

        if (rc != 0) {
            WTLog(@"posix_spawn 失败 rc=%d (%s) path=%@", rc, strerror(rc), helper);
            close(fds[0]); close(childFd);
            continue;   // 试下一个候选
        }

        gWriteFd = fds[0];
        gChildPid = pid;
        close(childFd);

        // 父进程从 fds[0] 同时读写 (全双工); 用 NSFileHandle 读回包
        gReadHandle = [[NSFileHandle alloc] initWithFileDescriptor:fds[0] closeOnDealloc:NO];
        [[NSNotificationCenter defaultCenter]
            addObserverForName:NSFileHandleDataAvailableNotification
                        object:gReadHandle queue:nil
                    usingBlock:^(NSNotification *note){
                        NSData *d = [gReadHandle availableData];
                        if (d.length == 0) { WTLog(@"helper 关闭了连接 (EOF)"); return; }
                        HandleInboundData(d);
                        [gReadHandle waitForDataInBackgroundAndNotify];
                    }];
        [gReadHandle waitForDataInBackgroundAndNotify];

        WTLog(@"helper 启动成功 pid=%d path=%@", pid, helper);
        return YES;
    }

    WTLog(@"所有 helper 候选均 spawn 失败 (内核拒绝 exec)");
    return NO;
}

static void KillHelper(void) {
    if (gChildPid > 0) {
        kill(gChildPid, SIGTERM);
        int st = 0; waitpid(gChildPid, &st, WNOHANG);
        WTLog(@"helper 已终止 pid=%d", gChildPid);
        gChildPid = -1;
    }
    if (gReadHandle) {
        [[NSNotificationCenter defaultCenter] removeObserver:gReadHandle];
        gReadHandle = nil;
    }
    if (gWriteFd >= 0) { close(gWriteFd); gWriteFd = -1; }
    gHelperReady = NO;
}

// ---------- 帧发送: [4B BE len=payload+1][1B type][payload] ----------
static void SendFrame(uint8_t type, NSData *payload) {
    if (gWriteFd < 0) { WTLog(@"SendFrame: 无有效 fd"); return; }
    NSUInteger plen = payload ? payload.length : 0;
    uint32_t beLen = htonl((uint32_t)(plen + 1));
    NSMutableData *frame = [NSMutableData data];
    [frame appendBytes:&beLen length:4];
    [frame appendBytes:&type length:1];
    if (payload) [frame appendData:payload];

    const uint8_t *p = (const uint8_t *)frame.bytes;
    NSUInteger left = frame.length;
    while (left > 0) {
        ssize_t n = write(gWriteFd, p, left);
        if (n <= 0) {
            if (errno == EINTR) continue;
            WTLog(@"帧写入失败: %s", strerror(errno));
            return;
        }
        p += n; left -= (NSUInteger)n;
    }
}

// ---------- 结果帧解析 (累积缓冲, 逐帧拆) ----------
static NSMutableData *gInboundBuf = nil;

static void HandleOneFrame(uint8_t type, NSData *body) {
    if (body.length == 0) return;
    NSError *e = nil;
    NSDictionary *obj = [NSJSONSerialization JSONObjectWithData:body options:0 error:&e];
    if (!obj || ![obj isKindOfClass:[NSDictionary class]]) {
        WTLog(@"结果帧非 JSON (type=%d len=%lu)", type, (unsigned long)body.length);
        return;
    }
    NSString *evt = obj[@"type"];
    WTLog(@"结果帧 type=%d evt=%@ keys=%@", type, evt, [obj.allKeys description]);

    if ([evt isEqualToString:@"ready"]) {
        gHelperReady = YES;
        WTLog(@"helper 就绪");
        return;
    }
    if ([evt isEqualToString:@"partial"]) {
        NSString *s = obj[@"partial"] ?: obj[@"text"];
        if ([s isKindOfClass:[NSString class]] && s.length) {
            WTLog(@"partial: %@", s);
        }
        return;
    }
    if ([evt isEqualToString:@"final"] || obj[@"final"]) {
        NSString *s = obj[@"final"] ?: obj[@"text"];
        if ([s isKindOfClass:[NSString class]] && s.length) {
            WTLog(@"final: %@", s);
            dispatch_async(dispatch_get_main_queue(), ^{ InjectText(s); });
        }
        return;
    }
    if ([evt isEqualToString:@"error"] || obj[@"error"]) {
        WTLog(@"helper 报错: %@", obj[@"error"] ?: obj);
        return;
    }
}

static void HandleInboundData(NSData *chunk) {
    if (!gInboundBuf) gInboundBuf = [NSMutableData data];
    [gInboundBuf appendData:chunk];

    const uint8_t *p = (const uint8_t *)gInboundBuf.bytes;
    NSUInteger len = gInboundBuf.length;
    NSUInteger off = 0;
    while (off + 5 <= len) {
        uint32_t beLen;
        memcpy(&beLen, p + off, 4);
        uint32_t bodyLen = ntohl(beLen);
        if (bodyLen == 0 || bodyLen > 8 * 1024 * 1024) {
            WTLog(@"异常帧长 %u, 丢弃缓冲", bodyLen);
            [gInboundBuf setLength:0];
            return;
        }
        uint8_t type = p[off + 4];
        NSUInteger need = 5 + bodyLen - 1;   // bodyLen 含 type 字节
        if (off + need > len) break;          // 半帧, 等下次
        NSData *body = [NSData dataWithBytes:(p + off + 5) length:(bodyLen - 1)];
        HandleOneFrame(type, body);
        off += need;
    }
    if (off > 0) [gInboundBuf replaceBytesInRange:NSMakeRange(0, off) withBytes:NULL length:0];
}

// ---------- 取当前 first responder 并回填 ----------
static UIResponder *FindFirstResponderInView(UIView *view) {
    if (view.isFirstResponder) return view;
    for (UIView *sub in view.subviews) {
        UIResponder *r = FindFirstResponderInView(sub);
        if (r) return r;
    }
    return nil;
}

static void InjectText(NSString *text) {
    UIResponder *fr = nil;
    Class UIResp = objc_getClass("UIResponder");
    SEL sel = NSSelectorFromString(@"currentFirstResponder");
    if (UIResp && [UIResp respondsToSelector:sel]) {
        fr = ((UIResponder *(*)(id, SEL))objc_msgSend)(UIResp, sel);
    }
    if (!fr) {
        id app = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("UIApplication"),
                                                 NSSelectorFromString(@"sharedApplication"));
        if (app) {
            id windows = ((id (*)(id, SEL))objc_msgSend)(app, NSSelectorFromString(@"windows"));
            if ([windows isKindOfClass:[NSArray class]]) {
                for (id w in windows) { fr = FindFirstResponderInView(w); if (fr) break; }
            }
            if (!fr) {
                id kw = ((id (*)(id, SEL))objc_msgSend)(app, NSSelectorFromString(@"keyWindow"));
                if (kw) fr = FindFirstResponderInView(kw);
            }
        }
    }
    if (fr && [fr respondsToSelector:@selector(insertText:)]) {
        [(id)fr insertText:text];
        WTLog(@"已回填文本到输入框 (%@)", NSStringFromClass([fr class]));
    } else {
        WTLog(@"无 first responder 可回填 (fr=%@)", fr);
    }
}

// ---------- 接管开始 ----------
static BOOL TakeoverStart(NSString *from) {
    WTLog(@"dictation start: %@ (recording=%d)", from, gRecording);
    if (gRecording) { StopRecordingAndTranscribe(YES); return YES; }  // 再点一次=停止
    if (!SpawnHelper()) {
        WTLog(@"helper 启动失败, 回退系统听写");
        return NO;   // 回退 %orig
    }
    // 发启动命令帧 type=1: {"model":"iPhone","traditional":false}
    NSDictionary *cmd = @{ @"model": @"iPhone", @"traditional": @NO };
    NSData *json = [NSJSONSerialization dataWithJSONObject:cmd options:0 error:nil];
    SendFrame(1, json);
    WTLog(@"已发送 start 命令帧");
    StartRecording();
    return YES;
}

// ---------- 接管停止 ----------
static BOOL TakeoverStop(NSString *from, BOOL transcribe) {
    WTLog(@"dictation stop: %@ (recording=%d)", from, gRecording);
    if (gRecording) { StopRecordingAndTranscribe(transcribe); return YES; }
    return NO;
}

// ---------- 录音 ----------
static void StartRecording(void) {
    if (gRecording) return;
    NSError *err = nil;
    AVAudioSession *sess = [AVAudioSession sharedInstance];
    [sess setCategory:AVAudioSessionCategoryRecord
                 mode:AVAudioSessionModeMeasurement
              options:0 error:&err];
    if (err) WTLog(@"setCategory 失败: %@", err);
    [sess setActive:YES error:&err];
    if (err) WTLog(@"setActive 失败: %@", err);

    gEngine = [[AVAudioEngine alloc] init];
    AVAudioInputNode *input = gEngine.inputNode;
    AVAudioFormat *hwFmt = [input inputFormatForBus:0];
    AVAudioFormat *targetFmt =
        [[AVAudioFormat alloc] initWithCommonFormat:AVAudioPCMFormatFloat32
                                         sampleRate:16000 channels:1 interleaved:NO];
    gConverter = [[AVAudioConverter alloc] initFromFormat:hwFmt toFormat:targetFmt];
    gPCM = [NSMutableData data];

    [input installTapOnBus:0 bufferSize:4096 format:hwFmt block:^(AVAudioPCMBuffer *buf, AVAudioTime *when) {
        if (!gConverter) return;
        AVAudioPCMBuffer *outBuf =
            [[AVAudioPCMBuffer alloc] initWithPCMFormat:targetFmt frameCapacity:buf.frameLength];
        AVAudioConverterInputBlock pull =
            ^(AVAudioPacketCount n, AVAudioConverterInputStatus *st) {
                *st = AVAudioConverterInputStatus_HaveData;
                return buf;
            };
        NSError *e = nil;
        [gConverter convertToBuffer:outBuf error:&e withInputFromBlock:pull];
        if (!e && outBuf.frameLength > 0) {
            float *ch = outBuf.floatChannelData[0];
            [gPCM appendBytes:ch length:(outBuf.frameLength * sizeof(float))];
        }
    }];

    [gEngine startAndReturnError:&err];
    if (err) {
        WTLog(@"AVAudioEngine 启动失败: %@", err);
        [gEngine stop]; gEngine = nil; gConverter = nil;
        [[AVAudioSession sharedInstance] setActive:NO error:nil];
        KillHelper();
        return;
    }
    gRecording = YES;
    WTLog(@"录音开始 (hw=%.0fHz -> 16k mono)", hwFmt.sampleRate);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kAutoStopSeconds * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (gRecording) { WTLog(@"自动停止阈值到达"); StopRecordingAndTranscribe(YES); }
    });
}

// ---------- 停止 + 喂 PCM + finish ----------
static void StopRecordingAndTranscribe(BOOL transcribe) {
    if (!gRecording) return;
    gRecording = NO;

    if (gEngine) {
        @try { [gEngine.inputNode removeTapOnBus:0]; } @catch (id e) {}
        [gEngine stop]; gEngine = nil;
    }
    gConverter = nil;
    [[AVAudioSession sharedInstance] setActive:NO error:nil];

    if (!transcribe) { gPCM = nil; KillHelper(); WTLog(@"录音取消"); return; }

    NSData *pcm = gPCM; gPCM = nil;
    if (!pcm || pcm.length < 3200) {   // < 0.1s
        WTLog(@"音频过短 (%lu bytes), 跳过", (unsigned long)(pcm.length));
        KillHelper(); return;
    }
    WTLog(@"停止录音, PCM %lu bytes, 送 helper", (unsigned long)pcm.length);

    // 分片喂入 (每片 4000 字节, 避免单次 write 过大)
    const NSUInteger CHUNK = 4000;
    const uint8_t *bytes = (const uint8_t *)pcm.bytes;
    NSUInteger off = 0;
    while (off < pcm.length) {
        NSUInteger n = MIN(CHUNK, pcm.length - off);
        SendFrame(2, [NSData dataWithBytes:(bytes + off) length:n]);
        off += n;
    }
    // 结束帧 type=3, 空 payload
    SendFrame(3, nil);
    WTLog(@"已发送 %lu 个 PCM 帧 + finish", (unsigned long)((pcm.length + CHUNK - 1) / CHUNK));

    // 给 helper 最多 20s 出结果, 超时清理
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)),
                   gWorkerQueue, ^{
        if (gChildPid > 0) { WTLog(@"等待结果超时, 清理 helper"); KillHelper(); }
    });
}

// ---------- Hook ----------
// 一次听写只认第一个 start 回调: UIKit 常连发 setupForDictationStart +
// startDictationWithContinuation:, 若两个都 %orig 会让系统听写被启动两次,
// 状态机错乱 → 二次点击听写时崩溃。第二个回调直接吞掉, 不再 %orig。
static BOOL ClaimStart(NSString *from) {
    if (gStartClaimed) { WTLog(@"忽略重复 start: %@", from); return YES; }
    gStartClaimed = YES;
    return TakeoverStart(from);
}

%hook UIDictationController

- (void)setupForDictationStart {
    if (!ClaimStart(@"setupForDictationStart")) %orig;
}
- (void)startDictation {
    if (!ClaimStart(@"startDictation")) %orig;
}
- (void)startDictation:(id)arg {
    if (!ClaimStart(@"startDictation:")) %orig;
}
- (void)startDictationWithContinuation:(id)arg {
    if (!ClaimStart(@"startDictationWithContinuation:")) %orig;
}
- (void)stopDictation {
    gStartClaimed = NO;
    if (!TakeoverStop(@"stopDictation", YES)) %orig;
}
- (void)stopDictation:(id)arg {
    gStartClaimed = NO;
    if (!TakeoverStop(@"stopDictation:", YES)) %orig;
}
- (void)cancelDictation {
    gStartClaimed = NO;
    if (!TakeoverStop(@"cancelDictation", NO)) %orig;
}

%end

%ctor {
    gWorkerQueue = dispatch_queue_create("wetypedictation.worker", DISPATCH_QUEUE_SERIAL);
    [[NSNotificationCenter defaultCenter]
        addObserverForName:UIApplicationDidEnterBackgroundNotification
                    object:nil queue:nil
                usingBlock:^(NSNotification *note){
                    if (gRecording) StopRecordingAndTranscribe(NO);
                }];
    WTLog(@"tweak 加载完成 (全局注入) pid=%d", getpid());
}
