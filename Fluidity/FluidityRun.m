#import "bridging_header.h"
#import "remotecall/duo_milestone.h"
#import "remotecall/duo_worker_io.h"
#import "krw.h"

#import <sys/sysctl.h>
#import <unistd.h>

static void FluidityLog(NSString *line)
{
    NSLog(@"[Fluidity] %@", line);
    static NSFileHandle *handle;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *path = [NSHomeDirectory()
            stringByAppendingPathComponent:@"Documents/Fluidity.log"];
        [NSFileManager.defaultManager createFileAtPath:path
                                              contents:nil
                                            attributes:nil];
        handle = [NSFileHandle fileHandleForWritingAtPath:path];
        [handle seekToEndOfFile];
        char machine[64] = {0}, osv[64] = {0};
        size_t size = sizeof(machine) - 1;
        sysctlbyname("hw.machine", machine, &size, NULL, 0);
        size = sizeof(osv) - 1;
        sysctlbyname("kern.osversion", osv, &size, NULL, 0);
        NSString *banner = [NSString stringWithFormat:
            @"===== %@ %@ %@ boot=%d =====", [NSDate date], @(machine),
            @(osv), (int)getpid()];
        NSData *bannerData = [[banner stringByAppendingString:@"\n"]
            dataUsingEncoding:NSUTF8StringEncoding];
        @try {
            [handle writeData:bannerData];
            fsync(handle.fileDescriptor);
        } @catch (__unused NSException *exception) {
        }
    });

    NSData *data = [[line stringByAppendingString:@"\n"]
        dataUsingEncoding:NSUTF8StringEncoding];
    @synchronized (handle) {
        @try {
            [handle writeData:data];
            // Panics take the device down with no chance to flush userspace
            // buffers, so every line is forced to disk immediately.
            fsync(handle.fileDescriptor);
        } @catch (__unused NSException *exception) {
        }
    }
}

static void ReportRemoteCallStage(void (^report)(FluidityPhase),
                                  NSInteger stage)
{
    switch (stage) {
        case 0: report(FluidityPhaseFind); break;
        case 1: report(FluidityPhaseRemoteCall); break;
        case 2: report(FluidityPhaseRemoteCall2); break;
        case 3: report(FluidityPhaseRemoteCall3); break;
        default: break;
    }
}

BOOL FluidityIsSupportedDevice(void)
{
    return krw_duo_remotecall_milestone_is_supported() != NO;
}

static BOOL RunAnimationSpeed(BOOL enabled, double openSpeed,
                              double closeSpeed, BOOL syncHome,
                              void (^report)(FluidityPhase))
{
    RCDuoWorkerIOPrepareLocalToken();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        RCDuoWorkerIOServer();
    });

    RCDuoWorkerIO io = {.fd = -1};
    NSError *error = nil;
    BOOL connected = RCDuoWorkerIOConnect(&io, NULL, &error);
    BOOL attached = connected && krw_duo_attach_worker_io(&io, &error);
    BOOL passed = attached && krw_duo_apply_animation_speed(
        enabled, openSpeed, closeSpeed, syncHome, ^(NSInteger stage) {
            ReportRemoteCallStage(report, stage);
        }, ^(NSString *line) {
            FluidityLog(line);
        }, &error);

    if (attached) krw_duo_detach_worker_io();
    if (io.fd >= 0 && !krw_duo_worker_io_quarantined()) {
        RCDuoWorkerIOQuiesce(&io, NULL);
        RCDuoWorkerIOClose(&io);
    }
    if (!passed) {
        FluidityLog([NSString stringWithFormat:
            @"animation speed failed: %@",
            error.localizedDescription ?: @"unknown error"]);
    }
    return passed;
}

void FluidityApplyAnimationSpeed(BOOL enabled, double openSpeed,
                                 double closeSpeed, BOOL syncHome,
                                 void (^phase)(FluidityPhase))
{
    void (^report)(FluidityPhase) = [phase copy];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        if (!FluidityIsSupportedDevice()) {
            FluidityLog(@"unsupported device or build");
            report(FluidityPhaseFailed);
            return;
        }

        FluidityLog([NSString stringWithFormat:
            @"requested enabled=%d open=%.2f close=%.2f sync_home=%d",
            enabled ? 1 : 0, openSpeed, closeSpeed, syncHome ? 1 : 0]);
        report(FluidityPhaseKASLR);
        int status = krw_init(^(NSString *line) {
            FluidityLog(line);
            if ([line containsString:@"KASLR RESOLVED"] ||
                [line containsString:@"KASLR CACHE HIT"]) {
                report(FluidityPhaseExploit);
            }
        });
        // Terminus stages the KASLR slide on the first init and needs a
        // second call to bring the primitive up on the same boot.
        if (status == KRWStatusSlideStaged) status = krw_init(NULL);
        if (status != KRWStatusOK) {
            FluidityLog([NSString stringWithFormat:@"krw_init failed: %@",
                krw_last_error()]);
            report(FluidityPhaseFailed);
            return;
        }

        KRWInfo info = krw_info();
        FluidityLog([NSString stringWithFormat:
            @"krw ready slide=%#llx base=%#llx",
            info.kernelSlide, info.kernelBase]);

        // Diagnostic mode only: prove the bulk-read path with a word whose
        // value is known (the Mach-O magic at the kernel base). Kept out of
        // the normal path so it does not open/close a session first.
        if ([[NSUserDefaults standardUserDefaults] boolForKey:
                @"diagStopAfterKRW"]) {
            int begin = krw_kread_bulk_session_begin();
            uint64_t magic = 0;
            int readStatus = KRWStatusNotReady;
            if (begin == KRWStatusOK) {
                readStatus = krw_kreadbuf(info.kernelBase, &magic,
                                          sizeof(magic));
                krw_kread_bulk_session_end();
            }
            FluidityLog([NSString stringWithFormat:
                @"diagnostic kread self-test begin=%d read=%d magic=%#llx",
                begin, readStatus, magic]);
        }

        if ([[NSUserDefaults standardUserDefaults] boolForKey:
                @"diagStopAfterKRW"]) {
            FluidityLog(@"diagnostic stop: kernel r/w ready, RemoteCall skipped");
            report(FluidityPhaseDone);
            return;
        }

        BOOL passed = RunAnimationSpeed(enabled, openSpeed, closeSpeed,
                                        syncHome, report);
        report(passed ? FluidityPhaseDone : FluidityPhaseFailed);
    });
}
