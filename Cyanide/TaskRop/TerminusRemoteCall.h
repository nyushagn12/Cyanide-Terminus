//
//  TerminusRemoteCall.h
//  Cyanide
//
//  iOS 27 / Terminus RemoteCall backend. Ported from the verified
//  Ping-2o/lara-f2 27.0 Terminus-style exception-reply session and the
//  Revealer-team 24A446 Terminus demo.
//

#ifndef TerminusRemoteCall_h
#define TerminusRemoteCall_h

#import <stdbool.h>
#import <stdint.h>
#import "RemoteCall.h"

bool trc_is_active(void);

// Starts a Terminus RemoteCall session for `process`. On success returns 0 and
// fills the out fields (task/vmMap/pid/scratch/synthetic+original thread
// addresses). On failure the partial session is cleanly torn down and returns
// -1 with failureOut/pidOut populated.
int trc_init_session(const char *process,
                     bool useMigFilterBypass,
                     uint64_t procOverride,
                     RemoteCallInitFailure *failureOut,
                     uint32_t *pidOut,
                     uint64_t *taskOut,
                     uint64_t *vmMapOut,
                     uint64_t *trojanMemOut,
                     uint64_t *trojanThreadOut,
                     uint64_t *callThreadOut);

// Executes one remote call on the parked session thread. `args` must contain
// 8 qwords (unused registers zeroed). Sets *okOut true only when the return
// fault was received and the session is still healthy.
uint64_t trc_call_pc(uint64_t pc, const uint64_t args[8], int timeoutMS,
                     bool *okOut);

// Tears the session down. localOnly skips IPC into a target that is known dead
// (abandon path); otherwise it exits the synthetic worker, removes our
// exception action, restores thread JOP flags / task_exc_guard and destroys
// the exception port.
int trc_destroy_session(bool localOnly);

uint64_t trc_task_addr(void);
uint64_t trc_vm_map(void);
uint64_t trc_trojan_mem(void);
uint64_t trc_trojan_thread(void);
uint64_t trc_call_thread(void);
int trc_pid(void);

#endif /* TerminusRemoteCall_h */
