# Build-371 stale-END Binder-read write-window audit

Date: 2026-12-19 (-07:00)
Owner: Codex_Next
Status: **credible controlled-write candidate; not executed or authorized on stock**

## Result

The exact build-371 frames contain one materially safer stale-END reuse window
than the crash-prone `binder_thread_write` overlap.

For the proved upload path, the returned request address is
`binder_thread_read` entry SP minus `0xf8`. `binder_thread_read` allocates
`0x1d0` bytes, so the stale 64-byte request overlays its local frame as:

| stale request field | Binder-read local offset |
|---|---:|
| request base | `+0xd8` |
| controlled `retval` store | `+0xe0` |
| `completion.done` | `+0xe8` |
| completion wait lock | `+0xf0` |
| completion list next/prev | `+0xf8/+0x100` |

At `binder_thread_read+0xf8` (`0xffffffc0080ec308`) the function stores
`binder_proc + 0x240` at local `+0xe0`. BTF identifies `binder_proc+0x240` as
`inner_lock`. The first load/use is at `+0x170`, followed by
`_raw_spin_lock()` at `+0x174` and the matching unlock at `+0x1b8`.

During this early interval, the old upload request's completion still contains
the valid, empty completion initialized for the just-finished request. The
first destructive overwrite of that completion is later:

- `+0x330` stores into local `+0x100`, corrupting the completion list tail;
- `+0x49c` stores into local `+0xe8`, replacing `completion.done`.

Therefore a stale END that already validated the request, and resumes after
`+0xf8` but before `+0x330`, can do both of its operations without the ordinary
bad-spinlock failure:

1. store its controlled 32-bit `retval` into the low half of the local
   `inner_lock` pointer;
2. call `complete()` on the still-valid old completion.

This is a 142-instruction window, not the two-instruction partial-prologue
window in `binder_thread_write`.

## Primitive shape

The high 32 bits of the local pointer remain those of the live system_server
`binder_proc`; the attacker controls its low 32 bits. An idempotent value can
first prove that a stale END completed safely. A useful candidate is
`binder_proc.outer_lock` at `proc+0x244`: redirecting the local pointer from
`inner_lock` to `outer_lock` would make this read-side Binder critical section
run without its intended inner lock while still locking a valid zero-valued
qspinlock.

That is a wrong-lock primitive, not yet arbitrary data write. A concurrent
Binder transaction/worklist operation would still be required to turn the
missing inner lock into a controlled list/tree corruption. The exact
`binder_proc` and `binder_thread` BTF layouts are:

- `binder_proc.inner_lock +0x240`, `outer_lock +0x244`;
- `binder_thread.task +0x198`, `prio_lock +0x1a0`.

## Why stale END is still held

Outside the bounded Binder-read interval, `complete()` sees unrelated frame
bytes. In `binder_thread_write`, for example, the completion lock and list are
ordinary kernel pointers, which produces the public bad-spinlock/hang behavior.
Statistical duplicate END is therefore not acceptable on stock.

The next permitted proof belongs on the recoverable rooted reference only. It
must synchronize one duplicate END into the exact `+0xf8..+0x330` window, use
the original low 32 bits first (idempotent), and prove:

- same request/TID/boot;
- the END returns without a kernel fault;
- the old completion remains well-formed;
- `binder_thread_read` subsequently locks and unlocks the original address;
- no stale END executes outside the safe interval.

Only after that should `outer_lock` substitution be considered. No stock
device, SELinux byte, credential, function pointer or persistent kernel object
is a valid first target.

## Rooted synchronizer qualification

The required timing mechanism now exists as a raw-BPF rooted-reference helper.
It attaches to the exact three sites above, shares one array value, and filters
the Binder window to the live system_server TGID. A no-uinput qualification
recorded 617 start events in roughly three seconds and the exact current
`inner_lock` pointer `0xffffff87ded7ea40`; the duplicate-END wait program was
never entered. SIGTERM closed every perf/BPF fd and removed the probes.

This proves load, filtering, map coherence and cleanup. It does not yet prove
that the wait delay is long enough or that a stale END can be admitted safely.
Those remain the next bounded rooted-reference experiment.

## First qualification incident

The first idempotent qualification did not establish the primitive. A single
request admitted no stale duplicate. A later 1,000-request run used the exact
original pointer low word `0xded7ea40` and an updated BPF ack handshake, but the
known Oracle wireless endpoint disappeared before any terminal helper or BPF
receipt. No altered target value was requested, yet a synchronization miss can
still let `complete()` observe bytes outside the safe interval.

The experiment is frozen as `RECOVERY_REQUIRED_OFFLINE`. Prior-boot kernel
evidence and the retained BPF log must identify whether a wait timed out, an
ack was missed, or the assumed completion lifetime was wrong. The current
helpers are non-replayable until timeout behavior is fail-contained. This
incident is not evidence of a successful 32-bit write or wrong-lock primitive.

The post-reboot bugreport narrows the incident: boot reason is `reboot`, not an
explicit panic/oops/watchdog value, and no persistent crash payload was bundled.
The failed v4 synchronizer also had a deterministic global-delay bug: the stop
probe executed its 1,000 trace-printk wait on every system_server Binder read,
even when `waits == acks` and no stale-END handler was pending. That can stall
the service independently of target-value corruption. The host-only v5 fix
adds a `pending_waiters` bit; stop returns immediately unless a waiter set it.
The rebuilt host-only helper SHA is
`127EC21C17119202E54FD3A247B42BE8F6F04C86DE61CFE3D9B1C629065C3C9C`.
This fix remains unqualified pending direct pstore recovery after no-reboot
re-rooting.

That recovery is now complete. Exact Aftershock v1.1.2 re-rooted Oracle on the
same boot, and direct root access found pstore empty. No kernel panic/oops
payload survived. This is consistent with the identified global-delay defect,
but it does not distinguish every possible controlled-reboot source. The
pending-waiter fix still requires a no-uinput qualification before another
stale-END attempt.

The corresponding uinput helper no longer exposes the rapid multi-generation
END mode. A new host orchestrator isolates every request in a fresh helper and
uinput-device lifetime, then requires exact BPF counter closure before another
attempt. Its refusal conditions are functional: pending waiter, timeout,
disconnect, missing terminal, request delta other than one, unaccounted
completion, or wait/ack mismatch. It cannot execute without a current-boot
`PASS_PSTORE_RECOVERED` receipt. The current orchestrator accepts the live
Aftershock root-access client and does not require Magisk/su.

The pending-waiter fix subsequently passed a no-uinput live qualification.
With Oracle temporarily Permissive for tracefs access, 58 system_server
Binder-read windows executed while every waiter/completion/request/pending
counter remained zero. The helper and probes were removed and Enforcing was
restored on the same boot. This closes the global-delay regression only; the
first idempotent stale END remains unproved.

## Portability note

This geometry is build-371/Quest-3 specific. Quest 2 has the same source race,
but its 4.19 compiler frames must be recovered separately. The compatibility
gate is the semantic overlap and completion-valid interval, not whole-file
identity.
