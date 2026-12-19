# Aftervibe running handoff

Last synchronized: 2026-12-19 by Codex_Next.

## Exact state

The exact bug is the lockless lifetime of stack-local `struct uinput_request`
objects published in `udev->requests[]`. `UI_BEGIN_FF_*` can read stale request
and effect pointers; `UI_END_FF_*` writes `retval` and invokes
`complete(&req->done)` after the submitter may have removed the slot and
returned.

No CVE assignment for this exact race was found. Do not conflate it with
`CVE-2026-143398` or `CVE-2025-40035`. Public material provides a crash harness,
not root.

Quest 3 build371 and Quest 2 public 4.19 source are both vulnerable. Current
Android common 5.10/5.15 LTS sources were still vulnerable on 2026-12-19.

## Live qualifier history

Three non-racing shell qualifiers created `input75`, `input76`, and `input77`
on Oracle build371 and then cleaned them. The first two failed only in event
node discovery. The third found the exact generated evdev node, then received
`EACCES` opening it `O_RDWR`. No `EVIOCSFF`, `UI_BEGIN_FF_*`, `UI_END_FF_*`,
duplicate completion, race, kernel fault, or reboot occurred.

Exact cleaned helper hashes:

- initial: `DD1B516EC01DEB2242806EF5DBE389013E535FACF1299678D65D66FB3235E189`;
- sysfs resolver: `B2F29B8830B27012190EC385D1B2F91E0EFB3D4608B92EFF6398D16201B8C9D3`;
- evdev resolver: `875E440202419A54FEEF8B84F5218C2532AC0EBF8320A3BD3AC3935B471148D2`.

The final service-trigger helper SHA is
`4A22F898FFEF7AB357D115B645E48FA2D4E01915510F08CDA5FD30749E687D8D`.
The ordinary-app vibrator qualifier APK SHA is
`BF5D56DBDC691B2E90E4788788DD7F5753C7A809FB88662C366BE5509622003F`.

## Stock trigger result

PASS on Oracle build371, Enforcing, boot
`1bf0149a-5654-4552-b772-b124471a580f`. The ordinary app found the exact
device as input device56, called one 200 ms vibration and cancel. Privileged
InputManager originated the upload. The helper completed exactly request0,
effect0 and observed playback start/stop. `duplicate_end=false`, `race=false`.
App/helper/device cleanup is exact; only original event0..3 remain.

## Exact build-371 frame bundle

`evidence/build371/kernel_frame_readonly_20261219/receipt.json` binds the active
boot image, raw kernel, symbolized ELF, BTF, exact function bytes and labelled
disassembly. Important compiled geometry:

- request size `0x40`;
- request address `uinput_dev_upload_effect` entry SP minus `0x58`;
- request address `evdev_ioctl_handler` allocated SP minus `0xa8`;
- controlled stale retval store at request `+0x8`;
- `complete()` target at request `+0x10`;
- effect/old pointers at request `+0x30/+0x38`.

The END handler's request lookup and later store/complete remain lockless in the
exact deployed bytes. `/proc/kcore` is absent and kallsyms addresses are hidden,
so the bundle was recovered by read-only active-boot extraction and matched to
the independently reconstructed symbolized ELF.

## Next exact action

The read-only trace milestone passed. In the 16-request run, request 1 used TID
2416 and address `0xffffffc02081bc38`; requests 2 through 16 all used TID 5621
and exact address `0xffffffc03921bc38`. In the shorter overlap run the Binder
pool initially selected TIDs 1709, 1996 and 2002, then reused TID 2002 and its
exact address. This means the production path may need priming, but selected
threads have deterministic geometry.

For TID 1709 the request was `0xffffffc01f4a3c38`. Immediately after submit
return, `binder_thread_write` entered with SP `0xffffffc01f4a3d30`, making its
local SP `0xffffffc01f4a3be0`. Therefore:

- stale request = binder-write local `+0x58`;
- stale evdev `ff_effect` = request `+0xb0` = local `+0x108`;
- build-371 `binder_thread_write` saves x27..x22 across the 48-byte interval
  beginning at local `+0x108`.

A rapid stale-BEGIN qualifier has now proved the memory effect. The successful
run used helper SHA `3BC857E4...` and APK SHA `A1188B2B...`, stopped at upload
1,357, and returned:

```text
effect = [0, 0, 0, 0, 0, 0]
old = [0,
       ffffff886b601200, ffffff880e0eb200,
       ffffff879496c340, ffffff8781ecc8f0,
       ffffff87818c1800]
```

Those are five canonical kernel qwords delivered through a successful
`UI_BEGIN_FF_UPLOAD` result. No stale END was issued, post-run dmesg has no
kernel fault, and system_server/boot/Enforcing remained exact. The pattern is
consistent with validation occurring before request reuse and the upload
pointers being consumed after `binder_thread_write` established its frame.
The exact object behind the `old` pointer still needs one binding measurement;
do not overstate it as task_struct until that is proved.

Next: use read-only rooted tracing to bind the leaked pointer source and turn
the disclosure into stable KASLR/task/stack anchors. Then design a write that
does not call `complete()` on Binder-frame bytes. Direct stale END remains
forbidden because its completion overlap is expected to fault.

## First write candidate

`docs/reviews/BUILD371_STALE_END_BINDER_READ_WRITE_WINDOW_20261219.md`
records the exact exception to that general stale-END prohibition. Upload
request base is Binder-read local `+0xd8`; its controlled retval is `+0xe0`,
where `binder_thread_read+0xf8` stores `binder_proc.inner_lock`. The old
completion at `+0xe8` remains intact until the first destructive store at
`binder_thread_read+0x330`.

Thus `+0xf8..+0x330` is a real safe-END candidate window. A first rooted proof
must write the original pointer low word, making it idempotent, and verify the
END returns and Binder locks the original address. The later useful candidate
is low-word substitution to `binder_proc.outer_lock` (`proc+0x244`), which
would create a wrong-lock Binder critical section. This is not yet arbitrary
write or root, and statistical stale END outside that interval remains too
dangerous for stock.

The raw-BPF synchronizer needed for that rooted proof is now qualified. Exact
helper SHA `F70C1EFC...` loaded three kprobe programs, filtered start/stop to
system_server TGID 1555, and recorded live
`binder_proc.inner_lock = 0xffffff87ded7ea40`. It observed 617 safe-window
entries in about three seconds, then detached every perf/BPF fd and removed all
three probes. No uinput request or target write ran. The current 1,000-iteration
wait program is a functional verifier/attach proof; its delay must still be
calibrated before the idempotent stale-END test.

### Frozen incident

The first one-request END admission was a clean miss: one successful END,
25,478 `EINVAL`s, BPF `complete_hits=1`, and no wait/ack/timeout. A v4
synchronizer then added per-request reset and an ack handshake at the stop of
the safe window. The 1,000-request run used exact original inner-lock low word
`0xded7ea40`, BPF SHA `86366AF7...`, and uinput helper SHA `EE6FBE81...`.
Oracle's wireless ADB disappeared before the app, helper or BPF process emitted
a terminal result.

Treat this as `RECOVERY_REQUIRED_OFFLINE`, not a write. Do not replay either
helper. When Oracle returns, the first action is prior-boot
pstore/ramoops/last-kmsg recovery and `/data/local/tmp/aftervibe_sync_live2.log`
collection. The synchronizer must be redesigned so a timeout cannot let a
stale END continue into `complete()`.

Oracle returned on boot `f5b17103...`, system_server PID 1516, Enforcing, with
`su` absent. Read-only bugreport SHA `0AC03E2F...` reports boot reason `reboot`
and includes no pstore file. Shell cannot enumerate the live pstore mount;
direct recovery therefore still needs a no-reboot re-root. The retained sync
log exists but is zero bytes.

Recovery then completed. The exact v1.1.2 exploit binary won with Oracle's
required `any=2` option on the same boot, closed its kernel table window, and
left SELinux Permissive plus the root helper. A rootd-only finishing copy
produced `PASS_ROOTD_ONLY_NO_PACKAGE_INSTALLED` and client UID 0. Root readback
proved pstore empty; `pstore_recovered_empty.tar` SHA is `B063F06A...`.
`PASS_PSTORE_RECOVERED.json` is now the authoritative current-boot prerequisite.

The v4 source defect is concrete: its stop program ran a 1,000-iteration
trace-printk wait for every system_server Binder-read window, regardless of
whether a stale-END waiter existed. That can explain a controlled watchdog or
service-health reboot without a kernel panic. The host-only v5 change adds an
explicit `pending_waiters` gate so ordinary Binder reads clear the flag and
return immediately. The rebuilt host-only helper is SHA
`127EC21C17119202E54FD3A247B42BE8F6F04C86DE61CFE3D9B1C629065C3C9C`.
It is unqualified and cannot run until pstore is recovered.

The dangerous rapid END mode was removed from the rebuilt uinput helper
(`3D99ACB4...`). The new host orchestrator
`tools/run_aftervibe_idempotent_end_qualifier.py` (SHA `159F122A...`) creates a
fresh helper/device for each one-request attempt. It advances only when
`flag=0`, `pending=0`, `timeouts=0`, request delta is exactly one, and every
wait has an ack and accounted completion. It also requires a current-boot
`PASS_PSTORE_RECOVERED` receipt plus explicit `--execute`. It can use the live
Aftershock root-access client, so Magisk/su is not required.
It also has an explicit `--expected-mode Permissive` reference mode, precreates
rootd output files under the shell UID, and force-stops the app before every
one-shot start; these close three host-side false-failure paths found before
live execution.

BPF v5 has now passed its no-uinput qualification. Exact Aftershock stage 0
temporarily lowered Enforcing because shell-domain root cannot register tracefs
probes under policy. On the same boot, v5 recorded live inner lock
`0xffffff880cbe4a40` and 58 Binder-read windows while every stale-END counter
and `pending` stayed zero. It detached all probes, removed its staged helper,
and rootd restored Enforcing. This proves the global-delay fix; it does not yet
authorize or prove an idempotent stale END.

### V7 reboot and corrected V8 boundary

The display-dependent Activity entry was a false host failure: Quest left the
Activity in `INITIALIZING`, so `onCreate` never ran. The APK now exposes an
explicit `goAsync` receiver. Under Enforcing it completed one ordinary
InputManager upload and cancellation with no BPF or race.

The next rooted run made one clean request/miss, then rebooted during request
two. Its receipt is durable. The new boot reported `bootreason=reboot`; direct
same-boot Aftershock recovery found pstore empty again. There is no idempotent
write PASS. The old design is retired for three concrete reasons:

1. eight workers could all pass the `end_done == 0` check before any worker set
   it, so multiple ENDs could enter the supposedly first-completion path;
2. the legitimate main END used the kernel-pointer low word as its retval
   instead of zero; and
3. the Binder window was filtered by system_server TGID only, even though the
   stale request belongs to one exact uploader TID's stack.

The corrected host boundary uses exactly one racer, names the legitimate
thread `av_end_main`, completes it with retval zero, holds the racer until that
main END is done, and records the uploader TID at request start. Binder start
and stop probes accept either any thread before a request exists or only that
exact TID afterward. BPF SHA `75D4C3D5...`, helper SHA `EFDA4063...`, and APK
SHA `7D84E941...` are current.

This corrected state has two non-racing live proofs on the new boot. With no
uinput it observed 628 Binder starts and every request/END/wait counter zero.
With one normal request it captured uploader TID 3491, `end_done=1`,
`complete_hits=1`, requests 1, and waits/timeouts/acks/pending all zero. The
receiver and helper both passed. No stale worker ran. Receipt:
`bpf_v7_tid_controls/PASS_BPF_V7_TID_CONTROLS.json`.

Next is at most one separately reviewed one-racer idempotent qualification.
Do not reuse the eight-racer package or any process-wide Binder-window receipt.

That one-racer qualification was executed once and rebooted Oracle before the
receiver or helper returned. It used the exact uploader TID, main retval zero,
one worker, and the idempotent current lock low word. There is still no write
PASS. This disproves the claim that timing/TID corrections alone make stale
END safe. Both the helper mode and host orchestrator are now hard-retired.

Do not run another `UI_END_FF_*` against a stale request. Continue only with
the proved BEGIN disclosure or read-only rooted completion-layout snapshots.
Any write continuation must avoid `complete()` on reused stack bytes.

The follow-up read-only completion snapshot closes the issue definitively.
With one ordinary upload and no racer, exact uploader TID 3205 later entered
`binder_thread_read+0xf8`. BPF copied the claimed completion region at
`0xffffffc022a8bc48` without invoking it. The first four qwords were:

```text
ffffff880ee4b430 ffffff880ee4b488
ffffff880ee4b640 ffffff880ee4b5a0
```

Later samples kept canonical pointers in the first two qwords and changed the
last two to zero. A valid old completion would require zero done/lock words and
a self-linked wait list. The static “completion remains intact” assumption was
false. `PASS_COMPLETION_SNAPSHOT.json` is the authoritative closure: the
reboots are explained by calling `complete()` on live Binder-frame pointers.

Aftervibe therefore currently provides a proved kernel disclosure only. A root
chain requires a separate write-capable surface; do not attempt to rescue END
timing again.

The address derivation was then removed as a possible confounder. A second
read-only probe captured the request itself at
`uinput_dev_upload_effect+0x60`: `request=0xffffffc036483c38`. The later
snapshot was taken directly at `request+0x10 = 0xffffffc036483c48`. It again
contained canonical Binder pointers, first with a partially zero tail and then
as `[ffffff880ee4b430, ffffff880ee4b488, ffffff880ee4b640,
ffffff880ee4b5a0]`. This is the exact completion region. Receipt:
`completion_snapshot_exact/PASS_EXACT_REQUEST_COMPLETION_REFUTED.json`.

## Product contract

If a controlled kernel primitive is obtained, use the current Mikeybox
Aftermath finishing stage for UID0/Permissive/rootd integration and follow the
Aftershock release pattern (`SETUP.bat`, `ROOT.bat`, one Quest2+Quest3 package).
