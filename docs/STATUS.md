# Aftervibe status

Last updated: 2026-12-19 by Codex_Next.

## Headline

Aftervibe now has a controlled kernel-pointer disclosure on rooted Quest 3
build 371 through the stock-reachable uinput/InputManager path. No stale END,
kernel write, UID 0 or SELinux transition is proved yet, so it is not a finished
root exploit.

## Proven

- Quest 3 source: `5.10.252-g3da587732ff5`, vulnerable lookup/use.
- Quest 2 source: `4.19.325`, vulnerable lookup/use.
- Quest 2 configs: `CONFIG_INPUT_UINPUT=y`, `CONFIG_INPUT_EVDEV=y`.
- Quest 3 stock shell: `/dev/uinput` read/write and device creation work.
- Quest 3 stock shell: generated event node is identifiable but read/write open
  is denied under Enforcing; direct shell `EVIOCSFF` is not the trigger.
- Quest 3 stock initiation: an ordinary app requesting only the normal
  `VIBRATE` permission found the exact virtual device as input device 56.
  Privileged InputManager originated one upload; the shell endpoint completed
  request 0/effect 0 once and observed playback start and stop. No race ran.
- Exact deployed build-371 bytes/BTF are banked. The upload request is 64 bytes
  at `uinput_dev_upload_effect` entry SP minus `0x58`; stale END writes its
  32-bit retval at request `+0x8` and calls `complete()` at request `+0x10`.
- Normal privileged reuse is measured, not inferred. In a 16-upload sequence,
  the first upload used one system_server Binder TID and the next 15 all used
  exact TID 5621 and exact request address `0xffffffc03921bc38`. A second
  bounded sequence confirmed each selected Binder TID reuses a fixed request
  address.
- After return, the same TID enters `binder_thread_write`: the stale request is
  exactly at that function's local frame `+0x58`; the stale evdev effect object
  is at `+0x108`, overlapping saved x27..x22. This predicted the stale-BEGIN
  disclosure target that the next result confirms.
- The stale-BEGIN target is now executed and proved. A rapid BEGIN-only run
  stopped at upload 1,357 and returned five canonical kernel qwords to the
  shell. The device, system_server PID, boot and Enforcing mode stayed intact;
  post-run dmesg contains no kernel fault. Stale END was never issued.

## Active question

Can the proved disclosure be converted into a targeted write without invoking
`complete()` on the invalid Binder-frame overlap? A crash is insufficient.

Static audit found one credible route: in early `binder_thread_read`, stale
upload `retval` overlaps the low 32 bits of the local
`binder_proc.inner_lock` pointer while the old completion is still valid. The
safe interval is `binder_thread_read+0xf8..+0x330`. This could first prove an
idempotent write and later substitute `outer_lock`, creating a wrong-lock
critical section. It has not been executed and is not stock-authorized.

The first rooted idempotent-END qualification did **not** pass. A one-request
admission produced no stale duplicate. The subsequent 1,000-request attempt
used the original lock-pointer low word `0xded7ea40` but Oracle dropped offline
before either helper produced a terminal receipt. The lane is frozen pending
prior-boot pstore/ramoops and retained BPF counter recovery. No write, wrong-lock
primitive, UID 0 or SELinux change may be inferred, and the staged helpers must
not be replayed unchanged.

Oracle returned on new boot `f5b17103...` without root. A privileged bugreport
records `ro.boot.bootreason=reboot`, not a kernel-panic/watchdog/oops reason.
It contains no pstore payload, the retained BPF log is zero bytes, and shell
SELinux blocks direct pstore access. Source audit found a concrete host-tool
cause consistent with a controlled reboot: the failed BPF stop program delayed
every system_server Binder read even when no stale END was pending. The next
version gates that delay on an explicit pending waiter. Direct pstore still
had to be read after re-rooting Oracle without another reboot.

That recovery is now complete. Exact Aftershock v1.1.2 won on the first
properly authorized Oracle run (`any=2`) and stayed on boot `f5b17103...`.
The rootd-only finisher produced `PASS_ROOTD_ONLY_NO_PACKAGE_INSTALLED`; its
ordinary client proves UID 0. Direct root enumeration found `/sys/fs/pstore`
empty, and the archived empty directory is SHA `B063F06A...`. Combined with
the bugreport's `bootreason=reboot`, there is no persistent kernel panic/oops
payload. This strengthens—but does not prove—the global Binder-delay diagnosis.

The next host lane is now fail-closed: rapid multi-generation END mode was
removed. `run_aftervibe_idempotent_end_qualifier.py` uses a new uinput device
for each single request and checks BPF request/complete/wait/ack/timeout/pending
counters before allowing another attempt. It requires a current-boot
`PASS_PSTORE_RECOVERED` receipt and `--execute`; any ambiguity preserves every
remote artifact. This code is not device-qualified yet.
The current orchestrator SHA is `159F122A...`; it accepts the live Aftershock
root-access client as its root transport, supports explicit Permissive
rooted-reference instrumentation, precreates rootd log files as shell, and
force-stops the one-shot app between isolated attempts. It still requires the
current-boot `PASS_PSTORE_RECOVERED` receipt.

The pending-waiter BPF fix is now qualified without uinput. Because shell-domain
root cannot access tracefs under Enforcing, exact Aftershock `stage=0 nopost=1`
temporarily made Oracle Permissive. BPF v5 then observed 58 system_server safe
windows with `waits/timeouts/end_done/complete_hits/acks/requests/pending` all
zero, removed every probe/helper, and rootd restored Enforcing on the same boot.
Receipt: `PASS_BPF_V5_NO_UINPUT.json`.

The subsequent eight-racer qualifier is retired. Request one was a clean miss;
Oracle rebooted during request two. Same-boot Aftershock recovery found pstore
empty and no kernel-panic payload, but there is no write PASS. Host audit found
three functional defects: multiple racers could pass before the completion
flag, the normal END returned the pointer value rather than zero, and the safe
window was process-wide instead of bound to the uploader Binder TID.

The corrected design now has a receiver entry independent of display state,
one racer only, a distinct zero-retval main END, and exact uploader-TID capture.
Its no-uinput and one-normal-END controls both pass on boot `6b1bfbb0...`; the
normal control captured TID 3491 with exactly one request/completion and no
wait, timeout, ack or pending state. No stale END has run under this corrected
design yet.

The corrected one-racer stale END was then run exactly once. Oracle rebooted
before the receiver/helper terminal despite exact uploader-TID binding and a
zero-valued legitimate completion. No PASS is claimed. Direct stale
`UI_END_FF_*` is now hard-retired in both the helper and orchestrator. The only
live Aftervibe memory primitive remains the controlled stale-BEGIN disclosure.

A subsequent read-only rooted snapshot measured the exact alleged safe window
without executing a stale END. The completion region held canonical Binder
pointers (`ffffff880ee4b430`, `ffffff880ee4b488`, `ffffff880ee4b640`,
`ffffff880ee4b5a0`), then partially zeroed; it never had the required zero
done/lock words plus self-linked wait list. The safe-completion hypothesis is
refuted. Aftervibe is now a kernel disclosure candidate that needs an entirely
separate write primitive before it can become a root chain.

An exact-address follow-up captured the live request at
`0xffffffc036483c38` and read precisely `request+0x10`; the same invalid Binder
pointers were present. The closure therefore does not depend on the earlier
Binder stack-offset calculation.

## Remaining root work

1. bind the leaked object/pointers exactly and derive stable KASLR/task/stack
   anchors;
2. prove one idempotent stale END inside the exact Binder-read safe window;
3. turn the resulting wrong-lock primitive into controlled Binder corruption;
4. convert the primitive to UID 0 and Permissive; and
5. integrate the current Mikeybox Aftermath finish and turnkey packaging.
