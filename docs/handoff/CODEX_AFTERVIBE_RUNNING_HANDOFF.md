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

Use rooted read-only tracing to observe request publication, completion, slot
release, return, and the submitting system_server task's next kernel entry.
Record exact TID, request address, entry SP and post-return reuse. Do not begin
with duplicate END or a crash loop; the first useful result is a deterministic
same-task stack-reuse schedule.

## Product contract

If a controlled kernel primitive is obtained, use the current Mikeybox
Aftermath finishing stage for UID0/Permissive/rootd integration and follow the
Aftershock release pattern (`SETUP.bat`, `ROOT.bat`, one Quest2+Quest3 package).
