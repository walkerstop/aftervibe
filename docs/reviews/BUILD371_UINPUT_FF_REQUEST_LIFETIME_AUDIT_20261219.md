# Quest uinput force-feedback request lifetime audit

Date: 2026-12-19 (-07:00)  
Owner: Codex_Next  
Status: **Aftervibe candidate; present on Quest 3 and the published Quest 2 kernel branch; no assigned CVE or public root exploit found; root exploitability unproved**

## Result

Quest build 371 contains the force-feedback request lifetime race publicly
described on the Linux input list in October and revised on December 15, 2026.
`uinput_dev_upload_effect()` and `uinput_dev_erase_effect()` publish pointers to
stack-local `struct uinput_request` objects in `udev->requests[]`.  The four
`UI_BEGIN_FF_*` / `UI_END_FF_*` handlers look those pointers up and dereference
them without holding `requests_lock`.  The submitter can concurrently complete,
remove the slot and return, after which a handler can read or write the returned
kernel-stack frame.  `UI_END_FF_*` reaches `complete(&req->done)` through that
stale pointer.

This is not yet a Quest root exploit.  Public reports demonstrate KASAN crashes
and kernel stalls, not controlled read/write, UID 0 or SELinux Permissive.  The
object is on another task's kernel stack, so a useful continuation requires a
repeatable post-return stack reuse and a way to turn the fixed-offset
`req->retval` / `complete()` accesses into a controlled primitive.

## CVE and public-exploit status

No CVE identifier for this exact race was found in CVE.org, NVD or the Linux
patch threads as of this review.  Two nearby identifiers are different bugs:

- `CVE-2026-143398` covers late force-feedback teardown after driver unbind;
- `CVE-2025-40035` covers uninitialized compat-structure padding disclosure.

The October patch and November test report are public and describe an easy
crash reproducer.  No public privilege-escalation exploit, turnkey root chain,
or entry in the local banked public-root inventory was found.  Therefore this
is best classified as **publicly described but not CVE-assigned or weaponized**,
not as a novel bug and not as an already commoditized root exploit.

References:

- <https://lkml.iu.edu/2610.1/10395.html>
- <https://lkml.iu.edu/hypermail/linux/kernel/2611.1/03807.html>
- <https://lkml.iu.edu/2612.1/22447.html>

## Quest 3 and upstream status

The exact public Quest 3 branch remains
`6252af3ad20beb43a73d3fd39f6a58081af73aa4`, build
`53145330037100520`, kernel `5.10.252-g3da587732ff5`.  Its
`drivers/input/misc/uinput.c` has the lockless lookup and unprotected handlers.
Live build-371 inventory proves ordinary Enforcing ADB shell can open
`/dev/uinput` read/write and create a force-feedback-capable virtual input
device. Three cleaned normal-path qualifiers created `input75..77`. The final
qualifier identified its generated evdev node but received `EACCES` reopening
that node read/write; shell has read/query access to `/dev/input/event*`, not
the write access needed to originate `EVIOCSFF`. No FF request or race ran.

The current Android common branches inspected directly also retain the same
lockless implementation:

| Branch | Fixed lookup present |
|---|---:|
| `android12-5.10-lts` | no |
| `android13-5.10-lts` | no |
| `android14-5.15-lts` | no |

Their retrieved `uinput.c` content was identical, SHA-256
`1ECBCD8DC093508999E15C52BF4A03FA4DCFC52645405A379E5738D010FD66C4`.
The December 15 patch was still under review, so a future Meta
stable rebase may eventually take it, but the branch Meta can rebase from is
not fixed today.  Re-check the semantic invariant—lookup and request use must
hold `requests_lock`—on every OTA rather than pinning a whole-file hash.

## Quest 2 portability

Meta's published Quest 2 head
`5cbc7f6969214ac13a3cedab15d5000b482ff03a` is kernel `4.19.325` and
contains the same lockless request lookup and unprotected handlers.  Exact
`uinput.c` SHA-256 is
`99B2FD6CC1C4D1555F42351E93D25DF94E6F3FF17C5D081C3EE28CD82C731C13`.
The Quest 2 `kona_defconfig` enables both `CONFIG_INPUT_UINPUT=y` and
`CONFIG_INPUT_EVDEV=y`; the `oculus_hollywood_defconfig` fragment does not
disable them.

This proves the kernel-side trigger is shared.  It does **not** yet prove that
every shipping Quest 2 build gives stock shell read/write access to both the
uinput control node and the generated evdev node.  That exact policy/DAC check
is the remaining Quest 2 reachability item.  Exploitation will probably need
separate 4.19 and 5.10 arm64 stack-layout profiles even if the trigger and the
Aftermath finishing phase are shared.

## Stock InputManager trigger proof

The direct-shell evdev write denial is not a terminal reachability blocker.
Under Enforcing on build371, an ordinary app requesting only the normal
`android.permission.VIBRATE` permission found the exact shell-created virtual
device through `InputManager` as device56 and invoked one 200 ms
`InputDevice.getVibrator()` request followed by cancel. Privileged InputManager
originated `EVIOCSFF`; the shell-owned uinput endpoint received and completed
exactly one `UI_FF_UPLOAD` request0/effect0 and observed playback start and
stop. No duplicate completion or race ran.

Exact helper SHA-256:
`4A22F898FFEF7AB357D115B645E48FA2D4E01915510F08CDA5FD30749E687D8D`.
Exact APK SHA-256:
`BF5D56DBDC691B2E90E4788788DD7F5753C7A809FB88662C366BE5509622003F`.

## Exact deployed arm64 frame map

The active build-371 `boot_a` image was read without modifying the partition.
Its extracted 42,969,600-byte kernel is byte-identical to the independently
reconstructed build-371 kernel already in the campaign corpus, SHA-256
`7F4FF10136DC632A5F5EF2AFD5183D9C8CD6B0FA15AF5B8D0CCCB5C5ADA17636`.
The matching symbolized ELF is SHA-256
`1AF8BCC352F65FF2D16B7C6C539DF6509A2F6A69DC404C4DABA7332F901918F2`.
The committed frame bundle contains the exact function bytes, labelled
disassembly, BTF layouts and their individual hashes.

Compiled facts that matter for the stale object are now exact:

- `uinput_dev_upload_effect()` is at `0xffffffc008ca9b88`, has a 96-byte
  frame, and places the 64-byte request at `sp + 8` after its prologue. The
  request is therefore `entry_sp - 0x58` and `evdev_ioctl_handler_sp - 0xa8`.
- BTF fixes the request layout: `code +0x4`, controlled `retval +0x8`,
  `completion +0x10`, `effect * +0x30`, and `old * +0x38`.
- the upload END path at `uinput_ioctl_handler+0x37c` validates `code == 1`
  and non-null `effect`, then joins the common block at `+0x22c`; that block
  stores the caller's 32-bit retval at `req+0x8` and calls
  `complete(req+0x10)`;
- the erase END path reaches the same common store/call block after validating
  `code == 2`;
- the submitter clears `udev->requests[id]` only near
  `uinput_request_submit+0x1b8`, under `requests_lock`, after the completion
  or timeout. The END-side pointer lookup/use has no matching lock.

This closes the binary-layout uncertainty, but not exploitability. The next
unknown is temporal: which exact system_server task submits the InputManager
upload, what that task does immediately after return, and whether the returned
`entry_sp - 0x58` region can be reused in a controlled frame before a delayed
BEGIN/END dereference. That must be measured before any duplicate END run.

## Rooted normal-path reuse measurement

That temporal question is now substantially answered without exercising the
race. Exact tracefs probes observed 16 legitimate uploads, each answered by one
BEGIN and one END. The first upload used system_server Binder TID 2416 and
request `0xffffffc02081bc38`; the next 15 all used TID 5621 and exact request
`0xffffffc03921bc38`, even while moving across CPUs 3, 4 and 5. Every release
probe saw the same request that the upload probe published. A second four-run
sequence selected three Binder workers, then reused the third worker and exact
address. Pool selection is not fixed, but per-worker geometry is.

The next Binder write on the same task has an especially useful exact overlap.
`binder_thread_write()` allocates `0x150` bytes. Its entry SP is exactly
`request + 0xf8`, putting the stale request at local `sp+0x58`. The evdev
caller's 48-byte `ff_effect`, whose stale address is retained in the request,
is `request+0xb0`, or Binder-write local `sp+0x108`. The deployed prologue saves
x27 through x22 across precisely that 48-byte interval. A delayed BEGIN can in
principle disclose those six saved registers after it has validated and loaded
the stale effect pointer but before it dereferences it.

This does **not** authorize stale END. The overlapped `completion` begins at
Binder-write local `sp+0x68`, whose bytes are ordinary Binder frame pointers,
not a valid completion object; calling `complete()` there explains the public
bad-spinlock crashes and is not yet a controlled write.

## Controlled stale-BEGIN disclosure

The first controlled memory effect is now proved on rooted Oracle build 371.
A rapid normal InputManager producer created distinct legitimate upload
lifetimes while eight shell threads issued BEGIN only. The helper performed
exactly one normal END for each request and never issued a duplicate or stale
END. At upload 1,357 a BEGIN returned a non-effect payload and stopped:

```text
effect_qwords = 0, 0, 0, 0, 0, 0
old_qwords = 0,
  ffffff886b601200, ffffff880e0eb200,
  ffffff879496c340, ffffff8781ecc8f0,
  ffffff87818c1800
```

All five nonzero qwords are canonical kernel addresses. The result arrived
through the normal upload structure in userspace, not through root memory
inspection or trace output. Oracle remained on the same boot, system_server
PID and Enforcing state; the post-run kernel log has no fault. This is a
controlled kernel disclosure and materially exceeds the public crash harness.

The shape matches the exact compiled overlap: the handler validated the live
request, then request reuse changed which pointers were loaded/dereferenced.
The zero effect block and pointer-rich old block are consistent with Binder
frame locals. BTF shows a pointer-rich 40-byte `thread_info` prefix at the
front of `task_struct`, but the successful run was intentionally uninstrumented,
so exact object identity remains a separate read-only binding step.

## Next work

1. Bind the returned pointer source to an exact Binder/task object and derive
   stable KASLR, task and stack anchors.
2. Design a targeted write that avoids stale END's invalid `complete()` target.
3. Demand a controlled write—not a reboot—before handing the result to
   Aftermath.  Keep Quest 2 and Quest 3 profiles separate until their compiled
   frames are proved congruent.
