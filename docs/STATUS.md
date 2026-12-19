# Aftervibe status

Last updated: 2026-12-19 by Codex_Next.

## Headline

The force-feedback request lifetime race is present in the exact Quest 3
build-371 source and Meta's published Quest 2 kernel branch. No exact CVE or
public root exploit is known. Root exploitability is unproved.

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
  is at `+0x108`, overlapping saved x27..x22. This gives a concrete potential
  stale-BEGIN disclosure target, though the race has not yet been executed.

## Active question

Can the returned `struct uinput_request` stack frame be reused in a controlled
way that turns stale BEGIN/END access into disclosure or a targeted kernel
write? A crash is insufficient.

## Remaining root work

1. prove a bounded stale-BEGIN result can disclose the deterministic saved
   register window without faulting the device;
2. obtain a targeted write rather than only disclosure or a crash;
3. convert the primitive to UID 0 and Permissive; and
4. integrate the current Mikeybox Aftermath finish and turnkey packaging.
