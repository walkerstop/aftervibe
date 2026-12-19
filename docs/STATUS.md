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

## Active question

Can the returned `struct uinput_request` stack frame be reused in a controlled
way that turns stale BEGIN/END access into disclosure or a targeted kernel
write? A crash is insufficient.

## Remaining root work

1. recover exact arm64 request/submitting-stack layouts;
2. measure returned-stack reuse on a rooted reference;
3. obtain controlled disclosure or write rather than a crash;
4. convert the primitive to UID 0 and Permissive; and
5. integrate the current Mikeybox Aftermath finish and turnkey packaging.
