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

## Active question

Can an ordinary app use the normal `VIBRATE` permission and
`InputDevice.getVibrator()` to make privileged InputManager upload one effect to
the shell-created virtual device? A positive result closes the stock trigger;
it does not itself invoke the race.

## Remaining root work

1. prove the stock service-mediated upload;
2. recover exact arm64 request/submitting-stack layouts;
3. measure returned-stack reuse on a rooted reference;
4. obtain controlled disclosure or write rather than a crash;
5. convert the primitive to UID 0 and Permissive; and
6. integrate the current Mikeybox Aftermath finish and turnkey packaging.
