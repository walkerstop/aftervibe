<p align="center">
  <img src="docs/assets/mikeybox-aftervibe-logo.png" alt="Mikeybox Aftervibe" width="100%">
</p>

# Mikeybox Aftervibe

Aftervibe is a research and engineering project for a Linux `uinput`
force-feedback request lifetime race present in the published Meta Quest 2 and
Quest 3 kernel trees. The long-term target is a maintainable, one-command root
chain ending in UID 0, SELinux Permissive, and the current Mikeybox Aftermath
post-root environment.

> [!WARNING]
> Aftervibe is currently a candidate chain, not a finished root exploit. The
> bug, cross-generation kernel presence, stock trigger, deterministic stack
> reuse, and controlled kernel-pointer disclosure are established. A kernel
> write, UID 0, and SELinux Permissive are not yet established.

## Current result

- Quest 3 build 371 (`5.10.252`) contains the lockless FF-request lifetime.
- Meta's published Quest 2 branch (`4.19.325`) contains the same lifetime.
- Both product kernel configurations enable `uinput` and `evdev`.
- Current Android 5.10/5.15 LTS branches inspected on 2026-12-19 remain
  unfixed; the proposed fix was still under review.
- No CVE assignment for this exact race and no public UID-0/root exploit were
  found. Public reports demonstrate crashes, not weaponization.
- Build-371 stock shell can create the FF-capable uinput device. SELinux blocks
  direct shell write-open of its generated evdev node, but the complete stock
  initiation is now proved: an ordinary `VIBRATE`-only app selected the exact
  device and privileged InputManager performed one legitimate upload. The
  shell-owned endpoint completed it once and observed playback start/stop.
- A bounded BEGIN-only race on rooted build 371 returned five canonical kernel
  qwords to userspace without a kernel fault. It stopped at upload 1,357; stale
  END/`complete()` was never used. This is the first controlled memory effect,
  not a root claim.

The canonical analysis is
[`docs/reviews/BUILD371_UINPUT_FF_REQUEST_LIFETIME_AUDIT_20261219.md`](docs/reviews/BUILD371_UINPUT_FF_REQUEST_LIFETIME_AUDIT_20261219.md).

## Intended chain

```text
stock shell/app
  -> create FF-capable uinput device
  -> privileged Android input service performs EVIOCSFF  [PROVED]
  -> race FF request completion against stack lifetime
  -> controlled kernel pointer disclosure                  [PROVED]
  -> controlled kernel write or execution
  -> UID 0 + SELinux Permissive
  -> Mikeybox Aftermath finishing stage
```

Aftermath is the only planned finishing stage. Aftervibe will not reproduce the
older ad-hoc Magisk/Zygisk installation flow. A finished package should follow
the Aftershock release shape: one Quest 2 + Quest 3 archive, `SETUP.bat`,
`ROOT.bat`, and the Aftermath-backed post-root handoff, with separate exact
kernel profiles behind one launcher.

## Repository map

- `docs/reviews/` — exact source, CVE, reachability, and exploitability audits.
- `docs/handoff/` — running state for continuation between research sessions.
- `research/aftervibe_input_vibrator_qualifier/` — ordinary-app service-mediated
  vibration qualifier.
- `tools/uinput_ff_normal_qualifier.c` — non-racing uinput request handler.
- `artifacts/build371/` — exact build-371 qualifier binaries and APKs.
- `evidence/build371/oracle_aftervibe_inputmanager_trigger_20261219/` — exact
  normal-path stock-trigger receipt and logs.
- `evidence/build371/oracle_stack_reuse_trace_20261219/` — exact privileged
  task/request reuse and Binder-frame overlap traces.
- `evidence/build371/oracle_begin_disclosure_20261219/` — first controlled
  kernel-pointer disclosure and clean post-state.

## Completion bar

Aftervibe is complete only when one standalone script, starting from a stock
supported headset, proves all of the following without manual exploit steps:

1. UID 0;
2. SELinux Permissive;
3. same-boot device health;
4. successful Mikeybox Aftermath installation/activation;
5. independent root-client proof; and
6. clean Quest 2 and Quest 3 profile selection with actionable refusal output
   on unsupported builds.

## Responsible use

This repository is maintained for authorized security research, defensive
validation, and coordinated disclosure. Do not run fault-capable experiments
on devices you do not own or administer.
