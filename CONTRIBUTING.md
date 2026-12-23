# Contributing

## Verification bar

Claims about behavior (a denied syscall, a blocked connection, a stripped
executable bit) must be confirmed on real macOS hardware before being
treated as working. `cargo build` succeeding is not verification.

`tests/integration/macos.sh` is the automated part of that bar: on every
push, the "Integration (macOS)" workflow builds a real box on a
disposable GitHub macOS runner and checks exec, hooks, Seatbelt and PF
isolation, helper hardening, and a full `destroy`. A behavior change
should come with a check there. It does not replace a run on real
hardware — runners are VMs and have no GUI session, so headless boxes
(launchd) aren't covered — and it refuses to run outside CI because it
creates and deletes accounts and loads PF rules.

## Scope discipline

A fix-only change must not introduce new directory structures, config
sections, or architectural concepts. If a change requires new
architecture, state that explicitly rather than folding it into an
unrelated fix.

## Privileged code

`crates/runbox-helper` runs setuid-root. Any change to it requires
justification: does it change what the binary is allowed to become, or
only what it does before dropping privilege. New dependencies in that
crate require deliberate review, not a routine `cargo add`.
