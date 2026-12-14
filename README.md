# VIZIO

VIZIO SmartCast TVs, over the local HTTPS API built into the set — the same one the SmartCast
Mobile app talks to, on port 7345 (older firmware: 9000). Self-signed certificate; core accepts
it for the same reason it accepts every other LAN bridge's — see `Tls::LOCAL` in `core`.

## Setup

Asks for the address, sends it a pairing request, and shows a form for the 4-digit code the TV
puts on screen. No discovery yet — see the note in `manifests/vizio.tv.toml`.

## No app launching

SmartCast's local API has no endpoint that lists installed apps — VIZIO's own remote gets that
list from a cloud catalog, keyed by app ids this driver has no verified copy of. Guessing would
mean `launch_app` sometimes opening nothing at all, so it is left out rather than shipped wrong.

## Over IR: `vizio.tv.ir`

For a set from before SmartCast, which has no API for `vizio.tv` to reach. Pick the IR variant
when adding the television and bind an emitter to its IR connection.

| | `vizio.tv` | `vizio.tv.ir` |
|---|---|---|
| how | SmartCast, over the network | IR emitter |
| runtime | wasm | `commands.toml`, no code |
| power | on / off | toggle only — a room cannot power it |
| input | discrete, read from the set | discrete HDMI 1–3 and Component, declared |
| volume | up/down, mute | up/down, mute — a held key is repeated presses |
| apps | yes | no |
| state | reported | none |

Codes: Flipper-IRDB (CC0) at `677dcea60a8b`. Power, input, volume and mute are one NEC device
across every VIZIO file there, back to the 2008-era VX32L. The per-port HDMI codes come from a
2020 remote only, so on an older set check that HDMI 1 actually switches; if it does not,
nothing breaks — the set stays where it was. Then try to learn a discrete power-on: until there
is one, "watch" in a room cannot turn this set on.

Over IR nothing comes back, so this driver reports no state — not power, not input, not what
is playing — rather than guess one that goes stale the first time somebody picks up the real
remote. That decides what is mapped: core's pathfinder sends `on` and `set_input` on every
route unless the device has *reported* already being there, so those are mapped only to
discrete codes, never to a toggle. `cargo test --test ir` drives every command into a fake
emitter with driver-sdk's `ir::Rig`; `junodrv check` runs the same check at pack time.

No `hold`: a driver cannot see whether its emitter can keep a key down, and an openHC
controller's cannot, so a held button is repeated presses.

Codes are written in protocol form (`NEC1 D S F`) and rendered to Pronto by `junodrv pack`. A
key the table lacks can be learned from the real remote — capture it (a Flipper Zero is the
simplest) and `junodrv ir <capture.ir>` prints the line to add.

## Building

```bash
cargo build --release
```

Releases are built by [`junohouse/driver-ci`](https://github.com/junohouse/driver-ci): push to
`main` for a beta, tag `v1.2.0` for a release. To work on this against a local core checkout,
uncomment the `[patch]` block in `Cargo.toml`.
