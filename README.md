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

## Building

```bash
cargo build --release
```

Releases are built by [`junohouse/driver-ci`](https://github.com/junohouse/driver-ci): push to
`main` for a beta, tag `v1.2.0` for a release. To work on this against a local core checkout,
uncomment the `[patch]` block in `Cargo.toml`.
