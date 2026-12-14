# SigRift — RF intrusion detection system (community edition)

[![CI](https://github.com/SigRift/SigRift/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/SigRift/SigRift/actions/workflows/ci.yml)
[![Build & push](https://github.com/SigRift/SigRift/actions/workflows/build-and-push.yml/badge.svg?branch=main)](https://github.com/SigRift/SigRift/actions/workflows/build-and-push.yml)
[![Release](https://github.com/SigRift/SigRift/actions/workflows/release.yml/badge.svg)](https://github.com/SigRift/SigRift/actions/workflows/release.yml)
[![CodeQL](https://github.com/SigRift/SigRift/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/SigRift/SigRift/actions/workflows/codeql.yml)
[![Gitleaks](https://github.com/SigRift/SigRift/actions/workflows/gitleaks.yml/badge.svg?branch=main)](https://github.com/SigRift/SigRift/actions/workflows/gitleaks.yml)

[![Latest release](https://img.shields.io/github/v/release/SigRift/SigRift?sort=semver&label=release)](https://github.com/SigRift/SigRift/releases)
[![Platforms](https://img.shields.io/badge/platforms-linux%2Famd64%20%7C%20linux%2Farm64-informational)](https://github.com/orgs/SigRift/packages?repo_name=SigRift)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Pi 5 soak](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FSigRift%2FSigRift%2Fmain%2Fdocs%2Fbadges%2Fhardware-soak.json)](INSTALL.md#hardware-support)

**Detect new and unusual radio activity around your site.**

SigRift is a self-hosted RF intrusion detection system. SDR sensors
classify the signals they hear, each detection is scored against a
learned baseline for its frequency, and alert rules send what stands
out to the dashboard, webhooks or syslog. Wi-Fi, Bluetooth and Zigbee
scanners add an inventory of the networks and devices nearby, and a
Wi-Fi deauthentication flood raises an alert. SigRift detects and
alerts. It does not jam or block, and it never transmits in response to
what it detects. Read
[what SigRift detects, and what it doesn't](docs/detection-coverage.md)
before you rely on it.

It runs on Linux, on amd64 or arm64. The smallest setup that works is a
Raspberry Pi with an RTL-SDR. The same stack runs on a mini PC or a
server, and several sensor nodes can report to one central server.

Built for security teams who want to watch the radio side of a site,
TSCM practitioners, security researchers and SDR hobbyists.
`scripts/quickstart.sh --dashboard-only` builds a local dashboard without
scanner hardware. MIT-licensed; commercial features (fingerprinting,
fuzzing, OIDC, STIX, TDOA) ship separately in `sigrift-sentinel`.

→ **Start here:** [QUICKSTART.md](QUICKSTART.md) (dashboard setup) ·
[INSTALL.md](INSTALL.md) (full install) ·
[ARCHITECTURE.md](ARCHITECTURE.md) (system overview) ·
[What it detects](docs/detection-coverage.md) (coverage and limits)

![SigRift: three sensor nodes, a Raspberry Pi with an RTL-SDR, a mini PC with a Wi-Fi adapter and a Linux server with Bluetooth, send detections over HTTPS to a central server, whose gateway handles TLS and sign-in and whose bridge correlates sensors, keeps learned baselines and runs alert rules; one dashboard shows live stats, a detection-rate chart and alerts (illustrative example)](docs/images/sigrift-overview.png)

> ## ⚠️ Lawful Use Only
>
> SigRift receives, demodulates, classifies, and decodes radio-frequency
> signals. It decrypts supported protocols with keys the operator
> supplies, and applies the public Meshtastic default-channel keys on its
> own. Its Wi-Fi scanner captures the start of data frames, which on open
> networks includes other people's traffic, and keeps the most recent
> frames in memory (see [LEGAL.md](LEGAL.md) §4 for the full disclosure
> and scope). RF reception and decryption are regulated in every jurisdiction
> (FCC Part 15 / Title 47 in the US, Ofcom / Wireless Telegraphy Act in
> the UK, the EU ePrivacy and national wiretap statutes, ISED in Canada,
> ACMA in Australia, and equivalents elsewhere).
>
> **You are solely responsible for the legality of your use.** SigRift is
> intended for authorized defensive TSCM, licensed spectrum monitoring,
> scoped penetration testing, amateur-radio experimentation within licence
> privileges, and security research on signals you own or that are in the
> public domain. Do **not** use SigRift to intercept non-public
> communications, defeat encryption or access controls, monitor cellular
> or emergency-services traffic, jam or spoof licensed services, or
> conduct covert surveillance of individuals without a lawful basis. If
> you are not authorized to capture Wi-Fi traffic content where you
> operate, run setup with `--scanners=sdr`, `--scanners=none` or
> `--dashboard-only`.
>
> Read [LEGAL.md](LEGAL.md) in full before installing. Installation and
> use constitute acceptance of those terms and the [LICENSE](LICENSE).

## What it detects, and what it doesn't

SigRift flags:

- **New and unusual RF activity.** Every SDR detection gets an anomaly
  score against a learned baseline for its frequency: a new or rare
  signal class, low classifier confidence, unusual power or SNR, an
  unusual time of day or a rarely used frequency. Scores of 0.3 or more
  are stored as anomalies, and the default "Rare Frequency Activity"
  rule raises an alert at 0.5.
- **What your rules ask for.** Alert rules on signal class, frequency,
  power, SNR, anomaly score or node, and watch bands on frequency ranges.
- **Wi-Fi deauthentication floods.** A network with 50 or more
  deauthentication or disassociation frames in one upload raises a
  warning, in both Wi-Fi upload modes.
- **Band hints for known threats.** A library of 82 threat signatures
  (75 active by default) in 12 categories, among them covert microphones,
  jammers, GPS trackers and drone links. Each gives a frequency range and
  a signal class. A match on those is a band hint; signatures that need
  more evidence say so and match only when it is present. 24 of the
  active ones need a decoded Wi-Fi, Bluetooth, 802.15.4 or drone-link
  identity as evidence, which this release does not pass to signature
  matching, so they do not match yet. 10 need a jammer-like power rise,
  which is checked when the bridge stores or re-scores an RF anomaly
  (the high-anomaly detections of summary uploads, the one-time
  backfill, and an administrator's re-score); it never changes the
  gateway's live score. You can check activity against it on demand.
- **Frequency hopping and location.** Frequency-hopping analysis, and
  RSS geolocation with two or more receivers at known positions.

It does not:

- **Prevent or respond.** It does not jam, send deauthentication frames,
  block or contain, and it never transmits in response to a detection.
- **Alert on the anomaly score alone, by default.** With an RTL-SDR and
  the default settings the score stays below the 0.7 automatic-alert
  threshold, and threat signatures do not add to it. RF alerts come
  from the alert rules and watch bands.
- **Identify devices.** A signature match means "a signal in this band
  with this shape", not "an IMSI catcher is here".
- **Score Wi-Fi or Bluetooth anomalies in the default upload mode.** In
  that mode Wi-Fi anomaly scores stay below the threshold for storing an
  anomaly, and Bluetooth devices are listed but not scored. The flood
  warning is the only Wi-Fi alert there.
- **Watch the whole spectrum.** By default it samples 43 frequencies
  between 27 MHz and 1.7 GHz, about 2 MHz at a time, so a brief or
  off-list transmitter can be missed. An RTL-SDR cannot hear 2.4 or 5 GHz.

Details for each sensor: [docs/detection-coverage.md](docs/detection-coverage.md).

## Architecture

SigRift runs the same way at any size. The smallest install is one Linux
host with its radios attached, such as a Raspberry Pi with an RTL-SDR:

<img src="docs/images/architecture/single-node.svg" width="960" alt="Single-node architecture: an RTL-SDR, a Wi-Fi adapter and an optional Bluetooth radio feed scanner containers on one Linux host, such as a Raspberry Pi; the scanners and the edge agent send detections and heartbeats to the Rust gateway, which passes them to the Python bridge on a private network; a browser reaches the dashboard through the gateway over HTTPS">

To cover more ground, put sensor nodes with whatever radios each site
needs in the field and point them at one central server, on your own
hardware or in the cloud. A node can be a Raspberry Pi, a mini PC or any
other Linux host. Each node signs in with its own API key, and the server
correlates what all of them see:

<img src="docs/images/architecture/multi-node.svg" width="960" alt="Multi-node architecture: three sensor nodes, a Raspberry Pi, a mini PC and a Linux server, with different radios each run scanners and an edge agent and send detections and heartbeats over HTTPS, with one API key per node, to the Rust gateway on a central server; the Python bridge there correlates all nodes, stores the data and serves one dashboard to operators' browsers">

In this release the one-line edge installer sets up only the heartbeat
agent on a remote host; it does not capture RF. Remote scanners are set
up by hand (see [src/sigrift/edge/README.md](src/sigrift/edge/README.md))
and were not part of the release soak.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the data flow in detail and
[QUICKSTART.md](QUICKSTART.md#sdr-on-a-different-host) for adding a remote
node.

The source is laid out as follows:

```
src/
├── sigrift/                       # Python package (PYTHONPATH=src)
│   ├── bridge/                    # FastAPI backend
│   ├── lib/                       # ML models, DSP, taxonomy
│   ├── tools/                     # CLI tools
│   └── edge/                      # Edge agents: heartbeat, RF and Wi-Fi scanners
└── gateway/
    └── crates/
        ├── sigrift-gateway-core/  # Shared library (axum, TLS, auth, MFA,
        │                          # proxy, ingest, audit). No licence code.
        └── sigrift-gateway/       # Community binary. Thin wrapper.

tests/
└── bridge/                        # Python tests
```

**Security boundary:** the Rust gateway handles TLS, authentication, MFA,
and rate limiting. Python handles application logic behind the proxy. See
[SECURITY.md](SECURITY.md) for details.

The community build contains **no licence verification, no signing keys,
and no tier-enforcement code** — it runs at community tier with every
feature available in the binary enabled. A separate commercial edition
layers additional features and their licensing.

## Supported hardware

- **Hosts:** Linux on amd64 or arm64, from a Raspberry Pi 4/5 to a mini
  PC or a server. Scanner capture needs native, rootful Docker. On macOS
  and WSL2, SigRift runs the dashboard only.
- **Set up automatically** by the source quickstart
  (`scripts/quickstart.sh`): one RTL-SDR receiver (RTL2832U) and one
  spare monitor-mode Wi-Fi adapter. The release installer runs the
  dashboard services only, with no scanners.
- **Started by hand:** a Bluetooth adapter (BlueZ). Its scanner is in the
  Compose stack but is never selected automatically.
- **Manual install:** HackRF One and USRP B200/B210 receivers, a SONOFF
  ZBDongle-E or ZBDongle-P for Zigbee, and `readsb` or `dump1090` for
  ADS-B.

The Pi 5 soak badge records the latest 24-hour hardware soak, on a
Raspberry Pi 5 with an RTL-SDR Blog V4 and a USB Wi-Fi adapter. It is
evidence for that setup, not a limit. Other hosts and receivers are
supported but not soak-validated. See
[Hardware support](INSTALL.md#hardware-support).

## Quick Start

On a native Linux host, connect an RTL-SDR receiver and/or a spare monitor-capable Wi-Fi adapter, then run:

```bash
git clone https://github.com/SigRift/SigRift.git
cd SigRift
scripts/quickstart.sh
```

The first run automatically selects ready local SDR/Wi-Fi hardware, prompts for an admin password and an environment preset, and builds the dashboard plus the selected scanners. Only SDR selection needs a classifier model. Setup protects the SSH/default-route Wi-Fi radio; if several spare adapters are suitable, choose one with `scripts/quickstart.sh --scanners=auto --wifi-interface=wlan1` (replace `wlan1` with your spare adapter). Bluetooth is not selected automatically.

Read any hardware preparation message before continuing. With no ready hardware, setup starts the dashboard and node-heartbeat agent only; a successful dashboard health check does not prove capture. Scanner tabs appear after live capture reports arrive. Plain retries preserve the selected devices and configuration. See [QUICKSTART.md](QUICKSTART.md) for preparation, retries and the Setup and capture checklist.

![Setup and capture checklist showing, per node and scanner, adapter readiness, capture reports and latest stored data for synthetic demonstration nodes](docs/images/features/setup-checklist-readme.png)

*The Setup and capture checklist keeps adapter readiness, live capture reports and stored data as separate checks (synthetic demonstration data).*

Once observations arrive, the frequency overview shows where activity clusters:

![SigRift frequency overview with fourteen populated bands of synthetic RF observations](docs/images/features/frequency-hero-readme.png)

*Synthetic demonstration data in the real application.* [View feature screenshots](docs/images/README.md#feature-gallery) for populated metrics, Wi-Fi discovery, alerts and known-frequency review.

For Docker Desktop or an intentional hardware-free install, use `scripts/quickstart.sh --dashboard-only` instead. This skips hardware discovery and model downloads and keeps that choice on plain retries. On a supported Linux host, `scripts/quickstart.sh --scanners=auto` enables or rediscovers hardware later; see [scanner setup and limits](QUICKSTART.md#enable-hardware-later).

Prerequisites: a running Docker Engine with Compose, `python3` 3.11+, `openssl`, `curl`, a free TCP port (default 8444), and storage for source-build dependencies, images and persistent data. The first build depends on host and network speed. See [QUICKSTART.md](QUICKSTART.md#prerequisites) for platform and hardware requirements. Pre-built application releases (v0.1.0 and later, with cosign-signed release files) install with `scripts/install-release.sh`, which runs the dashboard services only, with no scanners; see [Verifying a release](INSTALL.md#verifying-a-release).

**Remote access**, no port forwarding, no public DNS: deploy behind [Tailscale](https://tailscale.com) — 5-minute setup, MagicDNS hostnames, ACLs in the admin console. See [TAILSCALE.md](TAILSCALE.md).

Want to run bridge + gateway manually (for example on a host where Docker is too heavy, or for development)? See [INSTALL.md](INSTALL.md) §"Alternative: from-source single-host".

## Tests

For a disposable source-built stack with real browser and API checks, see
[End-to-end candidate run](CONTRIBUTING.md#end-to-end-candidate-run).

```bash
# Python
PYTHONPATH=src python3 -m pytest tests/bridge/ -q --timeout=30

# Rust
cargo test --workspace
```

## Edge nodes

`src/sigrift/edge/node_agent.py` is the heartbeat agent — it reports
node liveness and system metrics to the bridge so the dashboard
knows an edge node is alive. SDR classification on the edge is a
separate service (`sigrift.edge.rf_scan`, run by the in-stack
`scan` container on the default Compose stack).

To run a heartbeat agent on a remote SDR host, see
[QUICKSTART.md §"SDR on a different host"](QUICKSTART.md#sdr-on-a-different-host)
for the one-line installer, or
[INSTALL.md §"Adding an edge agent"](INSTALL.md#adding-an-edge-agent-same-host)
for the from-source path.

## Key Features

- Detection only: alerts, and never jams, blocks or transmits in
  response to what it detects
- Anomaly scoring against a learned baseline for each frequency
- A library of 82 threat signatures (75 active by default) for bands
  used by jammers, covert microphones, trackers, IMSI catchers and drones,
  to check activity against (band and signal-class hints, not device
  identification)
- Wi-Fi deauthentication and disassociation flood alerts
- Multi-node RF correlation
- Cross-layer SDR / Wi-Fi / Bluetooth / Zigbee correlation
- Known RF patterns: mark a frequency range (any modulation or one class,
  one node or all) as known to stop alerting on it, while detections and
  existing alerts stay available
- FHSS detection (frequency hopping analysis)
- Alerts to the dashboard, HMAC-signed webhooks and RFC 5424 syslog
- MFA/TOTP authentication (Rust-native, Fernet encryption)
- HMAC-SHA256 tamper-evident audit chain
- RSS-based geolocation
- Provider plugin system for extensibility
- Real-time WebSocket feeds (detections, alerts, spectrum)

<table>
  <tr>
    <td width="66%"><img src="docs/images/features/sdr-analytics-readme.png" alt="SDR dashboard with detection rate, unique classes, average confidence, active frequencies, a detection-rate timeline and class distribution from synthetic detections"></td>
    <td width="34%"><img src="docs/images/features/known-pattern-readme.png" alt="Mark RF signal as known dialog with a frequency range, any-modulation option, node scope and reason"></td>
  </tr>
  <tr>
    <td><em>SDR analytics: detection rate, classes, confidence and active frequencies.</em></td>
    <td><em>Marking an RF signal as a known pattern.</em></td>
  </tr>
</table>

*Synthetic demonstration data in the real application.* More in the [feature gallery](docs/images/README.md#feature-gallery).

Advanced features (TDOA geolocation, PHY-layer fingerprinting, protocol
fuzzing, SSO, STIX/TAXII, premium geolocation providers) ship only in
the commercial edition.

## Documentation

- [What SigRift detects, and what it doesn't](docs/detection-coverage.md) — Detection coverage and known limits
- [Application screenshots](docs/images/README.md) — Real UI with synthetic test data
- [ARCHITECTURE.md](ARCHITECTURE.md) — System architecture, data flow
- [SECURITY.md](SECURITY.md) — Security architecture, reporting
  vulnerabilities, env vars
- [TAILSCALE.md](TAILSCALE.md) — Recommended deployment behind
  Tailscale for zero-config remote access
- [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) — Hardening
  checklist for persistent installs
- [LEGAL.md](LEGAL.md) — Acceptable-use terms, jurisdictional guidance
- [CONTRIBUTING.md](CONTRIBUTING.md) — How to contribute

## Security acknowledgements

Thanks to these people for finding and reporting security issues in SigRift:

- [@courier6](https://github.com/courier6)
- [@datag00n](https://github.com/datag00n)
- [@TheGabeCodes](https://github.com/TheGabeCodes)

To report one, see [SECURITY.md](SECURITY.md).

## License

SigRift (community edition) is licensed under the **MIT License**. See
[LICENSE](LICENSE) for the full text. Private preview builds made before the
switch to MIT were licensed under AGPL-3.0-only (see [NOTICE](NOTICE)).

Copyright (C) 2026 Deepak Mahbubani

A separate commercial edition with additional features is available;
ask about it in [GitHub Discussions](https://github.com/SigRift/SigRift/discussions).

Use of SigRift is subject to the acceptable-use terms in
[LEGAL.md](LEGAL.md). Security vulnerabilities should be reported per
[SECURITY.md](SECURITY.md).
