# What SigRift detects, and what it doesn't

SigRift is an RF intrusion detection system. It listens, scores what it hears and raises alerts. It does not block or respond, and it never transmits in response to what it detects. This page lists what each sensor contributes, how alerts are raised, and the limits to know before you rely on it. It describes the community edition at v0.2.2.

A quiet dashboard does not prove that nothing is there. Use SigRift as one layer of monitoring, not as a guarantee.

## At a glance

| Sensor | What you get in the default setup | Automatic alerts | Main limits |
|---|---|---|---|
| SDR (RTL-SDR in the source quickstart) | Each signal is classified into one of 16 classes and scored against a learned baseline for its frequency | Through alert rules and watch bands | Spot frequencies, not continuous coverage. An RTL-SDR hears about 24 MHz to 1.7 GHz. The anomaly score alone does not reach the automatic-alert threshold with default settings |
| Wi-Fi (monitor-mode adapter) | An inventory of nearby networks, plus alerts on deauthentication and disassociation floods | Floods only | Other Wi-Fi anomalies need raw upload. A slow flood can stay below the threshold |
| Bluetooth (adapter, started by hand) | An inventory of Classic and BLE devices | No | Scored only with raw upload. Never alerts |
| Zigbee (SONOFF dongle, manual) | Zigbee networks and channel energy, through the API | No | Not in the Compose stack. No dashboard tab, no scoring |

## How detection works

1. **Sensors.** Scanners on each node capture RF, Wi-Fi, Bluetooth or Zigbee data. They send it over HTTPS to the gateway, using that node's API key.
2. **Baseline.** SigRift learns what is normal for each frequency (SDR), each network (Wi-Fi) and each device (Bluetooth). While a baseline is learning, scores are partly damped. For SDR the learning phase is the first 100 detections on each frequency; for Wi-Fi it is 50 observations per network; for Bluetooth, 30 per device.
3. **Anomaly score.** As each SDR detection arrives, the gateway gives it a score from 0 to 1 from its frequency's baseline: a new or rare signal class at that frequency, low classifier confidence, unusual power or SNR, an unusual time of day for that class, and a rarely used frequency. Scores of 0.3 or more are stored as anomalies. The bridge's fuller scorer, which adds IQ quality, spectral shape, modulation parameters, cross-sensor correlation and threat-signature matches, runs when the bridge stores an anomaly itself (the high-anomaly detections of summary uploads) and when an administrator re-scores stored anomalies.
4. **Alerts.** An SDR detection scoring 0.7 or more raises a warning alert automatically, and 0.85 or more a critical one. With an RTL-SDR and the default settings the live score stays below 0.7, so in practice SDR alerts come from alert rules and watch bands (see below). One default rule, "Rare Frequency Activity", fires at a score of 0.5. A Wi-Fi network with 50 or more deauthentication or disassociation frames in one upload raises a warning (see [Wi-Fi](#wi-fi)). The thresholds can be changed in the detection settings.
5. **Delivery.** Alerts appear in the dashboard's Alerts tab. They can also go to webhooks, signed with HMAC-SHA256 and retried, and to syslog (RFC 5424 over UDP, TCP or TLS). Email, SMS and SIEM connectors are commercial features.
6. **Triage.** Operators can acknowledge alerts and escalate selected anomalies into one alert. They can mark a frequency range as a known RF pattern, which stops alerts on it while keeping the data. Incidents move through open, investigating, escalated, resolved and closed, and record a resolution: confirmed threat, false alarm, inconclusive, known device or benign. TSCM sweep sessions and reports are also available.

## RF (SDR)

### What it detects

- **Signal classes.** The shipped classifier sorts each window of 8,192 IQ samples into one of 16 classes: noise, tone, AM, FM, ASK, PSK, QAM, FSK, GFSK, MSK, OFDM, LoRa (CSS), DSSS, ADS-B, analog FPV video and POCSAG. Classifications below 0.5 confidence are dropped (0.15 in the HackRF modes).
- **Unusual activity.** A new or rare class at a frequency, low classifier confidence, a power or SNR outlier, an unusual hour, or activity on a rarely used frequency raises the anomaly score.
- **Band hints, on demand.** Check a signal against the threat signature library. See [Threat signatures](#threat-signatures).
- **Your own rules.** See [Alert rules](#alert-rules).

### What it doesn't

- **It samples; it does not watch continuously.** The default scan list visits 43 frequencies between 27 MHz and 1.7 GHz. Each visit classifies one snapshot of 8,192 samples: about 4 ms of signal, about 2 MHz wide. With an RTL-SDR the scanner first waits 0.25 s for the tuner to settle. A transmitter between listed frequencies, or one that is on only briefly, can be missed. For receivers that can tune there, opt-in lists add 14 HF frequencies (`MLRF_EXTENDED_HF=1`) and 4 between 1.8 and 2.2 GHz (`MLRF_EXTENDED_UPPER=1`). The HackRF modes add 15 frequencies between 1.8 and 5.825 GHz; the USRP mode scans the RTL-SDR list, with the same opt-ins.
- **An RTL-SDR cannot hear 2.4 or 5 GHz.** Watching Wi-Fi, Bluetooth or drone-control bands as RF needs a HackRF, in the `hackrf` or `dual` capture mode, and that is a manual install (see [Hardware](#hardware)). The USRP mode does not visit those bands.
- **The classifier was trained only on synthetic signals.** It has not been validated on real-world captures, so expect misclassifications on live data (see the `v0.1.0-models` release notes). It has no class for GSM, DMR, P25, TETRA, DECT and many other protocols. Their signals are labelled with one of the 16 classes or dropped for low confidence.
- **The anomaly score alone does not raise alerts with default settings.** Classifications below 0.5 confidence are dropped, and the live score's weights then keep every RTL-SDR detection below the 0.7 automatic-alert threshold. Use the alert rules and watch bands, or lower the alert threshold in the detection settings.
- **New frequencies score lower at first.** Scores are partly damped while a frequency's baseline learns.

## Threat signatures

SigRift seeds 82 threat signatures in 12 categories, 75 of them active by default. The active ones, by category: covert microphones (12), jammers (9), remote controls (7), drone surveillance (7), data exfiltration (7), video transmitters (6), GPS trackers (6), unknown threats (6), body-worn transmitters (5), IMSI catchers (5) and surveillance infrastructure (5). Seven ship inactive: the 4 counter-surveillance devices (using one is not a threat, and frequency and class cannot tell one from other Wi-Fi), DECT and Bluetooth audio interception (passive, so it transmits nothing; a match could only be ordinary DECT or Bluetooth traffic) and the Sidewalk listening device (Sidewalk carries no audio, so a match could only be ordinary LoRa traffic).

In this release, signatures are not part of the live anomaly score: the gateway scores detections as they arrive without them. You can check a signal against the library on demand (the Threats tab, or `POST /api/signatures/threats/match`). When the bridge's scorer runs, a match with its required evidence adds to the RF anomaly's score (the signature-match dimension, weight 0.15). It runs when the bridge stores an RF anomaly itself (the high-anomaly detections of summary uploads, and the one-time backfill of an empty anomaly table) and when an administrator re-scores stored RF anomalies.

How a signature matches:

- **Frequency.** The detection's frequency must lie in the signature's range, widened by half the capture width (about 1 MHz), or by half the detection's bandwidth if that is known and larger. It is known when the bridge stores an RF anomaly from an upload (the node's value, or the bridge's estimate for the class) and when a match request gives `bandwidth_hz`; the one-time backfill, re-scoring and the Threats tab's Test Match have none. A signature with only a centre frequency matches within that distance of it.
- **Signal class, as a shipped class.** Each class is compared as the one of the 16 shipped classes it maps to, so FSK, GFSK and MSK do not match each other: GMSK and GSM count as MSK, DECT as GFSK, DMR and P25 as FSK, TETRA, Iridium and Sigfox as PSK, PMR446 as FM, and higher-order QAM and APSK as QAM. A GPS jammer's class is not checked, because no shipped class covers it. A check without a class matches any class.
- **Power is not used.** Detection power is not calibrated, so a signature's power range does not affect a match.
- **A match on frequency and class alone is a band hint.** It is reported as `low`, whatever the signature's nominal level, and adds nothing to an anomaly's score.
- **Some signatures need evidence.** A `requires:` tag names it. 24 active signatures need `frame-evidence`: a decoded Wi-Fi, Bluetooth, 802.15.4 or drone-link identity. Nothing supplies it in this release, so they do not match yet; Test Match lists them apart. 10 jammer-type signatures need `power-above-baseline`. When the bridge's scorer runs, a detection at least 6 dB above its frequency's stable baseline, and a clear outlier there (a z-score of 3 or more), supplies it. With 30 or more power samples at that frequency, the baseline is their median and the z-score the robust one (from the median absolute deviation); with fewer, the running mean and its z-score. A power rise shows a strong signal, not a jammer: a microwave oven near 2.45 GHz, a strong transmitter nearby, or a receiver it overloads looks the same. So such a match is reported as `medium` at most, and its reason names every signature whose band the frequency is in. Nothing is reported above `medium` in this release.
- **Ties are ordered predictably:** matches with evidence first, then band hints, then the higher score, the narrower range, the less severe level and the name.

Signatures are evaluated at the scan frequencies. 33 active signatures lie above 1.766 GHz, beyond an RTL-SDR, and two below 24 MHz: 125 kHz RFID and 13.56 MHz NFC. Five cannot be reached from any scan frequency, even with the capture width, and are useful only in Test Match.

**A match is a hint, not an identification.** Matching never looks at SSIDs, MAC address prefixes, BLE manufacturer data, drone Remote ID or cell identities. So a match labelled "IMSI catcher" or "drone" means "activity in a band such devices use". It does not mean such a device is present.

To use an inactive signature, open it in the Threats tab and choose Enable (or send `{"active": true}` to `PUT /api/signatures/{id}`). To let a signature match without its required evidence, remove its `requires:` tag (`PUT /api/signatures/{id}/tags`). At each start, shipped signatures you have not edited are updated to the release's definition; one you have edited or renamed is left as it is. The log names a renamed one at each start, and an edited one if the release changed its definition: as a warning on the start that applies the update, then as information.

## Alert rules

A new install starts with seven default rules, four of them on. You can edit, disable or delete them, and add your own. Rule conditions can use signal class, frequency, SNR, power, anomaly score, node, family, bandwidth and confidence, combined with AND or OR. The shipped scanner sends no bandwidth, so a condition on bandwidth uses the bridge's estimate for the detection's class and frequency, in a rule's Test too. Of the 16 shipped classes only tone, AM, FM, GFSK, OFDM and LoRa have an estimate; a detection of another class sent without a bandwidth never matches a bandwidth condition. Each rule has its own cooldown. Watch bands let you alert on activity in a frequency range.

| Default rule | Fires on | On a new install |
|---|---|---|
| High Power Anomaly | power above −20 dBm | on |
| Rare Frequency Activity | anomaly score 0.5 or more | on |
| LoRa Activity | class `lora-css`: LoRa links, Meshtastic, MeshCore, LoRaWAN and ExpressLRS among them | on |
| Unrecognised Class Label | family `UNKNOWN` with score 0.3 or more, that is a class name SigRift has no family for | on. Every class the shipped classifier outputs has a family, so only a model with other class names triggers it |
| Drone Signal Detected | class `fpv-analog` (analog FPV video) | off. Analog FPV video is common hobby traffic, so a match does not mean a threat |
| GPS Jammer Detected | class `gps-jammer` | off. It needs a model that outputs this class; the shipped classifier does not |
| Trunked Radio Activity | class `p25`, `dmr` or `tetra` | off. It needs a model that outputs these classes; the shipped classifier does not |

The rules API (`GET /api/alerts/rules/conditions`) gives each of these rules a `description` that says what it fires on, and the Condition-Based Alert Rules lists, in Admin → Alerts and in the dashboard's Alerts panel, show it under the rule's name. It is empty for rules from before v0.2.2 and for your own, and SigRift clears it when you change a default rule's conditions or logic; a change of name, severity, cooldown or Enabled keeps it. Ingest stores a class under its merged name, `dji-ofdm` as `ofdm` and `elrs` as `lora-css` for example, so a rule on the original name never matches.

SigRift adds the default rules only when no default rule is stored, so an existing install keeps its rules as they are. An install set up before v0.2.2 has all seven on, "Novel Signal Detected" in place of "Unrecognised Class Label", and "Mesh Network Detected" (`lora-css`, `oqpsk-dsss` or `sidewalk`) in place of "LoRa Activity"; its "Drone Signal Detected" also lists `dji-ofdm` and `elrs`. To make the same changes by hand, open Admin → Alerts and, under Condition-Based Alert Rules, choose Edit on the rule, change its name, conditions or Enabled box, and choose Save Rule. An install that has deleted every default rule gets the current set at its next start.

Cooldowns are kept in memory, so a restart resets them.

## Wi-Fi

### What it detects

- **An inventory of nearby networks.** The scanner puts a spare adapter into monitor mode and hops channels. It reads beacons and probe responses for SSID, security and channel, and records signal strength. Vendor lookup from MAC address prefixes needs an OUI database file that this release does not ship, so vendors are left blank.
- **Channel coverage.** 2.4 GHz channels 1–11 and 5 GHz channels 36–165.
- **Deauthentication and disassociation floods.** The scanner counts both frame types per network. A network with 50 or more in one upload (a 30 s summary window by default, or one raw batch) raises a `wifi_deauth_flood` warning, whatever its anomaly score. This works in both upload modes. A node raises at most one such warning per 300 s cooldown, however many networks a flood spoofs, and a network one node has alerted for is not alerted again by another node within that time. Roaming clients and access points that steer clients between bands send these frames too, so a few are normal. The threshold is the `wifi_deauth_flood_threshold` detection setting; 0 turns the alert off.
- **Anomaly scoring in both upload modes.** Each network is scored on 7 dimensions: evil-twin candidates (a BSSID advertising an SSID already known on another BSSID; it counts in the first upload where that BSSID uses the SSID), security downgrades, signal anomalies, deauthentication frames and retries, new networks, channel changes and client surges. In the default summary mode the scanner uploads one record per network per window, with that network's frame, client and deauthentication counts, and the scorer uses those counts. With `MLRF_SUMMARIZE=0` it uploads a record for every frame it captures instead. Scores of 0.4 or more are stored as Wi-Fi anomalies, and 0.7 or more raise an alert.

### What it doesn't

**Most score alerts need an evil twin.** A new BSSID's baseline learns for its first 50 uploads, and its scores are halved meanwhile, so a new BSSID stays at 0.5 or below. With the default dimension weights, a known network reaches 0.7 only in the one upload where the evil-twin term counts (a learned BSSID first advertising an SSID known on another BSSID), and only with a security downgrade as well and more besides: after a downgrade to Open or WEP, both strong deauthentication frames and a large signal jump, or three of deauthentication frames, a signal jump, a new channel and a client surge; after a smaller downgrade, nearly all four. The evil-twin term with any one of these, or with a downgrade alone, stays below 0.5. Without the evil-twin term, a known network tops out at 0.65: stored, but no alert. This holds in both upload modes.

**A slow flood can be missed.** A scanner that hops over both bands listens on each channel for 0.5 s about every 18 s, so it counts only the frames sent while it is there. Lower the flood threshold, or scan one band, for more sensitivity. A flood alone also adds at most 0.15 to a network's anomaly score, below the 0.4 needed to store an anomaly.

Also:

- Summary mode needs an edge scanner from v0.2.0 or later. An older edge sends no per-network count, so it raises no flood warning until it is upgraded.
- The Wi-Fi whitelist does not silence the flood warning, because a spoofed flood uses the real access point's BSSID. The threshold and cooldown apply to every network.
- 2.4 GHz channels 12–14 and all 6 GHz channels are not scanned.
- Automatic pcap upload on a Wi-Fi anomaly is refused for the in-stack scanner's key (see [LEGAL.md](../LEGAL.md) §4, "Wi-Fi capture scope").

## Bluetooth

- **Discovery.** The scanner finds Classic and BLE devices through BlueZ on the host (an HCI adapter, `hci0` by default). It is in the Compose stack, but setup never selects it automatically. You start it yourself.
- **Scoring only with raw upload.** In the default summary mode, devices are listed but not scored. With `MLRF_SUMMARIZE=0`, each scan is scored on 6 dimensions: spoofed identity, rogue device, RSSI anomaly, service change, BLE beacon spoofing and device surge. Scores of 0.4 or more are stored as Bluetooth anomalies.
- **No automatic alerts** in either mode.
- **The vulnerability check is a heuristic.** It compares a Bluetooth version with 10 entries for 7 known vulnerabilities: BlueBorne, KNOB, BLURtooth, SweynTooth, BIAS, BrakTooth and BLUFFS. A match needs a reported Bluetooth version, and the scanner reads none, so `GET /api/bluetooth/vulnerabilities` lists no CVEs for scanned devices. Its stored device rows carry no connection or service data either, so the remaining risk score reflects only address type and signal behaviour, and is near 'safe' for scanned devices. Two entries, SweynTooth and BrakTooth, carry placeholder IDs, not CVE numbers. The check does not examine the host's own BlueZ.
- There is no BLE detection of specific products, such as licence-plate cameras.

## Zigbee

A standalone scanner works with a SONOFF ZBDongle-E (EFR32MG21) or ZBDongle-P (CC2652P) coordinator. It runs energy scans and active network scans on channels 11–26, and its results are available through the API. It is not part of the Compose stack or the managed setup. It has no anomaly scoring and no alerts. Its dashboard tab stays hidden in this release because the scanner does not report capture health.

## Protocol decoding and decryption

- **LoRa and Meshtastic.** The bridge decodes LoRa frames and Meshtastic packets from IQ captures long enough to hold a whole frame. The scanner's classification window is too short, so decoding needs a longer IQ capture requested from the node. Meshtastic is the only protocol SigRift decrypts. It uses keys you supply and the public default-channel keys.
- **DMR and P25.** Decoders exist, but the shipped classifier never labels a signal DMR or P25, so they are not reached automatically. There is no DMR or P25 decryption. [LEGAL.md](../LEGAL.md) §4 has the full disclosure.
- **ADS-B.** Aircraft messages are decoded only when `readsb` or `dump1090` is installed next to the scanner. The default scanner image does not include either.
- **UAT.** A decoder exists in the library but is not wired into the scanner.

## Correlation, frequency hopping and location

- **Multi-node correlation.** The gateway counts detections that two or more nodes report within 5 s and 100 kHz of each other. In this release that does not change their anomaly score.
- **Cross-layer correlation.** SDR detections are linked with Wi-Fi, Bluetooth and Zigbee observations that occur within 500 ms. The check runs on every fifth detection batch from each node, not on every batch.
- **Frequency hopping.** Hop rate, hop set, bandwidth and dwell are estimated from detection records. Hops faster than the scanner revisits a frequency are not seen.
- **Location.** RSS multilateration needs at least two receivers at known positions. TDOA and AOA are commercial features.

## Hardware

| Hardware | How it is supported |
|---|---|
| RTL-SDR (RTL2832U), including the RTL-SDR Blog V4 and v3 | The source quickstart (`scripts/quickstart.sh`) selects one receiver with USB ID `0bda:2832` or `0bda:2838`. The release installer runs no scanners. The Blog V4 is soak-validated on a Raspberry Pi 5. |
| HackRF One | Manual scanner install through `hackrf_transfer`. Not in the default scanner image. |
| USRP B200/B210 | Manual install through UHD. Best effort, not in CI. N3xx/X3xx are untested. |
| Airspy, SoapySDR devices | Not supported. |
| Wi-Fi adapter | Any Linux adapter whose driver supports monitor mode with radiotap. Setup picks a spare adapter and protects the one carrying SSH or the default route. |
| Bluetooth adapter | A BlueZ HCI adapter, through the host's D-Bus. Started by hand. |
| Zigbee coordinator | SONOFF ZBDongle-E or ZBDongle-P. Standalone scanner only. |
| Hosts | Linux on amd64 or arm64, from a Raspberry Pi 4/5 to a mini PC or server. Scanner capture needs native, rootful Docker on Linux. macOS (Docker Desktop) and WSL2 run the dashboard only. Optional CUDA on amd64 with an NVIDIA GPU. |

Physical capture was validated in 24-hour soaks on a Raspberry Pi 5 with an RTL-SDR Blog V4 and a USB Wi-Fi adapter. That is what the "Pi 5 soak" badge records. Other receivers and hosts are supported but not soak-validated. See [INSTALL.md](../INSTALL.md#hardware-support).

The one-line edge installer sets up only the heartbeat agent on a remote host. Remote scanners are set up by hand and were not part of the release soak.

## Detection only

SigRift does not transmit in response to anything it detects. It does not jam, send deauthentication frames, block devices or contain clients. Alerts go only to the dashboard, webhooks and syslog.

The repository includes a developer tool that can transmit generated test signals through a HackRF (`src/sigrift/tools/signal_tester.py`). It is run by hand for testing, and nothing in the detection path calls it.

SigRift is not a network intrusion detection system. It does not inspect IP traffic for attacks.

## Trusting the record

- The audit log is an HMAC-SHA256 hash chain that you can verify (`GET /api/admin/audit/verify`). It shows tampering only by someone who does not hold `BRIDGE_AUDIT_KEY`. Quickstart writes that key to `.env`. If it is unset outside production mode, a key is generated into the data volume instead, and anyone holding the volume can then forge entries. See [SECURITY.md](../SECURITY.md).
- Webhooks refuse private and loopback addresses unless you allow them in `BRIDGE_WEBHOOK_ALLOW_HOSTS`.

## Found a gap?

If SigRift misses something this page says it detects, open an issue with the hardware, the setup mode and what you expected to see. Report security problems as described in [SECURITY.md](../SECURITY.md).
