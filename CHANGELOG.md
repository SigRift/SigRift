# Changelog

All notable changes to SigRift (community edition) are documented
here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.2] — 2026-12-21

This patch release, codenamed Solstice, closes a race in the edge agent
that could change another file's mode as root, stops the admin console
from showing stored webhook signing secrets, masks the tokens in webhook
URLs there except in the Edit form, adds a Rotate secret action for
webhooks, and stops ordinary Wi-Fi, Bluetooth and empty channels from
matching "critical" threat signatures. Many wrong labels, legends,
panels and counters on the dashboard are corrected: the Spectrum Viewer
shows only measured spectrum, five panels stay hidden while they have
nothing to show, `/metrics` counts detections, and the Bluetooth cards
and device list, the RF anomaly summary and the ML Advisor now read what
the servers send. Hourly totals now count every row of the hour, and the
Wi-Fi, Bluetooth and Zigbee stats count the last 24 hours. In the
default summary mode the bridge now scores Wi-Fi networks on the edge's
frame and client counts, so a Wi-Fi score alert can fire there, and the
Bluetooth vulnerability check no longer lists CVEs it cannot know. Most
leftovers planted in the RF scanner's data volume no longer block the
installers' lifecycle commands. New installs start with three default
alert rules turned off: two that need classes the shipped model never
outputs, and one that fires on hobby analog video; existing installs
keep their rules as they are. For people who train models, training now
runs on Apple GPUs (MPS).

Upgrade as for v0.2.1: run this release's `install-release.sh`, or
`git pull && scripts/quickstart.sh` in a source checkout. **Then re-run
`edge-install.sh` on each edge node** (see Upgrade notes).

### Added
- Training tooling (for people who train models; nothing changes for
  operators): `--device auto|cuda|mps|cpu` in
  `training/train_open_default.py`. `auto` picks CUDA, then Apple's Metal
  backend (MPS), then the CPU, and an accelerator that was asked for but
  is missing stops the run. CUDA and MPS train with fp16 autocast and a
  gradient scaler. MPS trains in one process only: in a multi-process run
  (`torchrun`), `--device mps` is refused and `auto` uses CUDA or the
  CPU.

### Changed
- **Threat signatures match on evidence, not on frequency alone.**
  Before, a detection inside a signature's range matched it whatever its
  class, so ordinary Wi-Fi at 2437 MHz matched 29 signatures, six of them
  critical, and an empty channel matched critical jammers. Signature
  matches appear in the Threats tab's Test Match and in the bridge's own
  anomaly scores; the gateway's live score never used them and is
  unchanged. Now:
  - A signature matches only inside its range (widened by half the
    capture width, about 1 MHz, or by half the detection's bandwidth when
    that is known and larger) and only when the signal class compares as
    the signature's. Each class is compared as the one of the 16 shipped
    classes it maps to. A GPS jammer's class is not checked, because no
    shipped class covers it, and a check without a class matches any.
    Power is no longer compared: the scanner reports uncalibrated dBFS
    and the signatures' ranges are in dBm.
  - A match on frequency and class alone is a **band hint**, reported as
    `low`. It says that something is active in a band such devices use,
    not that one is present, and it adds nothing to an anomaly's score.
    Before, almost any match raised the score the bridge computes, by up
    to about 0.2 with the default weights, so re-scoring stored RF
    anomalies now gives lower scores and can remove more of them.
  - 29 Wi-Fi, Bluetooth LE, 802.15.4 and drone-link signatures (24 of
    them active) need frame evidence, such as a decoded identity. Nothing
    in this release supplies it, so they do not match yet. The Threats
    tab marks them "Needs frame evidence".
  - 10 jammer-type signatures need the frequency's power to rise at least
    6 dB above its stable learned baseline, as a clear outlier there.
    This is checked when the bridge stores an RF anomaly itself (summary
    uploads) and when stored anomalies are re-scored. A microwave oven, a
    strong nearby transmitter or an overloaded receiver looks the same,
    so such a match is `medium` at most, and the anomaly's reason says
    what it saw and names the signatures that fit.
  - No match is reported above `medium` in this release, and 51 of the 75
    active signatures can match.
- **Seven threat signatures are now inactive by default:** the four
  counter-surveillance tools (OUI-SPY Detector AP, Flock-You Scanner AP,
  Mesh-Detect Scanner, AntiHunter Fox Tracker), because using such a tool
  is not a threat; DECT Phone Interceptor and Bluetooth Audio
  Interceptor, because interception transmits nothing; and Amazon
  Sidewalk Listening Device, because Sidewalk carries no audio. "Show
  inactive" in the Threats tab lists them, and Enable turns one back on;
  all but the DECT and Sidewalk ones also need frame evidence, so they
  still do not match.
- **Corrected threat signatures.** Four ranges: Spread-Spectrum Room Bug
  (902–928 MHz), 2.4 GHz Analog Video TX (to 2483.5 MHz), IMSI Catcher
  (2600 MHz LTE) (2620–2690 MHz, the band 7 downlink) and FPV Racing
  Drone (5.8 GHz) (5645–5945 MHz, the analog FPV bands and the HackRF
  scan's 5660 MHz centre; it was 5725–5875 MHz). Three levels, now
  `low`: Narrowband Carrier (Beacon), Anomalous ISM 915 Burst and FHSS
  Unknown Protocol. 36 descriptions, among them false claims about
  TETRA, FirstNet, passports and payment cards; the wide jammer ranges
  now say what else uses them.
- **Existing installs get the new threat signatures at the first start.**
  Shipped signatures you have not edited are updated in place. Those you
  edited or renamed are left as they are, and those you created are never
  touched. Nothing is deleted. At each start the log names a renamed one,
  and an edited one if this release changed its definition (as a warning
  on the start that applies the update).
- Threats tab: Test Match asks for a frequency, offers the 16 classifier
  classes instead of free text, drops the unused power field, and lists
  the signatures that need evidence a test cannot supply. Signatures can
  be enabled and disabled, and shipped ones offer Disable instead of
  Delete, since a deleted one returns at the next start. Admin → Scorer
  Weights no longer highlights the signature row or pins it first.
- Threat signature API: `GET /api/signatures/threats/list` takes
  `include_inactive`; `PUT /api/signatures/{id}` accepts `active`; `POST
  /api/signatures/threats/match` returns `needs_evidence` and, per match,
  `match_kind`, `reported_level`, `evidence` and `requires`
  (`threat_level` stays the signature's own level, `power_dbm` is
  accepted and not used, and a request without `freq_hz` now gets no
  matches and a `note` that it is required); `POST
  /api/signatures/threats/seed` also returns `reconciled`;
  `/api/signatures/stats` adds `threat_inactive_count` and
  `threat_needs_frame_evidence_count`. `seed` is kept for shipped
  signatures: creating or editing another signature with that `source`
  stores `manual`.
- **New installs start with three of the seven default alert rules off
  and two others renamed.** "GPS Jammer Detected" and "Trunked Radio
  Activity" need classes the shipped 16-class model never outputs
  (`gps-jammer`; `p25`, `dmr` or `tetra`), so they could not fire. "Drone
  Signal Detected" fired on every analog FPV video (`fpv-analog`)
  detection, which is common hobby traffic. All three are now added
  disabled. "Novel Signal Detected" is now "Unrecognised Class Label": it
  fires on family `UNKNOWN`, a class name SigRift has no family for,
  which only a model with other class names produces. "Mesh Network
  Detected" is now "LoRa Activity" and matches `lora-css` only; with the
  shipped model it never matched anything else. "Drone Signal Detected"
  no longer lists `dji-ofdm` and `elrs`, which ingest stores as `ofdm`
  and `lora-css`, so they never matched. Each default rule now has a
  description that says what it fires on or which classes it needs. The
  Condition-Based Alert Rules lists in Admin → Alerts and in the
  dashboard's Alerts panel show it under the rule's name, and `GET
  /api/alerts/rules/conditions` returns it as `description` (empty for
  other rules). Saving a default rule with new conditions or logic clears
  its description, since it no longer says what the rule fires on; a
  change of name, severity, cooldown or Enabled keeps it. See
  `docs/detection-coverage.md`. **Existing installs keep their rules
  exactly as they are:** SigRift adds the default rules only when no
  default rule is stored, so an upgrade changes none of them, and their
  rules have no description. To make the same changes by hand, open Admin
  → Alerts, choose Edit on the rule under Condition-Based Alert Rules,
  untick Enabled or change its name or conditions, and choose Save Rule.
  A rule's alerts, webhook payloads included, carry its name
  (`rule_<name>`), so after a rename update any receiver that matches on
  it. An install that has deleted every default rule gets the new set,
  the three disabled rules included, at its next start.
- **Five panels stay hidden while they have nothing to show.** Cross-Node
  Correlation is shown once two or more nodes have reported detections in
  the last 4 hours, and then stays until the page is reloaded. Before it
  is shown it asks only for the clusters, and for nothing at all while
  fewer than two nodes are registered. The Wideband Monitor and Detected
  Peaks are shown once a node running the optional spectrum sweeper has
  posted a wideband snapshot, and hidden again if no snapshot is left;
  until then they ask only for `/api/spectrum/monitor`, and no longer
  tell you that edge nodes must POST to `/api/spectrum/snapshots`. TDOA
  Geolocation and the Wi-Fi tab's Device Clusters, which nothing in this
  edition fills, are hidden. A hidden panel is not shown, and its badge
  and placeholder text are not either.
- The Spectrum Viewer's band list now has the heading "Known bands in
  view": it lists the entries of a fixed table of known bands that
  overlap the tuned range, not signals that were detected. The API
  reference describes the list in `/ws/spectrum` the same way, gives the
  `node_poll` status message there, and says under
  `/api/spectrum/connect` that a `node_poll` connection has no live
  spectrum.
- Admin → Notifications: each webhook has a **Rotate secret** action.
  After a confirmation it gives the webhook a new signing secret and
  shows it once, in the same dialog as a new webhook's secret. Deliveries
  are signed with the new secret at once, and failed deliveries waiting
  for a retry are dropped, as when a webhook's URL changes. The API is
  `POST /api/admin/webhooks/{id}/rotate-secret` (admin only, like the
  other webhook routes); it returns the secret once as `signing_secret`,
  and the audit log records the rotation as `admin_rotate_webhook_secret`
  without any secret. Restoring a configuration snapshot taken before a
  rotation puts the old secret (and the webhook's URL at the time) back;
  the restore confirmation now says so.
- The dashboard, login and startup pages, the admin console's browser tab
  and the browser notification title say SigRift instead of "The Bridge",
  as do the titles, sidebars and footers of the help pages (their text
  still calls the backend the Bridge). The help pages drop a "v4.0.0"
  label that matched no release. Saved browser preferences are kept.
- The anomaly legend shows the weights the gateway actually scores with
  at ingest (ten dimensions, three of which need IQ samples and score 0
  there) and its real learning damping (25% off every dimension except
  `novel_class`), instead of six hard-coded weights and "dampened 50%".
  It notes that Admin → Scorer Weights sets the bridge's re-scoring
  weights, not these.
- The Signal Browser's badge counts the classes it lists and the classes
  the shipped classifier outputs (57 and 16 today), read from the
  taxonomies when the page is served, instead of "40 classes". The API
  reference and deployment guide no longer give a 40-class figure.
- Uploaded IQ in the Deep-Dive is badged "Uploaded IQ capture (node …)"
  instead of "Real Captured Waveform": any key allowed to act for a node
  can upload samples, synthetic ones included.
- Training tooling: `--num-workers` now defaults to each training
  process's share of the usable cores, from 4 up to 16 on CUDA and up to
  6 on MPS, where the GPU sets the pace (4 on the CPU, as before).
  Workers persist between epochs with two batches queued each, epochs are
  split into whole batches (each worker's share used to end in a short
  batch of its own), and multi-process runs on the CPU use gloo. The
  model metadata gains a `device` key. ONNX export traces a CPU copy, so
  the graph does not depend on the training device.
- **The bridge now answers `GET /api/bluetooth/stats` and `GET
  /api/bluetooth/devices`**, as it already did for Wi-Fi; the gateway
  answered them with fields the dashboard does not read (see Fixed). The
  bridge's stats replace the gateway's `total`, `by_type`, `recent_1h`
  and `unique_addrs`: they count the devices heard in the last 24 hours
  (`total_devices`, `type_breakdown`, `top_manufacturers`; the nodes in
  `active_bt_nodes` are those of the last hour) and give `ble_count`,
  `classic_count` and `anomaly_count` (the active anomaly queue, score
  0.3 and up). The device list has one row per device heard in the last
  `hours` (new, 1 to 2160, default 24), newest first, with
  `avg_rssi_dbm`, `observation_count`, `node_ids`, `service_uuids` and
  `last_seen` in UTC. `offset` is no longer read, the default `limit` is
  100, and a `limit` above 500 is refused (422).
- **The Wi-Fi, Bluetooth and Zigbee stats count the last 24 hours**,
  hourly totals included (`/api/wifi/stats`, `/api/bluetooth/stats`,
  `/api/zigbee/stats`). They read only the raw rows before: the last one
  to two hours for Wi-Fi, four to five for Bluetooth and Zigbee.
- Wi-Fi uploads (`POST /api/wifi/ingest` and `/api/wifi/ingest-summary`)
  accept only a MAC address (six hex pairs, separated all by `:` or all
  by `-`, in any case, stored as sent) or an empty value as a network's
  `bssid` or a frame's `client_mac`. Any string was stored as a network
  key before. Found in a CodeQL review.
- `scripts/release_notes.py` renders a release's notes from its section
  of this file: the summary, the Upgrade notes and the fixed install,
  upgrade, artefact and image sections. A test renders them for the
  declared version, so a missing or malformed section fails before the
  tag.

### Fixed
- **Hourly Wi-Fi, Bluetooth and Zigbee totals kept only part of each
  hour.** The periodic cleanup turns raw rows into hourly totals and
  then deletes them, every 30 minutes by default. It deleted part of an
  hour, and the next pass replaced that hour's total with one computed
  from the rows still there. For a network or device heard all the time,
  an hour's total kept half of its rows at best and almost none at
  worst, depending on the minute at which the passes ran; one heard for
  only a few minutes often kept its full count. Every release so far did
  this. It made `frame_count` too low in `/api/wifi/networks`,
  `/api/wifi/channels`, `/api/wifi/timeline` and the Wi-Fi network
  export, and `observation_count` in `/api/bluetooth/devices/{addr}`,
  which also counted the rows two to four hours old twice. With the
  default summary upload the dashboard shows none of these numbers (its
  Channel Utilization chart compares channels by them), and nothing
  reads the Zigbee totals yet. An hour is now rolled up once it is over,
  its raw rows are deleted as a whole in the same pass, and a stored
  total is never replaced by one that counts fewer rows; raw rows stay
  up to an hour longer for it. Totals stored by an earlier release stay
  as they are, except the hour that release had partly rolled up (see
  Upgrade notes): the rows behind the others are gone. The maintenance
  tasks `purge_wifi_metadata`, `purge_old_data` and `full_cleanup` roll
  up the hours they delete in the same way, and `aggregate_wifi` takes
  whole hours that ended at least two hours ago.
- **Other stored summaries also shrank when raw rows aged out.** The
  FHSS summary of an hour, the RF detection summaries and the hourly
  detection aggregates were computed again from the raw rows still there
  once the raw purge had taken part of their hour, and replaced with the
  smaller count. A stored summary is now never replaced by one that
  counts fewer rows. For a node on the older summary protocol, an hour
  keeps the larger of the node's own count and the count of its
  high-anomaly detections, which are counted apart, so such an hour can
  still read low.
- **The Wi-Fi and Bluetooth reads counted an hour twice while it was
  both rolled up and still in the raw rows**: between the roll-up and
  the purge, after a purge that failed, and after the `aggregate_wifi`
  task, which copies without deleting. The lists, details, timelines and
  Channel Utilization now count each row once and read the raw rows and
  the totals at one moment, and a timeline counts the hour its window
  starts in.
- The daily Bluetooth and Zigbee device lifecycles counted only the raw
  rows of each day, so a day's discovery count lost the hours already
  rolled up. They now count the whole day, a day's count is never
  replaced by a smaller one, and a failed daily roll-up is logged as a
  warning, not at debug level.
- An IQ capture session was made from the captures its hour had when the
  first pass ran, and never completed. It is now made once its hour is
  over, and a session stored from part of an hour is completed in place.
- A roll-up or purge step of the periodic cleanup that failed skipped
  every later step, and several such errors were logged only at debug
  level. Each step now runs on its own, a failure is logged as a
  warning, and the `scheduled_full_cleanup` job shows as failed with the
  names of the failed steps, keeping the counts of those that worked.
- **The Bluetooth cards and device list did not read what the gateway
  sent.** The Bluetooth tab's Total, BLE, Classic and Anomalies cards,
  Summary's Bluetooth Devices and BT Anomalies counts and the Bluetooth
  tab's badge showed `--`, and the ML Advisor said that Bluetooth
  scanning was not active. The device list had one row per sighting:
  devices repeated, the badge counted rows, the type filter did nothing
  and Services was always `--`. The bridge now answers both routes (see
  Changed), and the list shows each device heard in the last 24 hours
  once, newest first. Every release so far did this.
- **The RF anomaly summary always said 0 families and 0 nodes.** The
  gateway's summary sent neither count. It now sends `unique_families`
  and `unique_nodes`, and like the bridge it no longer counts anomalies
  marked `stale-resolved`, which can lower its totals and
  `active_anomalies` in `/api/detections/stats`.
- **The ML Advisor in Admin counted 0 classes and 0 detections**, and
  its advice started from that: it read fields that neither server
  sends. It now reads the class distribution both send, and its anomaly
  advice uses the active anomaly count; the dismissal-rate advice is
  gone, since no server reports dismissals.
- **Wi-Fi networks in summary mode were scored as one frame from no
  clients.** Every summary counted as a single frame, so its score was
  multiplied by 0.4, stored anomalies showed `frame_count` 1 and
  `client_count` 0, and a network's client-count baseline never learned.
  The bridge now scores each summary on the edge's frame and client
  counts. Scores of 0.4 or more are stored, and 0.7 or more raise a
  Wi-Fi alert, in summary mode too (see Upgrade notes). Detection
  coverage now describes Wi-Fi scoring for both upload modes; it said
  that raw-mode evil-twin candidates never reach 0.4, which was wrong.
- **The Bluetooth vulnerability check listed CVEs that scanned devices
  may not have.** With no reported Bluetooth version it guessed one from
  the device type (4.0 for BLE and dual-mode, 3.0 for Classic), so every
  scanned device was listed with CVEs and every Classic device was
  flagged as a deprecated version. It now lists CVEs only for a reported
  version. No scanner reports one, so `/api/bluetooth/vulnerabilities`
  lists none for scanned devices, and its summary's `cve_frequency` and
  `critical_devices` are empty. Several entries now follow NVD: KNOB
  covers BR/EDR up to 5.1, BIAS up to 5.2, BLURtooth starts at 4.2,
  BLUFFS is BR/EDR only, and CVE-2017-0781 and CVE-2017-0782 are remote
  code execution in Android's Bluetooth stack, no longer matched for
  BLE-only devices. SweynTooth and BrakTooth still carry placeholder
  IDs, not CVE numbers.
- **Re-scoring stored anomalies blocked the bridge.** The RF rescore and
  its simulation, the inline and bulk re-evaluation of RF and Wi-Fi
  anomalies, the two maintenance re-evaluate tasks and the scoring of
  each summary upload's anomalous detections ran on the bridge's event
  loop; they now run in a worker thread. `POST
  /api/admin/rescore-rf-anomalies` also held the database write lock
  from its first write to its end, so the gateway's writes waited and
  could fail; it now scores first and writes in one transaction. A row
  the gateway refreshed meanwhile is left as it is and counted in a new
  `skipped` field of the response and the audit entry, which the admin
  console shows.
- **Leftovers in the RF scanner's data volume no longer block the
  lifecycle commands.** Code in the RF scanner's container can write to
  `edge_data`. Hundreds of `.sigrift-restore-*` or `.sigrift-replaced-*`
  directories there made every lifecycle command fail, because the list
  passed between the installer's steps outgrew the limit for one
  argument. The installers now list at most 32 per volume and kind, plus
  the ones a command asks about, and report the rest as "and N more". A
  FIFO, a device or a very deep tree made every source restore point
  fail; a restore point now skips them in `edge_data`, records the first
  100 and prints how many it skipped, while `bridge_data`,
  `bridge_secrets` and the PKI copy stay strict. Removing a very deep
  tree no longer reopens it from the top at each level. A
  `.sigrift-restore-*` directory that no journal names is now removed by
  `--rollback --finish`, which the refusal it causes now names as the
  next step. Sizes of kept copies past the walk cap show as "at least"
  in `--status`, `--list-snapshots` and the upgrade's space check.
- **A bridge that could not write the generated admin password still
  created the admin.** Outside production, with no users and no
  `BRIDGE_ADMIN_PASSWORD`, the bridge generates the first admin's
  password and shows it only in `/tmp/sigrift-admin-pw`. When it could
  not write that file (another user's file at that name in a shared
  `/tmp`, or a full disk), it created the admin anyway, with a password
  nobody had seen and a forced change at first login, and logged
  `Password written to None`. Nobody could sign in, and restarting did
  not help, since the bridge seeds an admin only while no user exists. It
  now creates no account and refuses to start, naming the file and the
  error: set `BRIDGE_ADMIN_PASSWORD` and start it again. Installs made
  with `scripts/quickstart.sh` or `install-release.sh` always set
  `BRIDGE_ADMIN_PASSWORD` and never took this path. An admin locked out
  this way by an earlier version can be given a password as
  TROUBLESHOOTING.md "Admin password lost" shows (Option A).
- **Admin → System → Active Sessions always said "No active sessions".**
  The card read the bridge's own response shape, but the gateway serves
  `/api/admin/sessions` and answers with a plain list. The card now reads
  that list (and still reads the bridge's shape) and shows each session's
  user, role, token prefix, creation and expiry. It does not show the
  session's address or browser.
- **A new webhook's signing secret was never shown.** The create response
  is the one meant to show it (the list never returns it), but the admin
  console dropped it, so a receiver could not check the
  `X-Bridge-Signature` header. Creating a webhook now opens a dialog with
  the secret, a Copy button and how the signature is formed; it stays
  open until the admin confirms that the secret is stored, as for a new
  API key.
- **The Incidents tab's Escalated and MTTA tiles never showed a value.**
  `/api/incidents/metrics` returned no escalated count, so the Escalated
  tile always read 0 and the total left escalated incidents out; MTTA was
  never computed, so its tile always read "--". The metrics now return
  the count in every state, a total over all of them, and `mtta_hours`:
  the mean time from an incident's creation to the first action on its
  timeline (an assignment, state change, note, evidence, escalation,
  resolution or closure; a linked detection does not count). It is
  computed from the existing timeline, with no schema change. Escalated
  incidents now also count in the Incidents tab badge, and an MTTR of
  exactly zero is shown as such.
- **Most of the Threats tab's stat row never filled.** The "Threat Sigs"
  tile and the category line showed "--" and the four level tiles 0,
  because `/api/signatures/stats` did not return the fields the tab
  reads. It now returns `threat_count`, `by_threat_category` and
  `by_threat_level`, counted over the active signatures. The tile is now
  labelled "Active Threat Sigs", and a line below gives the active,
  waiting-for-evidence and inactive counts.
- **The Deep-Dive called a new class "expected".** Its Baseline
  Comparison said "Match — expected at this frequency" for a class the
  scorer had just found new at that frequency: it compared the class with
  the whole network's 24 h class list, which includes the anomaly's own
  detection. It now says "New class at this frequency" when the anomaly's
  `novel_class` dimension is 0.5 or more, and otherwise whether the
  network saw the class in the last 24 hours. The investigation checklist
  no longer passes every stable or missing baseline as "matches
  baseline": a learning baseline still gets a warning, any other is
  graded by the anomaly score, and a detection without a score says so.
- **The Summary tab flagged the scanner's own frequencies.** Its
  frequency panels called 225–400 MHz "UHF Mil" and flagged the scanner's
  own 315 MHz and 390 MHz scan centres as "Military band activity"; 31
  more centres in the scanner's scan lists (HF, CB, ADS-B, GSM 900,
  Inmarsat, 3.5 GHz and others) were flagged "Unregistered band"; and on
  a one-node install every frequency was a "Single-node sighting" once
  more than three were active. 225–400 MHz is now "UHF 225–400 MHz" with
  no reason attached, the GPS ranges read "1575 MHz (GPS L1 band)" and so
  on, every centre in the scanner's scan lists falls in a named band, and
  single-node sightings are flagged only when more than one node reports.
  The panel's help text no longer claims it shows anomaly scores.
- **The Spectrum Viewer showed spectrum frames that were never
  measured.** Every viewer socket ran its own loop that sent five frames
  a second of random noise around -60 dB, whatever the connection. On an
  rtl_tcp connection these frames were mixed in with the real ones; on a
  node reached through its HTTP status service they also had -20 dB peaks
  at the node's scan-list frequencies in view, and were all the viewer
  showed, under a "Streaming" badge. Frames now come only from the
  rtl_tcp stream. A viewer of a node without rtl_tcp gets one status
  message, "This node does not expose rtl_tcp; no live spectrum", which
  the panel shows in place of a plot, with the badge "No live spectrum".
  The badge reads "Streaming" only while frames arrive: it drops back to
  "Connected" when the socket closes or no frame has come for 5 seconds.
- **`sigrift_detections_total` on `/metrics` was always 0.** Nothing
  added to it, and detections are ingested by the gateway, which the
  bridge's counter never saw. It now counts the new detections stored
  since the bridge process started, when they reach the bridge's
  post-ingest processing (alert rules, watch bands, webhooks): those the
  gateway ingests and hands to the bridge, and those the bridge stores
  itself (summary uploads' high-anomaly detections, and a bridge run
  without the gateway). A detection sent again counts once. One the
  gateway could not hand over (its queue was full, or the bridge was down
  for all three attempts) is not counted; the gateway's `/health` counts
  those under `post_ingest_hooks`. The metric keeps its name, type
  (counter) and labels (none); its help text now says what it counts.
  Like any Prometheus counter it starts at 0 when the bridge starts and
  never decreases while it runs, so read it with `rate()` or
  `increase()`.
- **Alert rules with a bandwidth condition now fire.** Rules were checked
  without the detection's bandwidth, so a condition on `bandwidth_hz`
  never matched. Ingest and the rule's Test now use the bandwidth the
  node sent or, since the shipped scanner sends none, the bridge's
  estimate for the class and frequency. Of the 16 shipped classes only
  tone, AM, FM, GFSK, OFDM and LoRa have an estimate; a detection of
  another class sent without a bandwidth never matches a bandwidth
  condition.
- **A threat signature created in the Threats tab was never listed or
  matched.** The New Signature form sent the category, level, range,
  timings and powers only as tags, so the stored signature had no
  category. The form now sends them as fields that `POST
  /api/signatures/` stores and validates (422 naming the field), and
  shows the bridge's reason when it refuses one. Signatures created with
  the old form are not repaired: create them again.
- **Importing signatures dropped their threat fields**, so an imported
  threat signature never appeared in the Threats tab or matched, and an
  id already in the library failed with a 500 after the records before it
  had been stored. `POST /api/signatures/import` now keeps and validates
  the threat fields (422 naming the record and the field), answers 409
  for an id already present or given twice, and stores nothing when it
  refuses an import. A record without a name, protocol or signal class is
  still skipped, not refused; `imported` counts the records stored.
  Signatures imported by an earlier version did not keep their threat
  fields: delete them with `DELETE /api/signatures/{id}`, then import
  them again. A copy of a shipped signature is stored with source
  `import`, and inactive when the library has the shipped one, so a full
  export from another install does not double the list.
- **A shipped signature credited the Raven gunshot sensor to
  SoundThinking.** Raven is reportedly a Flock Safety product. The
  signature is now "Raven Gunshot Sensor (BLE)". An upgrade renames it in
  place unless you edited it; to take the new name then, delete the
  edited one with `DELETE /api/signatures/{id}`, and the next start adds
  it under the new name.
- The Cross-Node Correlation panel never loaded: nothing started it, so
  its figures stayed "--" and its range and Refresh buttons did nothing.
  It now polls every 30 s while the SDR tab is open and two or more nodes
  are registered (see Changed for when it is shown); a single-node
  install never asks. The lit range button is the 4 h range it asks for,
  not 1 h. Its range buttons and cluster cards had no styling, and its
  timeline was labelled in UTC beside cards in local time. The cards now
  look like the rest of the dashboard and the timeline shows local time;
  `GET /api/detections/correlations/timeline` gained `timestamps`, the
  start of each slot, next to the unchanged UTC `time_labels`.
- The Wideband Monitor's node list stayed at "All Nodes": it read a
  `nodes` field that `GET /api/nodes/` does not return.
- Threats tab: the list sorted levels alphabetically instead of by
  severity; a renamed shipped signature came back as a duplicate at the
  next start (a rename is now refused with 409). Tied matches came in
  database order, and once a library held 10,000 signatures newer than
  the shipped ones, the next start added every shipped signature again.
- The operations guide said that every detection is compared with the
  threat signatures at ingest, and described a `signature_matches` table,
  automatic incidents and `/api/threats/*` paths. The gateway compares
  none, and the table, the automatic incidents and the paths do not
  exist. The guide now describes the library as it works. Its incident
  lifecycle now lists the `escalated` status and says that any status can
  be set at any time.
- Detection coverage now says that each scan visit classifies one
  snapshot of about 4 ms, that the USRP mode scans the RTL-SDR list (so
  only a HackRF watches 2.4 and 5 GHz), and that the vendor database for
  Wi-Fi MAC prefixes is not shipped.
- The bridge logged "OUI database not found" at every MAC vendor lookup.
  It now looks for the file once and logs its absence once.
- Eight labels in the scanner's source named the wrong service (151.625,
  154.57, 169.445, 446.0, 467.5625, 769.0, 1381.05 and 1800.0 MHz).
  Nothing displays them and the frequencies are unchanged, so no node
  needs updating for this.
- The Spectrum Viewer's plots were measured while their tab was hidden,
  so they opened stretched to about three times their height, with
  blurred labels, until the window was resized. They now take their
  panel's size when it is shown, their first and last frequency labels
  are no longer cut off, and a new connection starts from an empty plot.
- On a phone-sized screen the dashboard's tables ran past the edge of
  their cards, and the whole page had to be scrolled sideways to read
  them. Each table now scrolls inside its card, and a few buttons and
  tiles wrap instead of running off the edge. In the admin console a wide
  table, or the training accuracy chart, stretched the whole page; it now
  stays inside its card. The dashboard's Alert settings, Known RF
  patterns and "Mark as known" dialogs open in the middle of the window,
  not in its top-left corner.
- The Spectrum Viewer shaded each known band in view zero pixels wide,
  and did not mark a listed band centred outside the plot. Each band is
  now shaded across the part of its width in view. Disconnect now also
  cancels a reconnect already scheduled, and each Connect gets its own
  ten reconnects.
- The 9 key opened Summary instead of a tab (it named a tab the dashboard
  does not have). It now opens Incidents, and the shortcut overlay lists
  the tab each number key opens.
- The webhook form suggested a Slack URL and a "Slack #alerts" name.
  Deliveries are a generic JSON body signed with HMAC-SHA256, which Slack
  rejects, so such a webhook only ever logged failures. The form now
  suggests a generic receiver and says that Slack, Teams and Discord need
  a relay. The payload is unchanged.
- Admin → Config Versions: with "Ignore timestamps" or "Ignore metrics"
  on, a compare failed when a node's ID was `hasOwnProperty`. Two
  snapshots stayed on "Loading", and a compare with the current
  configuration reported that it could not create the current snapshot
  and left its temporary "(temp compare)" snapshot behind. A node whose
  ID was `__proto__` was left out of the comparison. Both now compare
  like any other node.
- Names every JavaScript object inherits (`__proto__`, `constructor`,
  `toString`) still went missing silently in some dashboard lists: node
  lists in the detection feed, anomaly groups and the Deep-Dive's node
  checks, the RF anomaly, IQ capture and Wi-Fi anomaly filters (an SSID
  is whatever a nearby transmitter broadcasts), the Unacked Critical
  card's node count, and the signal activity plot's colours and legend.
  They are now listed and counted like any other name.
- `/api/health` logs a warning when it cannot list the nodes that still
  use raw ingest. It still answers, with an empty `raw_ingest_nodes`; it
  used to drop the list without a word. Found in a CodeQL review.
- Training tooling: CPU runs no longer warn about CUDA autocast; periodic
  DDP checkpoints are saved without the `module.` prefix and v0.2.0's
  load again; a scaler state saved by a CPU run no longer breaks resuming
  on a GPU; on macOS, closing a trainer no longer waits 5 s per
  data-loader worker. INSTALL.md named torch 2.12.0 for the CUDA wheel;
  the lock pins 2.13.0.
- The MFA panel showed no remaining backup codes for MFA users behind
  the gateway, whose `/api/auth/me` always reported 0; it now reports
  the real count.
- The RF Deep-Dive showed no power for any detection (it read
  `power_db`; the servers send `power_dbm`) and no super-family for
  most.
- The detection feed dropped every live update: it expected a message
  shape neither server sends, so only its 8-second poll updated it. It
  now takes the gateway's detections and refetches when the bridge
  announces a stored batch.
- The deployment guide's table of the endpoints the gateway serves
  itself listed one it does not serve and missed others.
- Raw Wi-Fi uploads: a network's SSID and security now come from its
  first beacon or probe response, and its channel from the most common
  channel of its beacons and probe responses, not from the batch's first
  frame. A batch that began with a data frame on an adjacent channel
  missed a security downgrade, scored a channel change that did not
  happen and added that channel to the network's learned channels. The
  edge's Wi-Fi scanner takes a network's channel, band and width the
  same way in its summaries, once it runs this release (see Upgrade
  notes).
- Bluetooth raw-upload scoring (`MLRF_SUMMARIZE=0`) reported a spoofed
  identity when BlueZ resolved the real name of a device it first listed
  under its address alias (the address with `-` for `:`), or the other
  way round. The alias is no longer taken as a name, and the Bluetooth
  scanner no longer stores it or `<unknown>` as a device name.
- The bridge's proxy to upperCrust returned a 500 with a traceback when
  a forwarded header (`X-API-Key`, `Content-Type`, `Content-Encoding`,
  `Authorization`) or the query string held bytes that are not UTF-8.
  They are now forwarded as latin-1. A request the proxy cannot send
  (such as one with a non-ASCII query string) falls back to the bridge's
  own route, as does a query that upperCrust refuses; upperCrust's
  answer to a batch upload is passed back as before.
- With raw Wi-Fi uploads (`MLRF_SUMMARIZE=0`), a network's client count
  in the network list and detail added up each hour's clients. It now
  counts each client once since the network was first heard.
- A Wi-Fi hourly total now keeps its tenant, and raw Wi-Fi rows without
  a channel or band are rolled up into one total instead of overwriting
  each other.
- A plain `--import` (without `--replace`) now records the copy it
  keeps, so the next successful upgrade removes it, as it already did
  after `--import --replace`.
- A re-run of `scripts/quickstart.sh` whose startup check failed still
  recorded a successful re-run and pruned old restore points; both now
  happen only after the check passes.

### Security
- **The edge agent could change another file's mode as root.** The
  heartbeat agent that `edge-install.sh` installs
  (`sigrift-edge.service`) runs as root and writes `scanner-config.json`
  into `/var/lib/sigrift-edge`, a directory that often belongs to `pi`,
  the user the scanner units run as. It made the new file readable by
  setting the mode through the file's temporary name, so code running as
  `pi`, such as a compromised scanner, could replace that name with a
  symlink at the right moment and have the agent make the link's target
  readable by every user (0644), for any file the unit can write. A node
  is exposed when the directory that holds `scanner-config.json` belongs
  to `pi` (or another user can write to it). That happens once `rf-edge`,
  `wifi-scan` or another `User=pi` unit with
  `StateDirectory=sigrift-edge` has started, or when the directory was
  created with `install -d -o pi`, as the edge README shows; a node is
  also exposed when `MLRF_SCANNER_CONFIG_PATH` points into a directory
  `pi` can write. Where `edge-install.sh` alone created
  `/var/lib/sigrift-edge`, it belongs to root until one of those units
  starts. The agent now sets the mode on the open file; the file is still
  written atomically with mode 0644. Found in a CodeQL review. Edge nodes
  get this fix only when the installer runs on them again (see Upgrade
  notes).
- **Admin → Config Versions showed webhook signing secrets and full
  webhook URLs.** `GET /api/admin/config-snapshots/{id}`, which the
  snapshot view and both compares read, returned `webhooks.json` as
  stored. It now shows each webhook's URL, and a name that is a URL, as
  the audit log does: scheme, host and port, the rest masked as `/***`,
  followed by a short keyed fingerprint of the full value; and each
  signing secret as `[redacted]` with such a fingerprint. A compare still
  shows a changed URL path or a rotated secret as a change. Snapshots are
  stored and restored unchanged: a restore puts back the real URLs and
  secrets. An admin who used this view to look up a lost secret can give
  the webhook a new one with Rotate secret.
- The Notifications tab of the admin console showed each webhook's full
  URL in its table. Chat webhooks (Slack, Teams, Discord and the like)
  carry their token in the path, so the table now shows only the scheme,
  host and port, with any path, query or fragment masked as `/***`, as
  the audit log already did. A webhook created without a name before
  0.2.0 was named after its full URL; such a name is now masked the same
  way in the table and in the Delivery Log, as the server's logs already
  did. Edit still loads the full URL and name into the form.
- `PUT /api/admin/webhooks/{id}` returned the webhook's signing secret,
  so every Enable, Disable or Edit in the admin console sent it to the
  browser. The update response now leaves it out, as the list does. The
  stored secret is unchanged.
- The bridge now logs a warning when it cannot remove the generated admin
  password file, which holds the password in plain text: at shutdown, or
  a partly written file after a failed write. Both used to fail without a
  word and leave the file in place. A file already removed is not
  reported. Found in a CodeQL review.

### Upgrade notes
- **Re-run `edge-install.sh` on each edge node after upgrading the
  bridge.** Download it from the bridge again, with the commands under
  "Heartbeat agent installed by `edge-install.sh`" in
  `src/sigrift/edge/README.md` (no flags needed): a copy saved from a
  v0.2.0 or v0.2.1 bridge installs that release again. The new script
  installs the heartbeat agent of the release the bridge now runs
  (`main` when the server is a source checkout); that is how the edge
  agent fix above reaches a node. A node that runs a hand-made
  `mlrf-agent` unit from a checkout gets it with its next update of that
  checkout.
- **The Wi-Fi and Bluetooth scanner fixes reach a scanner only when it
  runs this release's code** (see Fixed): the Wi-Fi summaries' channel,
  band and width, and the Bluetooth scanner no longer storing a device's
  address alias as its name. `edge-install.sh` installs only the
  heartbeat agent and does not bring them. The server's `wifi-scan` and
  `bt-scan` services get them when the source-checkout upgrade rebuilds
  them. A hand-deployed `wifi-scan` or `mlrf-bt-scanner` unit gets them
  once its copy of the code (`/opt/rf-edge/bin/wifi_scan.py` for
  `wifi-scan`) is replaced with this release's and the unit restarted.
  Rows stored before keep the alias as a name until they age out.
- No configuration, compose or database schema change: a v0.2.0 or v0.2.1
  `install-release.sh` can install this release. The first start updates
  the shipped threat signatures you have not edited (see Changed). The
  installer does not count that update as new data, so an upgrade that
  fails its health check still rolls back by itself, and `--rollback`
  puts the database back as it was before the upgrade, the previous
  signatures with it: detections, alerts, API keys and webhooks added
  since are discarded. When anything would go, it lists it and needs a
  confirmation first.
  Running v0.2.1 by hand on the upgraded database is not supported: it
  keeps the new definitions, ignores the evidence they ask for, and adds
  the Raven signature again under its old name.
- **Expect a step in the Wi-Fi, Bluetooth and Zigbee counts.** New hours
  are counted in full, and the hours before them stay too low (see
  Fixed), so `frame_count` rises. A Bluetooth device's
  `observation_count` can fall, since its rows two to four hours old no
  longer count twice. Right after the upgrade, the hour the earlier
  release had partly rolled up counts only its rolled-up part, for 30 to
  60 minutes for each Wi-Fi network and two to three hours for each
  Bluetooth device, until this release rolls that hour up; a Wi-Fi
  network then keeps the larger part of that hour. The stats on the
  Summary, Wi-Fi, Bluetooth and Zigbee tabs can read much higher, since
  they now count the whole last 24 hours. The dashboard's timelines plot
  no frame counts, so a step in them has another cause. In the Wi-Fi tab
  the Channel Utilization bars can shift.
- **Scripts that read `GET /api/bluetooth/devices` or
  `/api/bluetooth/stats` get a new shape** (see Changed). The device
  list has one row per device, without `id`, `timestamp`, `rssi_dbm` or
  `connectable` (use `avg_rssi_dbm` and `last_seen`), with `node_ids` (a
  list) instead of `node_id`, and only the devices heard in the last 24
  hours unless `hours` is given. The response no longer echoes `limit`
  or `offset`, and a `limit` above 500 is refused (422) instead of
  lowered to 500. The stats return `total_devices`, `type_breakdown`,
  `top_manufacturers`, `active_bt_nodes`, `ble_count`, `classic_count`
  and `anomaly_count` instead of `total`, `by_type`, `recent_1h` and
  `unique_addrs`. After a rollback to v0.2.1 both answer in their
  earlier shape again (one device row per sighting).
- **Wi-Fi score alerts can now fire in summary mode.** Default
  summary-mode installs start storing Wi-Fi anomalies (score 0.4 or
  more), and at 0.7 or more a Wi-Fi alert fires, where none could
  before. At the default weights an alert needs, in the one upload
  where an access point the bridge has learned first advertises a
  network name known on another one (the evil-twin term), a security
  downgrade as well and more besides: after a downgrade to Open or WEP,
  both strong deauthentication frames and a large signal jump, or three
  of deauthentication frames, a signal jump, a new channel and a client
  surge; after a smaller downgrade, nearly all four. The evil-twin term
  with any one of these, or with a downgrade alone, stays below 0.5.
  Networks with clients can show a small client-surge rise (at most
  0.07) for up to about 17 minutes while their client baseline learns. A
  network whose security was lowered on purpose adds about 0.22 to its
  score each window until its Wi-Fi baseline is reset. Anomalies stored
  before the upgrade keep `frame_count` 1 and `client_count` 0.
- Wi-Fi uploads from other senders whose `bssid` or `client_mac` is not
  a MAC address are now refused: 422 from `/api/wifi/ingest`, 400 from
  `/api/wifi/ingest-summary`. SigRift's edge nodes send valid addresses.
- Copies that a plain `--import` kept before this release have no
  record, so no upgrade removes them; `--rollback --finish` does.

### Known limits
- Training tooling: under `torchrun` each process decides early stopping
  on its own validation split; set `--patience` to at least `--epochs`
  for multi-process runs (training/README.md).
- 24 of the 75 active threat signatures wait for frame evidence that this
  release does not supply, so they do not match yet.
- On edge nodes that upload every Wi-Fi frame (`MLRF_SUMMARIZE=0`), a
  client's frame count in the Wi-Fi tab includes its whole network's
  frames for the hours already rolled up. The default summary upload
  stores no client addresses and is not affected.
- At the default weights a Wi-Fi score alert needs the evil-twin term
  (see Upgrade notes); otherwise a known network's score stays at 0.65
  or below and a new one at 0.5 or below, in both upload modes.
- The Bluetooth vulnerability check lists no CVEs for scanned devices,
  because no scanner reports a Bluetooth version, and its risk scores
  rest on address type and signal behaviour only.
- The RF feed never highlights a detection as an anomaly: the page reads
  a field neither server sends. The gateway's RF anomaly summary counts
  from score 0 by default, the bridge's from 0.3.
- The Zigbee tab lists only the raw rows of the last four to five hours,
  while its stats count the last 24 hours.
- RF detection summaries and their generation records are kept beyond
  `BRIDGE_RETENTION_DAYS`.
- The known limits of v0.2.1, and through it v0.2.0, still apply, except
  two this release narrows or lifts. Very many leftover directories, a
  very deep tree, a FIFO or a device in `edge_data` no longer slow or
  block the lifecycle commands (see Fixed). A planted
  `.sigrift-restore-*` directory still makes an upgrade refuse until
  `--rollback --finish` removes it, and a planted `.sigrift-replaced-*`
  copy in a phase other than done makes `--rollback --finish` refuse
  too, until it is removed by hand (TROUBLESHOOTING.md). In summary mode
  a Wi-Fi network's score is no longer held below 0.4.

## [0.2.1] — 2026-12-10

This patch release fixes the archive passphrase prompt's handling of
signals, a `scripts/quickstart.sh` re-run that failed on an install whose
admin password had changed, and dashboard tables, maps and panels that
broke on names every JavaScript object inherits. It includes three
input-handling fixes contributed by courier6 (#14), hardens the lifecycle
commands against odd content in the data volumes, and updates serde_json
in the gateway and filelock in the bridge.
Upgrade as for v0.2.0: run this release's `install-release.sh`, or
`git pull && scripts/quickstart.sh` in a source checkout.

### Fixed
- **A signal at the archive passphrase prompt could wait for Enter.** A
  SIGINT, SIGTERM, SIGHUP, SIGQUIT or Ctrl-Z that reached `--export` or
  `--import` in the few microseconds between the prompt and the start of
  its read was acted on only after the next line typed. Echo stayed off and
  nothing typed was shown or used, but the prompt did not stop, end or
  start over until Enter. Such a signal is now acted on within 0.25 s. A
  person at the keyboard cannot hit this window; automation that signals
  the instant the prompt appears could, and it made a CI test flaky. A
  prompt in a background job still stops the job at once.
- A signal that reached the passphrase prompt just after it turned echo
  off, before its signal handlers were in place, could leave the terminal
  with echo off. The handlers are now in place first.
- `--rollback --finish`, and an upgrade that removes the copies a rollback
  kept, reported a copy as removed even when part of it could not be
  removed (a directory mode or a mount there forbade it), and then forgot
  it. Such a copy is now an error that names it, and it stays listed for
  the next `--rollback --finish`.
- A rollback's kept copy whose phase file says `none` (only a missing phase
  file means that, and SigRift never writes one) passed the check of
  `--rollback --finish` and was then refused inside the run. It is now
  listed as unparsed and refused before anything starts. Only code running
  in the RF scanner's container could plant such a file in `edge_data`.
- The removal of a rollback's kept copy or a staging directory again
  removes a directory that can be read but not searched (mode 0400) and
  holds only directories; v0.2.0 left such a tree in place. It changes a
  mode only without following a symlink, so a symlink swapped in during
  the removal never changes a mode outside the tree, and an entry whose
  type cannot be read no longer keeps the rest of its directory from being
  removed. No SigRift writer creates such modes; code running in the RF
  scanner's container could.
- When `--reactivate` refused because a bridge volume held a marker other
  than this folder's move marker, it printed that marker's fields as they
  were, terminal control characters included. They are now escaped, as
  everything else read from the volumes is.
- On macOS with the system bash (3.2), an interrupted model download in
  `scripts/quickstart.sh` (Ctrl-C or SIGTERM during the transfer) left its
  staging folder `models/.model-download.*` behind. It is now removed, as
  it already was with newer versions of bash.
- A refusal because of a restore marker that no journal names pointed to
  the TROUBLESHOOTING section on leftover `.sigrift-replaced-*` and
  `.sigrift-restore-*` directories, which does not cover markers. It now
  names "A restore marker without a journal", which says what to check
  before a marker is removed.
- **A re-run of `scripts/quickstart.sh` could fail on a correct install.**
  On an install whose admin had changed the password, or whose `.env` no
  longer held the bootstrap password, a plain re-run failed its startup
  check (`POST /api/auth/login`) and never started the selected scanners.
  Each failed run also counted toward the admin's lockout (by default, 10
  failed logins within 30 minutes lock the account for up to 30 minutes).
  A re-run of an install that already has accounts now checks the stack
  without signing in: the gateway must refuse a request without a session
  and one with a session it never issued, and the bridge must be ready.
  `BRIDGE_ADMIN_PASSWORD` seeds the first admin only; editing it in
  `.env` changes no account (TROUBLESHOOTING.md "Admin password lost"
  shows how to set a password). A new install, or one whose data has no
  users yet, still signs in with it. A plain re-run that cannot count the
  accounts (an encrypted or unreadable database) now stops with exit
  status 3 before it starts the stack. A guarded upgrade never signs in,
  so it does not count them.
- **Dashboard tables grouped by an inherited name failed.** Grouped Wi-Fi,
  RF-anomaly and spectrum tables broke when a group was named
  `constructor`, `__proto__`, `toString` or another name every
  JavaScript object inherits. Such names now group like any other.
  Reported and fixed by courier6 (#14).
- **The map, the floor-plan viewer, the alert banner and three panels
  had the same fault.** A node named `constructor` or `toString` stopped
  every map update. An ID of `__proto__` left its marker on the
  floor-plan viewer and added a new one on every refresh. An alert rule
  named `constructor` stopped the critical-alert banner. A signal class
  or a raw-ingest node named `hasOwnProperty` stopped the class
  suggestions or the raw-ingest warning panel without a message. A node
  whose SSH audit reported a configuration file named `__proto__`
  changed a method every object in the dashboard page shares, which
  stopped the freshness indicators and the raw-ingest warnings until the
  page was reloaded. These lookups no longer see inherited names.
- **An `X-API-Version` header that is not UTF-8 got an error 500.** The
  bridge now answers it with the 400 an unsupported version gets.
  Reported and fixed by courier6 (#14).
- **A truncated Zigbee frame could be misread.** A frame without PAN
  compression that ended early could stop its parsing with an error, or
  store a source address read from the wrong bytes. Such a frame now
  stores no address. Reported and fixed by courier6 (#14).

### Security
- The gateway uses serde_json 1.0.157 (was 1.0.150). It fixes
  RUSTSEC-2026-0650, in which parsing a JSON value from untrusted input
  could overflow the stack, and two smaller faults: RUSTSEC-2026-0649 (a
  `RawValue` read from a map skipped JSON validation) and RUSTSEC-2026-0659
  (a `bool` map key could produce an error message that is not UTF-8).
- The bridge image carries filelock 4.3.3 (was 4.2.9), which fixes the
  lock-timeout and lock-directory advisories reported against 4.2.x. In
  the bridge only torch uses filelock.
- The browser tests use pytest 9.0.3 (GHSA-6w46-j5rx-g56g, temporary
  directory handling) with pytest-playwright 0.7.2; they are not part of
  any image.

### Known limits
- The release images are not signed or pinned by digest: the installer
  pulls them by version tag. Only the release files are signed.
- After a rollback to v0.2.0, a plain re-run of v0.2.0's
  `scripts/quickstart.sh` still has the re-run fault fixed above; use
  `--status` there, or upgrade again.
- A plain re-run of `scripts/quickstart.sh` on an install whose database
  is encrypted stops with exit status 3: the installer cannot read that
  database, so it cannot count the accounts. An unreadable database stops
  it the same way; the refusal names the read error, which `--status`
  does not show.
- Code running in the RF scanner's container can still plant content in
  `edge_data` that slows or blocks the lifecycle commands: very many
  leftover-copy directories, a very deep tree, a FIFO, or a planted
  `.sigrift-restore-*` directory. TROUBLESHOOTING.md
  (".sigrift-replaced-* or .sigrift-restore-* in a data volume") shows how
  to remove such leftovers.
- `--import FILE --replace` does not keep the install's own backend
  subnet settings in `.env` (`SIGRIFT_BACKEND_SUBNET` and its two
  companions, which the installers write when the default
  `10.203.84.0/28` is taken). While another Docker network still uses the
  default subnet, the restarted stack then cannot create its network
  (`Pool overlaps with other one on this address space`), and `--resume`
  fails the same way. `--abort --confirm <project>` puts `.env` back and
  reports success, but leaves the stack unreachable: run
  `docker compose up -d --pull never --force-recreate` in the install's
  folder after it, and in a source checkout with selected scanners also
  `python3 scripts/scanner_setup.py start --recreate`. v0.2.0 has the same
  fault.
- The known limits of v0.2.0 still apply.

## [0.2.0] — 2026-12-03

This release adds a guarded upgrade system. A release install now
upgrades in place, with a restore point taken first, and can be rolled
back; a whole install can move to new hardware in one encrypted archive.
Protocol decryption keys imported in the console are now kept across
restarts. It also adds a warning for Wi-Fi deauthentication floods and the
bug and security fixes made since v0.1.0. Upgrade a release install with
this release's installer, never with the v0.1.0 one: see the upgrade notes
and [Upgrading a release install](INSTALL.md#upgrading-a-release-install).
A source checkout upgrades with `git pull && scripts/quickstart.sh`
([Upgrading](INSTALL.md#upgrading)).

### Added
- **Guarded in-place upgrades for release installs.** Unpack the new
  release anywhere and run its `install-release.sh`. When the host has
  exactly one release install, the installer finds it from the Docker
  Compose labels of its containers and upgrades it in place: its data,
  `.env` and certificate are kept, and nothing is set up in the new
  folder. `--upgrade DIR` names the install, `--new-instance` starts a
  second stack on purpose, and `--dry-run` prints the plan and changes
  nothing. At a terminal the installer shows the plan and asks once; no
  answer within 20 s means yes. Before anything changes it checks that
  `.env`, the running bridge and the data agree on every key the data
  depends on, and it pulls the new images while the old stack runs. Then
  it stops and holds the stack, checks the database, takes a full restore
  point, switches `docker-compose.yml`, `VERSION` and `.env`, starts the
  bridge alone and waits while it migrates, starts the gateway, and checks
  the schema, the TOTP secrets, the audit chain and the RF summary fences.
  These steps run detached from the terminal and are journaled, so
  `--status`, `--resume`, `--resume --accept` and `--abort` can follow or
  undo them. The exit status says how a run ended: 0 ok, 1 failed after a
  change, 2 usage, 3 refused with nothing changed, 4 stopped in the
  middle, 5 rolled back automatically.
- **`.env` is merged, never replaced.** A missing key is added only where
  nothing depends on it, in one edit that keeps the old file as
  `.env.bak.<time>~`. `COMPOSE_PROJECT_NAME` is pinned on the first run, so
  a renamed folder keeps its volumes. `BRIDGE_KEYSTORE_KEY` is added while
  no protocol key is saved. A `UC_PROXY_SECRET` still at the old public
  default `uppercrust-internal`, which the bridge refuses, gets a random
  value (config migration `cm-0001`). An unedited `docker-compose.yml`
  from a known installer template is regenerated from the new template; a
  hand-edited one gets new image tags only, and the log shows what the
  template would change.
- **Restore points and rollback.** Every upgrade takes a files-only
  restore point while the old stack runs and a full one once it is
  stopped: both data volumes as gzip archives with every member's sha256,
  sealed with a MAC under `.sigrift/rp.key`. The run first checks that the
  point fits and leaves a reserve free (`SIGRIFT_SNAPSHOT_RESERVE`;
  `SIGRIFT_SNAPSHOT_DIR` keeps the points on another disk).
  `bash install-release.sh --rollback` restores the point taken before the
  current version (`--rollback ID` another one, never a newer version);
  `--dry-run` first shows what it discards, keeps and ends. The rollback
  stages the point beside the live data and checks it, carries the
  revocations made since onto it (a rollback never re-enables what was
  revoked), records itself in the restored audit chain, and swaps the data
  in by renames. A rollback that discards anything needs the old version
  typed at the prompt, or `--confirm VERSION`; passwords, TOTP and webhook
  secrets changed since come back only with `--revert-credentials`. A
  rollback and its undo (`--abort`) resume after a crash. An upgrade whose
  new version never became healthy and took no new data rolls back by
  itself when its restore point verifies and the old images are on the
  host; otherwise it stops and names the command.
  `--no-auto-rollback` keeps a failed upgrade for debugging. `--snapshot`,
  `--list-snapshots` (`--verify`, `--json`) and `--rollback --finish` are
  new.
- **Encrypted state archives.** `--export FILE` writes the whole install,
  every secret included, into one passphrase-encrypted file (archive
  format v1, Argon2id and AES-256-GCM; see
  [docs/state-archive-format.md](docs/state-archive-format.md)).
  `--export FILE --move` also leaves the old install stopped and its
  volumes marked moved, `--import FILE` sets the install up on a new host
  (`--expect` names the archive to accept, `--regenerate-tls` makes a
  certificate for the new host's names), and `--reactivate` undoes a move.
  `--import FILE --replace` replaces an install's data: it decides from
  the two audit chains which copy is newer, carries revocations only when
  the current data is the newer copy, and refuses when the chains have
  parted. An archive also turns a quickstart checkout into a release
  install, or the reverse. See INSTALL.md, "Move to new hardware" and
  "Switch install type".
- **Guarded upgrades for a source checkout.** `git pull &&
  scripts/quickstart.sh` in a checkout with data tags the running images
  `sigrift-prev-<commit>`, builds the new ones while the stack serves, and
  takes a full restore point (with `edge_data`, and `/opt/sigrift/pki`
  when the PKI overlay is used) while the stack is stopped.
  `scripts/quickstart.sh --rollback` restores it once the checkout is back
  at that commit, and the other commands above work in a checkout too
  (QUICKSTART.md, "Restore points and rollback").
- **Protocol decryption keys persist.** With `BRIDGE_KEYSTORE_KEY` set
  (both installers write it), keys imported in Admin → Crypto Keys are
  saved in `detections.db`, encrypted, and loaded again at every start
  under the same key id. A missing, invalid or changed value never deletes
  them: they stay in the database unloaded, and `crypto_key_persistence`
  in `/api/health`, the new `GET /api/crypto/status` and the console's
  Status column (`Saved`, `Memory only`, `Built-in`) say why.
  `python3 -m sigrift.bridge.storage.crypto_keys forget-unreadable --yes`
  deletes the saved keys the current value cannot read. See INSTALL.md,
  "Protocol decryption keys".
- `/api/version` and `/api/health` report `release`: the image's release
  tag (`v0.2.0`), `main-<sha12>` for a main build, or `dev` for a local
  build. The release workflows set it in the images (`SIGRIFT_RELEASE`).
- **A warning for Wi-Fi deauthentication floods.** A network (BSSID) with
  at least `wifi_deauth_flood_threshold` deauthentication and
  disassociation frames in one upload is flooded, whatever its anomaly
  score, in the default summary mode and with raw upload
  (`MLRF_SUMMARIZE=0`). The flooded networks of one upload share one
  `wifi_deauth_flood` warning alert, which goes to the alert list, webhooks
  and syslog like the other alerts. Its message names the three networks
  with the most frames and counts the others; `bssids` lists up to 20 and
  `networks` counts them all. A node raises at most one per
  `wifi_anomaly_cooldown_seconds` (300 s by default), however many BSSIDs a
  flood spoofs, and a network one node alerted for is not alerted again by
  another node within that time. These cooldowns are the flood alert's
  own, so it never holds back a score alert for a network, nor the
  reverse. `wifi_deauth_flood_threshold` is a detection-config setting
  (`PUT /api/admin/detection-config`), a whole number from 0 to
  1000000000; 0 turns the alert off. The threshold and the cooldown apply
  to every network: there is no per-network exception, and the Wi-Fi
  whitelist does not silence the alert (a spoofed flood uses the real
  access point's BSSID).
  The default, 50, is meant to stay quiet for ordinary traffic. A roam, a
  client leaving or a band-steering attempt is one such frame; sent to one
  station and not acknowledged, it is retransmitted a few times (802.11's
  default short retry limit is 7 transmission attempts; drivers vary), so
  one event is typically under 10 frames and 50 is several of them for
  one network in one upload. An access point that restarts typically
  sends one broadcast frame or one per associated client, so 50 needs
  about 50 clients or more. One upload is one summary (30 s by default)
  or one raw batch (at most 200 frames by default). A scanner that hops
  over both bands listens on each channel for 0.5 s about every 18 s, so
  a slow flood can stay below 50: lower the setting, or scan one band, for
  more sensitivity. Summary mode needs the new edge: an edge older than
  v0.2.0 sends only a count for the whole window, which the bridge does
  not spread over the networks, so that edge raises no flood alert until
  it is upgraded. The new edge works with a v0.1.x bridge, which ignores
  the new per-network field.

### Changed
- **Docs and UI: SigRift is described as an RF intrusion detection
  system.** The README, the install and architecture guides, the in-app
  docs, the package description and `NOTICE` no longer read as a TSCM
  platform or as Raspberry Pi and RTL-SDR only. They describe Linux hosts
  on amd64 and arm64, from a Raspberry Pi with an RTL-SDR to a server, say
  how each receiver is supported, and keep TSCM as a use case. The images
  gain an `org.opencontainers.image.description` label in the same terms.
  A new page, [docs/detection-coverage.md](docs/detection-coverage.md),
  lists what SigRift detects and what it doesn't, including the RF, Wi-Fi
  and Bluetooth scoring limits under "Known limits" below and that a
  release install runs no scanners. The overview image and the
  architecture diagrams are updated to match.
  The dashboard's "Bluetooth SIGINT" label and the API reference's "WiFi
  SIGINT" section are now "Bluetooth" and "Wi-Fi". `INSTALL.md` no longer
  says that `bt-scan` checks the host's BlueZ version for CVEs (the
  Bluetooth vulnerability check is a heuristic over remote devices), and
  its scanner rows name the summary upload routes the scanners use by
  default. `ARCHITECTURE.md` no longer says that the bridge re-scores the
  detections the gateway keeps: in the shipped deployment the gateway's
  score is the one stored and alerted on.
- The bridge refuses to start while `.sigrift-restore-incomplete` exists
  at the root of its data or secrets volume, which a rollback or import
  that did not finish leaves behind, as does `--export --move` on the old
  host's volumes. It logs one `FATAL: restore incomplete` line naming the
  file and exits; `bash install-release.sh --status` says what to do.
- The bridge no longer migrates when it cannot copy `detections.db` to
  `detections.db.pre-migration` (usually a full disk). It checks the free
  space first, so a copy that cannot fit writes nothing.
  `BRIDGE_ALLOW_MIGRATION_WITHOUT_BACKUP=1` overrides this, only with a
  backup of your own; `/api/health` warns while it is set. After a
  successful upgrade the copy is kept for 7 days while the volume has room.
- Re-runs of the one-line edge installer keep `/etc/sigrift-edge.env` and
  the CA certificate, install the release the server runs (`--ref` picks
  another tag or branch), restart the agent, and let it write
  `/var/lib/sigrift-edge`.
- The release compose file gives the bridge a 10-minute health-check start
  period, so a long migration is not taken for a failed start.

### Fixed
- **Gateway crash on some x86-64 CPUs.** chacha20 moves from 0.10.0, which
  was yanked, to 0.10.2. With 0.10.0 the gateway could stop with an illegal
  instruction whenever it generated random values (session, CSRF and MFA
  tokens, salts for passwords and backup codes, TOTP secrets, backup codes,
  and the IVs that encrypt stored TOTP secrets) on an x86-64 CPU that has
  neither SSE4.1 nor AVX2. This affected every gateway on such a CPU: the
  amd64 image, the standalone x86-64 `sigrift-gateway` binary and a gateway
  built from source. The Raspberry Pi and current x86 hosts were not
  affected.
- **The admin console's Crypto forms.** Import Key filed keys under
  capitalised protocol names (`Meshtastic`, `DMR`, `P25`, `LoRa`) that the
  decoder never looks up, so imported keys were never used, and Manual
  Decrypt always failed. Import Key now sends `meshtastic`, `dmr`, `p25` or
  `generic` (in place of LoRa) and Manual Decrypt `meshtastic`, `dmr` or
  `p25`; Manual Decrypt has Packet ID and Source node fields for the
  Meshtastic nonce; and `POST /api/crypto/decrypt` maps `dmr` and `p25` to
  the decryptors `dmr_basic` and `p25_phase1`, as the decode pipeline does.
  DMR and P25 traffic is still never decrypted (see LEGAL.md).
- **Critical RF anomaly alerts could be held back.** Every RF anomaly alert
  waited the 5-minute warning cooldown, so an earlier alert could delay a
  critical alert for the same node and 100 kHz frequency bucket by up to 5
  minutes. A critical RF alert now waits only 60 seconds after that bucket's
  last alert. Wi-Fi anomaly alerts are unchanged.
- IQ and pcap purges and the orphan-sidecar sweep log a warning with the
  number of files they could not delete. Before, such failures were silent:
  a purge whose deletes all failed reported 0 files deleted while the disk
  filled. The purge's API result still counts only deleted files.
- A failing threat-signature match and a failing recent-detections fetch
  for FHSS and correlation are logged once per run of failures, with an info
  line when they recover. A floor-plan image that cannot be deleted is
  logged.
- A webhook URL whose hostname has an empty label or a label longer than 63
  characters gets "Cannot resolve hostname" instead of the message about
  internal addresses.
- **Wi-Fi deauthentication and disassociation frames now count.** The
  scanner labels them `deauth` and `disassoc`, but the Wi-Fi scorer counted
  only `deauth` and `disassociation`, so with raw upload disassociation
  frames were never counted. In the default summary mode the deauth
  dimension was always 0: the edge sent one count for the whole window,
  the bridge turned it into a flag on every network that nothing read, and
  the scorer counted frame types the summary does not have. The edge's
  summary now carries a `deauth_count` for each network
  (`WifiSummaryNetwork.deauth_count`, 0 when an older edge leaves it out),
  the scorer reads it, and it accepts the scanner's short management-frame
  names (`deauth`, `disassoc`, `auth`, `assoc_req`, `assoc_resp`,
  `probe_req`, `probe_resp`) as well as the long ones. The bridge no longer
  sets the unread `_deauth_indicator`, `_frame_count`, `_client_count` and
  `_signal_max_dbm` hints. Summary-mode Wi-Fi scores stay below the default
  insert threshold (0.4), so floods are reported by the new flood alert
  (see Added).
- The edge's `probe_request_count` compared against `probe_request`, not the
  scanner's `probe_req` label, so it was always 0. The bridge does not use it.
- The edge's Wi-Fi summary took a network's SSID and security from the
  first frame it heard from it in the window. Deauthentication and data
  frames carry neither, so a window that began with one sent the network
  with no SSID even when a beacon followed. They now come from the first
  frame that has them.
- A detection config applied from a bundle (`POST
  /api/admin/baselines/import?dry_run=false`, or a preset) did not reach
  the alert checks until the bridge restarted: the RF and Wi-Fi alert
  thresholds, `rf_min_confidence_floor`, `wifi_anomaly_cooldown_seconds`
  and the RF auto-snooze settings kept their old values. It now applies at
  once, as `PUT /api/admin/detection-config` does.
- The Wi-Fi investigation checklist's "Deauth Activity" step said "No
  deauthentication frames observed" whenever its count was 0, which was
  always the case in summary mode. It now says "No deauthentication or
  disassociation frames counted".
- **The RF scanner's `edge_data` volume in a source checkout was owned by
  root.** The edge image had no `/app/data`, so Docker created the volume
  owned by root, and the scanner, which runs as uid 1500, could not write
  to it: with `MLRF_SUMMARIZE=1` it exited at start ("Cannot open durable
  RF summary journal") and kept restarting, and with `MLRF_ANOMALY=1` it
  never saved its learned baselines. The rollback, move and import of a
  checkout with the RF scanner, which write there as uid 1500 too, would
  have failed. The edge image now has `/app/data` owned by uid 1500, and
  `scripts/quickstart.sh` gives an existing `edge_data` to uid 1500 as it
  already did for the bridge's volumes; rollback, move and import do the
  same before they write there.
- **A source install's rollback left the selected scanners stopped
  (v0.2.0-rc1).** After `--rollback --confirm`, and after an `--abort` that
  started the stack again, the scanners selected in `.sigrift-scanners.yml`
  stayed stopped: they sit behind a Compose profile that the installer's
  own start does not activate. These operations now start them once the
  gateway is healthy (`scanner_setup.py start --recreate` after a
  rollback, the new `start --no-recreate` after an `--abort`, which starts
  the containers as they were); a scanner that does not start is a
  warning that names the command, and the operation still succeeds. After
  a rollback with the copy of `quickstart.sh` that v0.2.0-rc1 kept, run
  `python3 scripts/scanner_setup.py start --recreate` in the checkout.
- **On macOS, `--dashboard-only` and the lifecycle commands stopped with
  "unbound variable".** macOS's `/bin/bash` 3.2 treats the expansion of
  an empty array as an unset variable under `set -u`:
  `scripts/quickstart.sh --dashboard-only` stopped at its build (since
  v0.1.0), and an upgrade, `--resume`, `--rollback`, a release re-run
  and the check after an upgrade that took no restore point stopped too
  (new in v0.2.0-rc1). These expansions now give the same words on every
  bash version, and a test keeps new ones out. Reported and fixed by
  courier6 (#12, #13).
- **An `--import --replace` recorded the copies it kept as 0 B
  (v0.2.0-rc1).** The next upgrade's plan then said "(0 B)"; it now
  records their size. In a source checkout, `--status`, `--list-snapshots`
  and `--rollback --finish` count the copy that a rollback or an import
  keeps in `edge_data` along with the bridge's two. What they read in
  `edge_data`, which the RF scanner writes, is checked: only a real
  directory with a rollback or import id is listed, a phase file is read
  only when small and regular, a deep tree is sized without recursion,
  and nothing read from the volumes reaches the terminal unescaped.

### Security
- **GHSA-cw6m-jh4x-mh3g: a viewer could read the whole audit log.**
  `GET /api/detections/anomalies/audit`, documented as listing anomaly
  operations, returned every audit entry to any signed-in user or API key
  with the read-only viewer role or above: admin activity, the usernames
  typed at failed sign-ins with the client address, and the full address of
  every webhook an admin created or changed. For Slack-, Teams- or
  Discord-style webhooks that address is itself the credential.
  `GET /api/export/report` put the newest audit entries of the chosen
  period in its operator actions for the same roles. Nothing could be
  changed through either route. Now the anomaly route returns only anomaly
  operations (dismissing, snoozing and escalating RF, Wi-Fi and Bluetooth
  anomalies, operator feedback and known RF pattern changes) and refuses
  any other `action` with 422; the whole log stays at
  `GET /api/admin/audit`, for admins only. The report lists the whole audit
  log for an admin and only anomaly operations for other roles
  (`operator_actions.scope` says which). New `admin_create_webhook` and
  `admin_update_webhook` entries record a webhook address, and a webhook
  name that is an address, as its scheme, host and port with the rest
  masked, followed by a short fingerprint keyed with the audit key, as in
  `https://hooks.example.com/*** (#1a2b3c4d)`. Two addresses on the same
  host get different fingerprints, and an address cannot be read back from
  one. The host name is kept, so a service that puts its token in the host
  name is not masked. A webhook created without a name used to be named
  after its full address, which then reached the audit log, the delivery
  log and the bridge log; it is now named after the masked form, and the
  bridge log's delivery warnings, the "delivery backlog full" one
  included, write the masked form too. Entries
  written before this release are not rewritten (the audit chain signs
  them) and still hold full addresses, readable by admins in the audit
  log, its exports and backups. If an account you do not trust had the
  viewer role, replace the webhook addresses at the chat service.
  Reported by [@courier6](https://github.com/courier6).
- An anomaly feedback note (`POST /api/detections/anomalies/{id}/feedback`)
  is limited to 500 characters, like a known RF pattern note, and a longer
  one is refused with 422. An analyst could store a note of up to the
  10 MB request limit; the audit log kept it, and every viewer's anomaly
  audit list, report and dashboard activity feed carried it.
- cookie 0.18.1 → 0.18.3 (RUSTSEC-2026-0594) and url 2.5.8 → 2.5.9
  (RUSTSEC-2026-0592, with form_urlencoded 1.2.3), as the v0.1.0 release
  notes promised. Neither advisory was reachable: the gateway builds no
  private or signed cookies and never forks, and nothing in it calls
  `Url::origin()`.
- The bridge's application log writes control characters in a message (CR,
  LF, ESC and the like) as escapes, so a logged value cannot forge an extra
  log line. Uvicorn's own access and error lines are unchanged, and a
  traceback keeps its own lines.
- `webhooks.json`, which holds the webhook signing secrets, is written
  readable by its owner only (0600), and an existing file is tightened at
  startup.
- The bridge warns at startup when `BRIDGE_MASTER_KEY` or
  `BRIDGE_LOCAL_NODE_KEY` is shorter than 32 characters.
- The bridge checks `detection_id` and `batch_id`, and the detection ids in
  a versioned RF summary, with the gateway's rule (see the upgrade notes).
- A 422 response never repeats a protocol decryption key: errors about
  `raw_key_hex`, errors whose input holds it, and every validation error
  under `/api/crypto/` leave the input out. A saved key's bytes reach the
  database only inside its encrypted token, and never the log. Revoking a
  key deletes its row with SQLite's `secure_delete` on; copies made before
  (the pre-migration copy, backups, restore points) still hold it.
- The edge agent writes `scanner-config.json` through a new random
  temporary file, so a symlink planted at a fixed name is never followed.
  Its systemd unit now sets `ProtectKernelTunables`,
  `ProtectKernelModules` and `ProtectControlGroups`: the agent cannot
  change kernel tunables or cgroups, or load kernel modules.
- Restore points are mode 0700 (files 0600) and sealed with a MAC under a
  key that never leaves `.sigrift/`; a point edited afterwards is listed as
  `damaged` and never restored. A state archive is encrypted with
  AES-256-GCM under a random data key, wrapped with a key Argon2id (256
  MiB, 3 passes) derives from the passphrase. An export at a terminal can
  generate a 120-bit passphrase, and refuses passphrases that are easy to
  guess. See SECURITY.md, "Data Security".
- **Aircraft positions (GHSA-wh7r-c77f-pw6v).** `POST /api/aircraft/`
  accepted aircraft (ADS-B) positions from any credential of NODE role or
  above, a read-only VIEWER key or session included (SENSOR keys were
  refused), stored them under whatever node they named, and stored them
  without checking them. The ADS-B messages in an edge's detection batch
  were not checked either, so a SENSOR key could store unchecked positions,
  as its own node, through its batches. One position with text where a
  number belongs emptied the dashboard's ADS-B table for every user, and a
  far-future date kept that row current for good: nothing in the product
  removed it. No data was disclosed. Now the route has the rule of the other
  node ingest routes: the credential must be allowed to act as the request's
  `node_id` (a VIEWER key not bound to a node, or a non-admin session, gets
  403 `Node endpoints require a node API key`, a node's key writes only as
  its own node), and every position is stored as that node's. Both paths
  check every position: a 6-hex-digit ICAO address, JSON numbers within
  range for position, altitude, speed, heading and RSSI, a time at most 5
  minutes ahead of the bridge's clock, and at most 500 positions per
  request. A malformed request is a 400, 413 or 422 that stores nothing; an
  invalid ADS-B message in a batch is dropped on its own and the rest of the
  batch is stored. For installs that already hold such rows: the reads skip
  a row dated ahead of the clock or holding a non-number, the ADS-B tab
  shows a value it cannot format as a blank instead of emptying the table,
  and the periodic cleanup now deletes those rows and every position older
  than 24 hours. An admin can do that at once through the API:
  `POST /api/admin/maintenance` with
  `{"task": "purge_aircraft_tracks", "retention_hours": 24}` (without
  `retention_hours`, the task deletes those rows but keeps positions for
  `retention_days`, 7 by default). The reads are bounded too: `max_age` of
  `GET /api/aircraft/` and `hours` of the trail are capped at 24 hours (422
  beyond; larger values used to be served, and very large ones gave a 500),
  and `GET /api/aircraft/` returns at most the 1000 most recently heard
  aircraft and a trail its 5000 newest positions, so a node that sends many
  made-up aircraft cannot make the ADS-B tab too large to load.
  Reported by [@courier6](https://github.com/courier6).

### Upgrade notes
- **Upgrade with this release's installer.** Unpack the release anywhere
  outside the install folder and run its `install-release.sh` there. The
  v0.1.0 installer cannot upgrade safely: run from a newly unpacked folder
  it starts a second, empty stack with new secrets, and run in the install
  folder it switches the images with no restore point and no rollback, and
  replaces a `.env` that has no `BRIDGE_ADMIN_PASSWORD=` line. Once this
  installer has run on an install, use only it or a newer one. A newer
  minor release (v0.3.0, say) needs that release's own installer: this one
  refuses it and names the command.
- A full restore point needs room on the install's disk: the database
  compresses to about 0.3 to 0.5 of its size, captures not at all, and a
  reserve of 1 GiB or 5 % of the filesystem, whichever is larger, stays
  free. When it does not fit, the run first removes older upgrade restore
  points; failing that, it refuses before anything changes and names a way
  out. The bridge's own `detections.db.pre-migration` copy needs room in
  its volume too.
- Restore points hold every secret of the install and both data volumes in
  plain text, on the same disk. They are not off-host backups. After
  rotating a key, remove the old restore points and the `.env.bak.*~`
  files.
- A rollback ends every session and removes the API keys, client
  certificates, users, webhooks and protocol keys created since the
  restore point: edge nodes enrolled after the upgrade enrol again.
- Protocol decryption keys imported under v0.1.0 were kept in memory only,
  so the upgrade's restart drops them: import them once more. From then on
  they are saved, under the `BRIDGE_KEYSTORE_KEY` that the upgrade adds to
  `.env`; never change or remove it once keys are saved. A hand-edited
  `docker-compose.yml` must pass `BRIDGE_KEYSTORE_KEY` to the bridge (the
  run prints a note when it does not), or imported keys stay memory-only.
- The Wi-Fi deauthentication flood alert needs v0.2.0 edges in the default
  summary mode: an older edge raises none until it is upgraded. With raw
  upload (`MLRF_SUMMARIZE=0`) older edges work too.
- A sender that posts straight to the bridge, not through the gateway, now
  gets 422 for the whole batch when its `batch_id` or any `detection_id` is
  not empty and is outside `[A-Za-z0-9_.:-]{1,128}` or contains `..`. The
  gateway already refused these ids, and every in-stack and edge sender goes
  through it.
- A versioned RF summary (`POST /api/detections/ingest-summary`) whose
  high-anomaly detection ids break the same rule is now refused with 422,
  also through the gateway, which passes these summaries on unchecked.
  SigRift's own edges use 16-character hex ids and are not affected.
- A critical RF source that persists can now raise an alert, and send a
  webhook, once a minute per node and frequency bucket instead of once every
  5 minutes.
- `GET /api/detections/anomalies/audit` lists only anomaly operations, for
  every role, admin keys included, and answers 422 to an `action` outside
  them (the accepted names are in the API reference and `/openapi.json`).
  A script that read admin, sign-in, IQ, investigation or alert-rule
  entries there must use `GET /api/admin/audit` with an admin key. In
  `GET /api/export/report` for viewer and analyst keys, the operator
  actions (`total`, `by_action`, `recent`) count only anomaly operations;
  `operator_actions.scope` says `anomaly_operations` or `all`.
- `POST /api/detections/anomalies/{id}/feedback` answers 422 to a `note`
  longer than 500 characters.
- A webhook created without a `name` is named after its masked address
  (`https://hooks.example.com/***`) instead of its full address. Existing
  webhooks keep their names.
- `POST /api/aircraft/` needs a `node_id` (at the top of the body, or the
  same one in every position) that the credential may act as, and refuses
  the whole request with 422 when a position is invalid; numbers sent as
  strings are refused. SENSOR keys may now use it (it required NODE). The
  edge's own ADS-B decoder sends its positions in its detection batches,
  which now keep their coordinates and speed (its `latitude`, `longitude`
  and `ground_speed_kt` were dropped). Aircraft positions older than 24
  hours are deleted by the first periodic cleanup after the upgrade.
- `GET /api/aircraft/` returns at most 1000 aircraft, the most recently
  heard (new `limit`, 1 to 1000, default 1000), and
  `GET /api/aircraft/{icao}/trail` at most the 5000 newest positions; both
  answers carry `truncated`, true when more were left out. `max_age`
  outside 1 to 86400 seconds and the trail's `hours` outside 1 to 24 are
  now 422 (larger values used to be served); positions older than 24 hours
  are no longer kept.

### Known limits
- **RF scores in the shipped deployment.** The gateway scores live SDR
  detections. Threat signatures and multi-node correlation do not change
  those scores or their alerts: signatures are matched on demand (Threats
  tab, "Test Match") and when an administrator re-scores. With an RTL-SDR
  and the default settings the gateway's score stays below 0.7 (a bound
  worked out from its weights), so the automatic RF anomaly alert does not
  fire; RF alerts come from the alert rules (the built-in ones included)
  and watch bands. `rf_anomaly_alert_threshold` can be lowered.
- In the default Wi-Fi summary mode, with the default weights, a network's
  anomaly score stays below 0.4, so the Wi-Fi anomaly alert (0.7) does not
  fire; Wi-Fi alerts in that mode come from the deauthentication flood
  alert.
- In the default Bluetooth summary mode the bridge stores and correlates
  the devices but does not score them, so no Bluetooth anomalies are
  recorded; raw upload (`MLRF_SUMMARIZE=0`) scores them.
- Release installs run without mTLS. The release compose file has no
  client-certificate settings, and the PKI overlay
  (`docker-compose.pki.yml`) is for a source checkout only; edge nodes
  sign in with API keys.
- An archive imported into a source checkout does not restore
  `/opt/sigrift/pki`, the PKI overlay's client certificate: issue a new one
  from the imported CA (PKI_ARCHITECTURE.md, "Enable the overlay").
- A rollback to a pre-import restore point (`--rollback <pre-import id>`)
  still carries revocations forward from the imported data: API keys,
  users, webhooks and protocol keys that only the pre-import data has
  count as deleted since and are left out. The plan lists them and the
  rollback asks for the typed confirmation; `--no-carry-revocations`
  restores the point as it is.
- The bridge writes no audit entry when it creates, revokes or rotates an
  API key (other than the master key), issues or revokes a client
  certificate, or imports or deletes a protocol decryption key. So
  `--import --replace` dates those changes against the last audit entry
  both copies share, and refuses or asks for the typed confirmation where
  that cannot decide.
- Archive format v1 had a crypto design review and a code review in
  November 2026 by AI agents, not an independent human audit. No
  independent cryptographic review of the format or its code has been done
  as of this release (SECURITY.md).
- Format v1 proves where an archive came from, not that it is the newest:
  an older archive under the same passphrase imports too, unless
  `--import --expect <value>` names the newer one. An import cannot see an
  old host that is switched off or on another network and is started
  later; two gateways with one CA then split the edge nodes between them.
- Quickstart never rolls back by itself; a failed start prints the
  `git checkout <commit> && scripts/quickstart.sh --rollback` command.
- Only the bridge checks the restore marker, not the gateway: do not start
  containers by hand while an upgrade, rollback or import is in progress.
- The known limits in the v0.1.0 release notes still apply, except the
  cookie and url advisories and the chacha20 crash, which this release
  fixes.
- The bridge still reports its own version, 4.0.0, as `server_version` in
  `/api/version`, as `version` in `/api/health` and in the in-app docs
  (both endpoints give the release in `release`), and
  the gateway's own crates still say 0.1.0 (as in its
  `THIRD-PARTY-NOTICES.txt`).

## [Unreleased]

These changes shipped in the first public release, v0.1.0, on 2026-11-23.

### Added
- **One-command host preparation for the scanners.** `scripts/scanner_setup.py
  prepare` does in one root step what a new host needed five steps for: it
  releases the RTL-SDR receiver's TV driver (as `prepare-rtl`), installs that
  receiver's udev rule as `/etc/udev/rules.d/70-sigrift-sdr.rules` and reloads
  udev, and, when NetworkManager runs, writes
  `/etc/NetworkManager/conf.d/90-sigrift-scanner.conf` (matching the spare
  Wi-Fi adapter by its permanent hardware address) unless that file is
  already in place and working, reloads NetworkManager and checks that the
  file itself made the adapter unmanaged; if it did not, it releases the
  adapter for now with `nmcli device set <if> managed no`, says the
  persistent setting did not take effect and exits non-zero. It prepares an
  adapter only in the NetworkManager states `unmanaged`, `disconnected` or
  `unavailable`, and refuses one that is connecting or connected. It targets
  only devices discovery would select, refuses a named `--usb` or
  `--wifi-interface` its own discovery would not accept, never touches a
  protected radio, never overwrites a file it did not write, and is
  idempotent. Under `sudo` without an SSH client address it prepares a Wi-Fi
  adapter only when `--wifi-interface` names it. `nmcli` and `udevadm` run
  with `LC_ALL=C`. `prepare --print` reviews every file and command without
  root and changes nothing; `prepare --check` names the targets;
  `unprepare` removes only the files that carry its marker.
- `scripts/quickstart.sh --prepare-host` runs that step without asking
  (`sudo -n` without a terminal); `--no-prepare-host` never asks or runs it.
  Both are refused with `--dashboard-only`, `--renew-tls` and
  `--scanners=none`. Quickstart passes the review and the `sudo` run exactly
  the targets `prepare --check` named, plus the SSH client address
  (`--ssh-client`) that `sudo` would otherwise drop, and reports a refused
  check as `Skipped host preparation:` with the reason before continuing.

### Changed
- A quickstart retry on an existing installation whose selected receiver has
  lost its preparation no longer stops with an error: it offers the one-time
  host preparation (or runs it with `--prepare-host`), plans again and
  continues. Measured on a Raspberry Pi: it used to exit in 2 seconds, even
  with `--prepare-host`.
- Starting the scanners now recreates a selected scanner container that is
  running but unhealthy. Docker copies device nodes when a container starts,
  so a receiver container started before the host was prepared kept the old
  permissions and never recovered on its own (measured on a Pi: quickstart's
  scanner start then timed out after 30 seconds).
- `unprepare` now says that NetworkManager takes the Wi-Fi adapter back right
  away; it previously said this happened only after a reboot.
- When the scanner plan says the host needs preparation, quickstart now
  shows what `prepare` will change and asks once (default No) when stdin and
  stdout are terminals, then plans again and continues the same run with the
  scanners that are ready. Without a terminal it never asks; it prints the
  single command and continues as before. A declined, refused or failed
  preparation never stops an install.
- The scanner plan adds one line, `Prepare this host (one command; add
  --print to review): sudo python3 scripts/scanner_setup.py prepare`, for a
  host that needs any preparation, and a `wifi <interface> note:` line for a
  ready adapter that NetworkManager manages, saying that capture pauses
  (about 17 seconds when measured on a Pi) and resumes by itself when
  NetworkManager takes the adapter, so preparing it is recommended, not
  required. Existing plan lines are unchanged; a plan that fails on an
  unprepared receiver (explicit `--scanners=sdr` or a saved-selection retry)
  now also names the single `prepare` command after the existing text.
  Whether such an adapter can be selected is one setting,
  `NM_MANAGED_POLICY`; it stays `warn` (selectable), and `require` reports it
  as needing preparation.
- **Relicensed from AGPL-3.0-only to MIT.** `LICENSE`, `NOTICE`, the
  package metadata (`pyproject.toml`, both gateway crates' `Cargo.toml`),
  the community model weights' licence and new export metadata, the README
  badge and the contributor docs now say MIT. Private preview builds made before
  this change were licensed under AGPL-3.0-only; anyone who obtained a copy
  under those terms keeps it under those terms (`NOTICE`). Contributions must not include
  copyleft-licensed code, including ports or translations of it
  (`CONTRIBUTING.md`).
- Preserve Leaflet 1.9.4's upstream BSD-2-Clause licence beside its
  vendored assets, and include SigRift's `LICENSE` and `NOTICE` in runtime
  images and release bundles. The model release (`v0.1.0-models`) ships its
  own `LICENSE` and `MODEL-NOTICE.txt`.
- For crates built on `sigrift-gateway-core` (a breaking change):
  `Config::session_absolute_timeout_hours` and
  `session_idle_timeout_minutes` are now the raw `Option<String>` of
  `BRIDGE_SESSION_ABSOLUTE_TIMEOUT_HOURS` and
  `BRIDGE_SESSION_IDLE_TIMEOUT_MINUTES` (or their options), not `i64`.
  `Config::session_config()` reads them as the bridge does and returns
  the `SessionConfig` in use, or why the gateway must not start.
- Gateway user API: `POST /api/admin/users` and `PUT
  /api/admin/users/{username}` now check their fields as the bridge's user
  API does, and refuse with 422 and a string `detail` before anything is
  stored, revoked or audited. An unknown role is now a 422 `Invalid role`
  (it was a 400), so a client that matched on 400 must accept 422. Newly
  refused, also with 422: the machine roles `sensor` and `node`, in any
  spelling; on create, a username that is not 1 to 64 characters from
  `A-Z`, `a-z`, `0-9`, `_`, `-` and `.`, or that is `.` or `..`; and a
  `display_name` over 128 or an `email` over 256 characters (counted in
  characters). The 0.1.0 gateway accepted all of these, for example a user
  named `a b` or one with the role `sensor`. Accounts already stored that
  way stay listed and can still be updated, reset and disabled (except
  `.` and `..`, which no `{username}` route reaches); mixed-case roles
  (`Admin`) and `keymaster` (within the caller's grant ceiling) are still
  accepted. The password policy still answers 400, but its 8 and 128
  character limits now count characters, not UTF-8 bytes, as the bridge
  counts them: on create, admin password reset and change-password, a
  7-character password with accented letters is now refused, and a
  128-character one is accepted.
- **Login and MFA verify need `Content-Type: application/json`.** The
  gateway's `POST /api/auth/login` and `POST /api/auth/mfa/verify` now
  answer 415 `{"detail": "Content-Type must be application/json"}` to a
  body that is not declared `application/json`, before anything is
  checked or counted (no rate-limit attempt, no lockout failure, and an
  MFA challenge is not spent). Parameters are allowed and the media type
  is read in any letter case (`application/json; charset=utf-8`), but it
  must be exactly that type: `text/plain`, a form encoding, a missing
  `Content-Type`, two of them, `text/plain;charset=application/json` and
  `+json` types are refused. The 0.1.0 gateway read any body as JSON
  whatever its `Content-Type`, so a script that posts the JSON without
  the header must now add it (see Upgrade notes: `curl -d` without `-H`
  is refused). The browser pages, the installers, the smoke scripts and
  the e2e client already send it. The standalone bridge refuses such a
  login body with 422, as it did.
- **Logout expires a stale session cookie.** The gateway's
  `POST /api/auth/logout` now also expires `session_token`, `csrf_token`
  and `bridge_token` on a 401 (no session token, or one that names no
  session) when the request carried one of those cookies; a 200 expires
  them as before. A stale HttpOnly session cookie used to survive the
  401, and the page's JavaScript cannot clear it. A 401 for a request
  that carried none of them still sets no cookie: a cross-site form post
  carries none (they are `SameSite=Lax`), and expiring them on its 401
  would let any site sign a visitor's dashboard out. A `Bearer` or
  `X-Session-Token` that names no session, sent without the cookies,
  gets no cookie either. A 500 or 503 still sets no cookie, so the retry
  the dashboard offers can end the session. The bridge's logout now
  expires `csrf_token` on 200, and on 401 when the request carried
  `session_token` or `csrf_token`; it expired nothing. The status codes
  and bodies are unchanged.
- **The gateway no longer relays a backend `Set-Cookie` for
  `session_token` or `bridge_token`**, except `session_token` from the
  SSO routes under `/api/oidc`. Only the gateway issues session cookies;
  a proxied route's attempt to set or expire one (its name read as
  browsers read it, spaces around it ignored) is dropped and logged at
  WARN with the request path. The community bridge sets neither, so
  nothing in the community stack changes; `csrf_token` and other cookies
  pass as before. The `sigrift-sentinel` add-on's OIDC router, which the
  bridge mounts under `/api/oidc` and the gateway does not shadow, hands
  the browser its SSO session as a `session_token` cookie, so that one
  cookie is still relayed from `/api/oidc` and the paths below it (the
  path as sent, case-sensitive, not percent-decoded). `bridge_token` is
  never relayed. See the upgrade note for SSO deployments.

### Public-preview review follow-up
- Browser MFA uses the gateway/bridge challenge contract and accepts complete
  backup codes. A rejected code returns to sign-in for a fresh challenge.
- Dashboard sessions in a new tab retain account controls, and logout waits
  for server revocation.
- Gateway authentication, CSRF validation, logout, and proxying handle split
  HTTP/2 Cookie headers, preserving CSRF cookies across the Python boundary.
- Fresh installers use portable temporary files on macOS and Linux, and
  quickstart preserves a requested gateway port in its generated settings.
- Gateway container health probes now use the configured HTTP/TLS mode.
  The fresh-install workflow runs on pull requests and fails when the stack
  cannot start, instead of masking failed smoke checks.
- Installers preserve literal passwords containing dollars, quotes,
  backslashes, spaces and comment characters. Model selection and checksum
  validation use portable Python helpers on macOS and Linux.
- Explicit release-version changes update the two installer-managed image
  tags after Compose validation, preserving custom settings and a backup.
- Bridge authentication rejects disabled/revoked keys and malformed expiry
  metadata on HTTP, WebSockets and cache hits, matching the gateway.

### Upgrade notes — action required before upgrading a production install
- **Keep the gateway's and the nodes' clocks in sync (NTP).** The gateway
  now drops a detection dated more than 5 minutes ahead of its own clock
  (`future_timestamp` in the batch response's `rejected_reasons`). A node
  whose clock runs ahead loses those detections, and so does every node
  while the gateway's own clock lags: for example, a Pi gateway without a
  real-time clock before NTP has synced. The edge does not report the loss.
- **Check `BRIDGE_BACKUP_ENCRYPTION_KEY` if it is set.** A value that is
  not a valid Fernet key now makes `POST /api/admin/backup` fail with HTTP
  500 and write nothing. Before, it silently wrote an unencrypted backup.
  Set a valid key, or unset the variable to keep unencrypted backups.
- **Upgrade the gateway and the bridge together; a rollback needs the
  pre-upgrade database.** New audit entries are signed in a new record
  format (v3) that only this release's bridge and gateway verify. An older
  bridge or gateway reports every v3 entry as tampered in
  `GET /api/admin/audit/verify`, and an older gateway refuses to archive
  the audit log. Rolling the code back without restoring the pre-upgrade
  `detections.db` leaves every entry written since the upgrade
  permanently unverifiable by the older release. Entries written before
  the upgrade are not rewritten and keep verifying. See "Audit Chain
  Record Format (v3)" in `src/sigrift/bridge/UPGRADE.md`, which now
  upgrades the bridge and gateway containers together.
- **`BRIDGE_MFA_KEY` must be a valid Fernet key and `BRIDGE_AUDIT_KEY`
  must be set**, or the bridge and the gateway now refuse to start in
  production. Older installers wrote `BRIDGE_MFA_KEY` with
  `secrets.token_urlsafe(32)` (43 characters, not a Fernet key): append
  a single `=` to it — that keeps already-encrypted TOTP secrets
  readable — or re-run `scripts/quickstart.sh` / `scripts/install-release.sh`,
  which repair it the same way. Do **not** replace the key with a new one
  if users have MFA enrolled. See the upgrade section of `INSTALL.md`.
- **Production refuses to start with CSRF protection turned off.** With
  `BRIDGE_ENV` `production` or `prod`, the gateway and the bridge now stop
  at startup, naming `BRIDGE_CSRF`, unless it is unset, empty or
  `enabled` (any letter case, spaces ignored): "unset BRIDGE_CSRF or set
  it to enabled". `BRIDGE_CSRF=disabled` used to be honoured in
  production, and the bridge turned CSRF off for every other value too
  (`off`, `true`, `0`, ` enabled`), so all of them are refused. The
  gateway counts an unset `BRIDGE_ENV` as production (its default), so it
  refuses there too; the bridge counts it as development, so it only
  warns, and also refuses with `BRIDGE_MODE` `production` or `prod`, as
  its other production checks do. Outside production both start and warn,
  and the two services still read the value differently: the bridge
  turns its check off for every such value, the gateway only for exactly
  `disabled`, keeping its check at the `BRIDGE_ENV` default for any
  other value (on, except with `development`, `dev` or `test`), and its
  warning says so. The shipped compose files set no `BRIDGE_CSRF`;
  remove it from a production environment that does. The bridge now
  reads the value trimmed, so ` enabled ` enables the check. The admin
  switch `PUT /api/admin/settings/security` `{"csrf_enabled": false}`
  still turns the gateway's check off until a restart (admin only,
  audited).
- **Scripts that sign in must send `Content-Type: application/json`.**
  The gateway's login and MFA verify now answer 415 to any other body
  (see Changed). The most common way to hit it is `curl -d` without
  `-H`: `curl -c jar -d '{"username":…,"password":…}'
  https://host/api/auth/login` sends
  `Content-Type: application/x-www-form-urlencoded`, which 0.1.0
  accepted. Add `-H 'Content-Type: application/json'` (or use curl's
  `--json`, from curl 7.82) to cron jobs, monitoring checks and any other
  script that signs in.
- **`sigrift-sentinel` SSO behind the gateway:** the gateway now relays a
  backend session cookie only from the SSO routes under `/api/oidc`
  (see Changed). If an SSO sign-in lands on the dashboard signed out
  after the upgrade, and the gateway logs `Dropped a Set-Cookie for a
  session cookie from the backend` with another path, the add-on issues
  its session from a path outside `/api/oidc`: keep the previous gateway
  until the add-on is updated.
- The gateway container now receives `BRIDGE_AUDIT_KEY` and
  `BRIDGE_MFA_KEY` (and no longer `BRIDGE_MASTER_KEY`). A compose file
  generated by an older `install-release.sh` is not rewritten; the
  installer warns, and the gateway entries must be added by hand.
- Edge agents now **verify the gateway's TLS certificate by default**.
  Point `MLRF_CA_CERT` at the gateway cert (in-stack compose services and
  `/api/edge/install.sh --ca-cert` do this), and regenerate older
  self-signed certs (the installers do it on re-run) so their
  subjectAltName covers the hostname/IP remote nodes use; add extra names
  with `SIGRIFT_TLS_SANS`. `MLRF_INSECURE_TLS=1` disables verification
  (development only).
- **Node credentials act for one node.** A `node`/`sensor` API key
  without a `node_id` is bound to the first node it reports for (bridge
  node routes and gateway ingest), and the first key to claim a node
  keeps it: a further key for that node must be created bound to it by
  an admin. Unbound `viewer` keys are refused on node routes; `analyst`
  keys are never bound. `BRIDGE_ALLOW_UNBOUND_NODE_KEYS=1` (bridge and
  gateway) keeps node keys unbound; it does not let `viewer` keys act
  for a node.
- **Node client certificates act only for the node their identity
  names.** With mTLS, a `node`/`sensor` certificate is accepted only when
  its identity equals the agents' `MLRF_NODE_ID`, and agents send no API
  key while a certificate is loaded, so per-agent certificates
  (`wifi-scan`, `bt-scan`, `local-edge` on a node with another id) get
  403 on every heartbeat and batch. Reissue one certificate per node
  (`POST /api/ca/issue` with `{"identity": "<MLRF_NODE_ID>", "role":
  "node"}` or `scripts/pki_bootstrap.py <node id>:node`), mount it into
  all of that node's agents and revoke the old ones.
  `BRIDGE_ALLOW_UNBOUND_NODE_KEYS` does not affect certificates.
- **Hand-edited client-certificate roles stop working.** The gateway now
  accepts a `role` in the CA's `registry.json` (`<bridge-data-dir>/ca/`)
  only when it is exactly `sensor`, `node`, `viewer`, `analyst` or
  `admin`, as the CA writes it. Another spelling (`Admin`, `ADMIN`) used
  to resolve case-insensitively, `keymaster` to KEYMASTER, and an unknown
  role, one with spaces around it or no role fell back to SENSOR. Such
  an entry now authorises no certificate: that agent's mTLS requests are
  no longer authenticated (401 wherever a role is needed) and its live
  sockets close with 4001. Entries the CA wrote are unaffected. Before
  upgrading, list the serials that would be refused with `jq -r '.issued
  | to_entries[] | select(.value.role | IN("sensor", "node", "viewer",
  "analyst", "admin") | not) | .key' registry.json`, and fix the role or
  reissue the certificate. After upgrading, the gateway logs each one at
  WARN with its serial and `field="role"` when it loads the registry.
- **API keys with a node key's id lose operator roles.** A key whose id
  starts with `node_`, `rtlsdr_`, `hackrf_`, `sensor_`, `edge_` or `sdr_`
  is now a NODE key on the bridge and the gateway whenever it is stored
  as `analyst`, `admin` or `keymaster` in any letter case. In 0.1.0 the
  bridge lowered only an exact `admin` or `analyst` and the gateway
  lowered none, so such a key kept its stored role on the gateway, and on
  the bridge too when stored as `keymaster` (which `PUT
  /api/admin/keys/{key_id}/permissions` could set), `ADMIN` or `Analyst`.
  It loses that role on upgrade, and its operator requests get 403. Both
  services log each such key at WARN when they load `keys.json` (the
  bridge: `Downgrading edge key <id> from <role> to node role`). `PUT
  /api/admin/keys/{key_id}/permissions` refuses an operator role for such
  a key with 400, and `POST /api/keys/` stores and returns such an id as a
  `node` key. Before upgrading, list the keys concerned with `jq -r '.keys
  | to_entries[] | select(.key |
  test("^(node|rtlsdr|hackrf|sensor|edge|sdr)_")) | select(.value.role |
  strings | ascii_downcase | IN("analyst", "admin", "keymaster")) | .key'
  keys.json` in the bridge's data directory, and give operator tooling a
  key whose id has none of these prefixes.
- **Check registered node hosts and ports after upgrading.** Before this
  release a node's own key could rewrite its node record through
  `POST /api/nodes/heartbeat` (bridge and Shiny dashboard; see Security).
  The upgrade stops new rewrites but does not repair a record already
  rewritten, and a valid host or port in it is still used: the bridge
  connects to the node's `host`, `port` and `rtl_tcp_port` for spectrum
  streaming and to its `host` for the SSH deploy of a rotated key.
  Compare each node's `host` and `port` in `GET /api/admin/nodes` (Shiny:
  `GET /api/nodes/`) with what you registered, and look for an
  `rtl_tcp_port` in the bridge's `nodes.json`, which no supported path
  writes: `jq -r '.nodes | to_entries[] | select(.value.rtl_tcp_port !=
  null) | .key' nodes.json` lists those nodes. Re-register any such node
  with `POST /api/nodes/register`, which replaces its whole record: set
  its map location and floor-plan position again if it had them.
- Alerts, watch bands, webhooks and decode jobs for detections the
  gateway ingests now run, asynchronously (`alerts_created` is always
  `0`); they need `UC_PROXY_SECRET`, which the shipped compose files
  require anyway. A gateway stop spools the hand-overs it still holds;
  those the bridge misses while it is down or restarting (a bridge
  restart, an upgrade) are dropped after 3 attempts and counted in
  `post_ingest_hooks.failed_*`. The bridge and gateway services get
  `stop_grace_period: 30s`. Details and the remaining changes: the
  "Upgrading" section of `INSTALL.md`.

- **API keys created from the dashboard through an older gateway never
  worked.** The gateway served `/api/admin/keys*` itself and stored them
  in a table nothing authenticates against; it now proxies key management
  to the bridge. If the gateway logs "Found API keys created through an
  older gateway's /api/admin/keys" at start-up, re-create the keys it
  lists that you still need, and check the dashboard's key list for keys
  you meant to revoke, rotate or re-role — the old API could not change
  them.

- **Shiny dashboard (`lib/shiny`) node keys.** A dashboard key is no
  longer a node credential: a node key is bound to the first node that
  heartbeats with it, and keys created before key purposes existed (no
  `purpose`, no `node_id`; listed in a startup warning) are refused for
  heartbeats until classified — bind each node's key with
  `PATCH /api/keys/<key> {"node_id": "<node>"}` and mark dashboard keys
  `{"purpose": "dashboard"}` (see `src/sigrift/edge/README.md`).
  `SHINY_LEGACY_KEY_TOFU=1` (or an end date) allows a one-off migration
  by first claim. One key shared by several nodes now works only for the
  first of them: give each node its own key.
- **Shiny dashboard (`lib/shiny`) viewer keys are read-only.** Creating an
  alert rule, acknowledging an alert, creating, rerunning or
  reprioritising a job, creating or changing a schedule, queueing a
  model evaluation, and connecting, disconnecting or retuning the
  spectrum source (`POST /api/spectrum/connect`, `GET
  /api/spectrum/disconnect`, `PUT /api/spectrum/config`) now need an
  `analyst` key (an `admin` key or the master key is one) and answer 403
  `analyst role required` to a `viewer` key — the default for `POST
  /api/keys/`, and the role of every key stored before roles existed
  (listed in a startup warning). Give the people who do these an analyst
  key: with the master key, pick the role in the dashboard's API Keys
  panel (new Role field) or send `"role": "analyst"` to `POST
  /api/keys/`. A key's role cannot be changed through the API: create a
  new key, or add `"role": "analyst"` to the key's entry in `keys.json`
  while the dashboard is stopped.
- Bridge: a key created with `POST /api/admin/keys` (the admin panel)
  without `expires_days` (or with `null`, or a blank expiry field in the
  panel) now expires after `BRIDGE_MAX_KEY_LIFETIME_DAYS` (default 365)
  instead of never, and a longer `expires_days` is capped to it, as
  `POST /api/keys/` already did. Keys created earlier keep their expiry;
  rotate long-lived node keys before they lapse. An `expires_days` of
  zero or less, or above 3650, is now a 422 and creates no key: zero or
  negative used to create a key that never expires, and from about 2.9
  million up it was a 500.
- Bridge: `POST /api/keys/` now answers 422 for an `expires_in_hours`
  above 10000000 or not finite. From 10000000 to about 7e7 hours this
  used to be accepted and capped to the maximum lifetime (201); above
  that it was a 500.

- **Gateway listening in plaintext behind a TLS-terminating reverse
  proxy.** The gateway told the bridge `X-Forwarded-Proto: https` on
  every request. Now it says `https` only on its own TLS listener, or
  when the direct peer is listed in `UC_TRUSTED_PROXIES` (default
  `127.0.0.1,::1`) and sends `X-Forwarded-Proto: https`. Otherwise the
  bridge gets `http`: its pages link `http://` assets (blocked as mixed
  content on an https page), and API key rotation answers 403. List the
  proxy's address in `UC_TRUSTED_PROXIES` and have it set the header
  (nginx: `proxy_set_header X-Forwarded-Proto $scheme;`). A gateway
  that serves TLS itself (the default install) still says `https`,
  unless a peer listed in `UC_TRUSTED_PROXIES` says
  `X-Forwarded-Proto: http`: a load balancer that took plain http from
  its client and re-encrypts. The bridge then gets `http`.

- **A reverse proxy in front of the gateway must be in
  `UC_TRUSTED_PROXIES` for the dashboard's WebSockets.** The gateway now
  honours `X-Forwarded-Host` and `X-Forwarded-Proto` only from a trusted
  proxy, and compares the `Origin`'s scheme. If a proxy rewrites `Host`
  (nginx's default `proxy_set_header Host $proxy_host`) or terminates TLS
  in front of a plaintext gateway listener, the dashboard's live feeds
  now get 403 "Cross-origin WebSocket refused" unless that proxy is
  trusted and sends `X-Forwarded-Host` / `X-Forwarded-Proto: https`. The
  default `127.0.0.1,::1` does not cover a proxy on the host of the
  compose stack: it connects through Docker's published port, from the
  gateway address of the stack's default network (for example
  `172.18.0.1`). Add `UC_TRUSTED_PROXIES` to the gateway's environment.
  The refusal is logged with the origin the gateway expected. See
  "WebSockets" in `src/gateway/README.md`.

- **The gateway refuses a `UC_LOCKOUT_WINDOW` above 86400 (24 hours).**
  It used to accept any window, but the bridge prunes the shared
  `account_lockout` table, so a longer password lockout did not hold (see
  Security). A longer `UC_LOCKOUT_WINDOW` (or `--lockout-window-secs`)
  now stops the gateway from starting with a message naming the option,
  and `PUT /api/admin/settings/security` answers 400
  `lockout_window_secs must be at most 86400` and changes nothing. The
  limit also applies to the MFA attempt limit, which uses the same
  window. Upgrade the bridge with the gateway: an older bridge still
  deletes lockout failures after 30 minutes. See "Account lockout" in
  `src/gateway/README.md`.

- **The gateway refuses a login limit of 0.** A `UC_RATE_LIMIT_MAX` or
  `UC_LOCKOUT_MAX` of 0 (or `--rate-limit-max=0`, `--lockout-max=0`)
  refused every login, administrators' included, and a
  `UC_RATE_LIMIT_WINDOW` or `UC_LOCKOUT_WINDOW` of 0 counted no attempt,
  which turned the rate limit or the lockout (and the MFA attempt limit)
  off. Each now stops the gateway from starting with a message naming
  the option; set at least 1. `PUT /api/admin/settings/security` refuses
  the same values with 400 (see Security). See "Login rate limit" and
  "Account lockout" in `src/gateway/README.md`.

- **Gateway password changes count toward the account lockout.** A wrong
  current password on `POST /api/auth/change-password` is now a failure
  like a failed login. Once an account has `UC_LOCKOUT_MAX` failures
  (default 10) within `UC_LOCKOUT_WINDOW`, from logins and password
  changes together, a password change gets 429 with `Retry-After: 1800`
  and `Account temporarily locked due to too many failed attempts.`, even
  with the right current password, until the window has passed. A locked
  account used to be able to change its password. Its user can wait out
  the window, or an admin can reset the password: a gateway password
  reset (`POST /api/admin/users/{username}/reset-password`) now also
  clears that account's lockout failures, so the user can log in with
  the new password at once. A reset used to leave them counted. If the
  bridge-owned `account_lockout` table cannot be read or written, the
  change gets 503.
- **Sessions the gateway refuses no longer work on proxied routes.** The
  gateway no longer forwards the client's `Authorization` and
  `X-Session-Token` headers to the bridge, nor a `session_token` cookie
  written with whitespace around its name (`session_token =<token>`). It
  sends only the session it verified, as `Authorization: Bearer`. It now
  reads such a cookie as the session cookie itself, as the bridge does.
  A session used from another client IP than the one it is bound to
  (`BRIDGE_SESSION_BINDING`, `ip` by default on the gateway) used to get
  401 on the gateway's own routes but still worked on routes proxied to
  the bridge, whose shipped binding is `none`. Such a request is now
  proxied as an anonymous one, so the bridge refuses it (401) wherever a
  login is needed, and that user must log in again. A client that sends
  another `Authorization` scheme to the bridge through the gateway no
  longer has it forwarded; the bridge reads none.
- **The gateway's Content-Security-Policy no longer allows inline
  script.** It now sends `script-src 'self'` (no `'unsafe-inline'`, no
  `'unsafe-hashes'`) and `object-src 'none'`; styles still allow
  `'unsafe-inline'`. The shipped pages keep working: their last inline
  `<script>` blocks and `onclick=` attributes moved into static files. A
  page or template you changed yourself to add an inline `<script>`
  block, an event-handler attribute (`onclick=`, `onload=`, ...) or a
  `javascript:` URL now does nothing there: the browser refuses it and
  logs a CSP violation in its developer console. Move that code into a
  file under `src/sigrift/bridge/static/` and load it with
  `<script src>`. For a diagnosis only, `UC_CSP_MODE=report-only` sends
  the policy as `Content-Security-Policy-Report-Only` (the browser then
  runs the inline code and logs each violation to its console; the
  gateway collects no reports) and `UC_CSP_MODE=disabled` sends no
  policy. Both remove the protection. A bridge run without a gateway now
  sends the same policy, which adds `base-uri 'self'`, `form-action
  'self'` and `font-src 'self'` to its own (it already refused inline
  script), and `payment=()` to its `Permissions-Policy`. In the compose
  stack (`docker-compose.yml`, and the compose file `install-release.sh`
  writes) the gateway now takes `UC_CSP_MODE` from `.env`, `strict` when
  unset; before, a value set there never reached it. A compose file an
  older `install-release.sh` wrote is not rewritten: add
  `- UC_CSP_MODE=${UC_CSP_MODE:-strict}` to its gateway's `environment:`.
  Upgrade and roll back the gateway and the bridge together (see above):
  this gateway in front of an older bridge refuses that bridge's inline
  handlers, so its documentation ("?") menu and Export PNG button do
  nothing; an older gateway in front of this bridge is fine. The bridge
  no longer serves FastAPI's generated `/docs` (Swagger UI) and `/redoc`
  pages, now 404: they loaded their script from a CDN, which neither
  service's policy ever allowed, so they were blank. `/openapi.json` is
  unchanged, and `static/docs/api_reference.html` documents the API.
- **Detection-config values a 0.1.0 bridge stored may stop applying.**
  `PUT /api/admin/detection-config`, `PUT /api/admin/protocols`, `POST
  /api/admin/auto-rescan` and bundle import now refuse (422) a number
  sent as a string, a boolean where a number belongs, a value out of
  range and an unknown key (see Fixed). A stored value those rules refuse
  (a string threshold, fractional snooze hours such as `0.5`, a string
  toggle, a string `auto_rescan` field, a weight object of more than 64
  entries) is left out once the bridge reads its configuration, and its
  default applies. After upgrading, look for the WARN
  `detection_config.json: stored values the configuration rules refuse
  are left out` in the bridge log, which names each one, and set those
  values again. Stored weights that sum to more than 2.0, or that with
  the default dimensions make more than 64 in one object, stay in force,
  but a `PUT` of that weight object (and so a `PUT` of the whole
  configuration `GET` returns) is refused until they fit.

### Security
- WebSocket auth fails closed when a session cannot be read. On the
  gateway, a session token in `Sec-WebSocket-Protocol` whose session or
  user row could not be read (a storage error) was taken as "no session",
  tried as an API key and refused with 401 as a bad credential; it is now
  refused with 503 `Authentication unavailable`, as the HTTP session path
  already did. The bridge did not fall through but let the storage error
  escape the handshake unhandled; it now refuses the upgrade with close
  code 1011 `Authentication unavailable`, the code its payload re-check
  already used, also for the errors of an encrypted (SQLCipher) store. A
  session whose user name, role, tenant or `enabled` flag holds a value
  of the wrong type, which the gateway already refused with 503, is now a
  storage error on the bridge too (1011 on a WebSocket, a server error on
  HTTP): an unreadable role was taken as viewer and an unreadable
  `enabled` as enabled. An unreadable scope stays refused as a restricted
  scope (4003 on a WebSocket).
- Gateway: login CSRF. Login and MFA verify are exempt from the CSRF
  token (a browser has none before it signs in) and read the body as
  JSON whatever its `Content-Type`. An attacker page could therefore
  post a cross-site `enctype="text/plain"` form, which needs no CORS
  preflight, whose field spelled a JSON object, and sign the victim's
  browser into the attacker's account. Both now answer 415 unless the
  body is declared `application/json` (see Changed).
- Gateway and bridge: the CSRF double-submit check compared the cookie
  and the `X-CSRF-Token` header with `!=`, which stops at the first
  differing character. Both now compare in constant time
  (`constant_time_eq`, `hmac.compare_digest`).
- Dashboard: a 401 logged the first 8 characters of the session token to
  the browser console. It now logs only the path.
- Gateway: the session cookie and the legacy `bridge_token` are no longer
  relayed from a proxied response (see Changed), so no bridge route but
  the SSO add-on's under `/api/oidc` can plant a session in the browser.
- Audit chain: `GET /api/admin/audit/verify` (bridge and gateway) skipped
  every entry without an HMAC as one written before the chain existed,
  wherever it was. So anyone able to write the database could append an
  unsigned entry (a forged `user_login`, say), or rewrite the newest
  entries and blank their HMACs (blanking every HMAC from an entry on
  hides a rewrite of any of them), and the chain still verified as
  intact. Both writers sign every entry, so an entry without an HMAC is
  now accepted only before the chain's first signed entry; after it, it
  is reported with the `expected` "an HMAC: only entries before the
  chain's first signed entry may have none" and an empty `actual`, and
  counted in `checked`. An archived prefix that ended with a signed entry
  (the gateway's archive anchor, or the terminal HMAC of an
  `archive_marker`) counts as signed, so blanking every live entry after
  an archive is reported as well, and the gateway refuses to archive a
  prefix with such an entry (409). Rows that predate the chain, before
  its first signed entry, still verify.
- Gateway: `PUT /api/admin/settings/security` applied a `rate_limit_max`
  or `lockout_max` of 0, which refuses every login, administrators'
  included, and cast larger counts to 32 bits, so `4294967296` was
  applied as 0 too (`4294967297` as 1). It also applied a
  `rate_limit_window_secs` or `lockout_window_secs` of 0, below a second
  or negative, which counts no earlier attempt and so turned the rate
  limit or the lockout off. It now refuses with 400, and applies and
  records nothing from the request: a count outside 1 to 4294967295 or
  that is not a JSON integer, and a window below 1 or that is not a
  number. A negative count, a fraction or a string used to be ignored
  with 200. `UC_RATE_LIMIT_MAX`, `UC_LOCKOUT_MAX`, `UC_RATE_LIMIT_WINDOW`
  and `UC_LOCKOUT_WINDOW` of 0 are refused at startup (see Upgrade
  notes).
- Node heartbeats (bridge and Shiny dashboard): `POST /api/nodes/heartbeat`
  copied every metric over the node's record, since `NodeMetrics` accepts
  extra fields. Any key bound to a node could so rewrite the `host`, `port`
  and `capabilities` an admin registered (the bridge connects to that host
  for spectrum streaming and SSH key deployment, and reads `rtl_tcp_port`
  from the record too), its `registered_at`, and the `last_seen` the server
  stamps: a future date kept a dead node active, and any other text made
  `GET /api/nodes/`, `GET /api/status` and the admin node list answer 500
  for every user and stopped every later bridge start. A heartbeat now
  stores only known metrics (`NodeMetrics`' own fields, the edge agent's,
  and the `mem_percent`, `gpu_percent` and `gpu_temp` the alert checks
  read), each only with a value of its type and range: percentages 0 to
  100, other numbers finite and not negative, temperatures -100 to 200 °C,
  counts whole, text up to 256 characters, never NaN or a bool for a
  number. Other names are ignored and a known metric with a bad value is
  cleared; the heartbeat is still accepted and still hands the node its
  queued commands. Of the `capabilities` a heartbeat updates only the edge
  agent's monitor fields (`agent_version`, `disk_percent`, `cpu_temp`,
  ...), as before, and a bad value now removes that entry. The rule is
  shared by both (`sigrift.lib.shiny.node_metrics`). Records already
  rewritten are not repaired: see Upgrade notes.
- Dashboard: the IQ download, the Wi-Fi pcap download link and the
  detection, RF anomaly and Wi-Fi anomaly exports put the key of an
  API-key sign-in in the URL (`?api_key=`/`&api_key=`), where browser
  history and proxy and server access logs keep it; with
  `BRIDGE_ENV=production` (query-key auth disabled) those downloads failed
  with 400. The links now carry no credential and are authenticated by the
  browser's session cookie, so a dashboard opened with an API key alone,
  with no password sign-in, can no longer download IQ, pcap or exports.
- Dashboard: a 401 (a session that expired or was signed out in another
  tab, or a revoked key) only rejected that request. With a leftover
  `csrf_token` cookie the page kept polling and showing data with no
  sign-in prompt. Any 401 now forgets the stored token or key and goes to
  sign-in once (`/login?next=<page>`), as the admin page does. A wrong or
  reused MFA code, also a 401, shows the server's reason instead and does
  not sign out.
- **API clients must escape radio text themselves.** Text a radio sends
  is now returned as received, no longer HTML-escaped once by the bridge
  (see Fixed): `ssid`, `security`, `reasons` and `frame_capture` in
  `GET /api/wifi/networks` and `GET /api/wifi/anomalies`, the gateway's
  own `GET /api/alerts` Wi-Fi rows (`ssid`, `reasons`), device names,
  types, class names and manufacturers in `GET /api/bluetooth/devices`
  (the gateway's own route as well), Zigbee device names in
  `GET /api/zigbee/devices`, the SSIDs and names in the Wi-Fi and
  Bluetooth whitelists, and the SSID or name a whitelist's audit note
  quotes (`Whitelisted AP <bssid> (<ssid>)`). Anyone in radio range
  chooses this text: a dashboard, SIEM view or script that inserts these
  fields into HTML must escape them, or a hostile SSID or device name
  injects markup. Alert messages, acknowledgement notes, condition-rule
  names and activity-log entries are still HTML-encoded once.
- **Back up the Wi-Fi and Bluetooth baselines before upgrading; restore
  them to roll back.** This release rewrites `wifi_baselines.json` as
  schema 2 (SSIDs as heard) on its first save, and Bluetooth baselines
  replace a name learned escaped with the name as heard. An older bridge
  reads both without converting them: its ingest still escapes SSIDs and
  names, so evil-twin matching misses every learned SSID with `&`, `<`,
  `>`, `"` or `'` until it learns that SSID again, and Bluetooth devices
  with such names raise `spoofed_identity` at every scan. Copy both files
  next to the database backup
  (`cp -p data/wifi_baselines.json data/wifi_baselines.json.pre-upgrade`,
  and the same for `bt_baselines.json`) and put them back with the
  database on a rollback. The same applies to importing a bundle exported
  by this release into an older bridge. See "Baseline Files (Radio Text
  as Heard)" in `src/sigrift/bridge/UPGRADE.md`.

### Security
- Dashboard, admin console and the other static pages: the HTML escaping
  helpers (`esc()` in `dashboard.js`, `admin.js`, `incidents.js`,
  `threats.js` and `sweeps.js`, `_escText`, `_sigEsc`, `_specEsc`,
  `_saEsc`, and the Shiny dashboard's) escaped `&`, `<` and `>` but not
  quotes, so text written into a quoted attribute could close it and add
  an event handler (stored XSS; the gateway's CSP allows inline handlers).
  A node-bound sensor key could do this with heartbeat fields (hardware and
  signal-class names in the node table's titles) and with detections it
  sends the bridge (a signal family in the RF anomaly filter and
  checkboxes, a detection ID in the Summary alerts); an analyst could do
  it with a condition-rule value, shown in the admin console's rule list
  and edit form. Every helper now escapes `& < > " '`, for text and for
  single- or double-quoted attributes.
- Values the pages wrote as markup without escaping now go through it:
  the admin node diagnostics' scanner count (`scan_count` and
  `anomaly_count`, which a sensor key sets by heartbeat: stored XSS into
  the admin console), ADS-B rows and map popups (callsign, ICAO address,
  source, last seen), drone rows, map popups for nodes, emitters and
  zones, the Wi-Fi device-cluster panel, sweep lists and details,
  training-run, scorer-weight and protocol labels, Zigbee channel and LQI,
  the RF anomaly Dismiss ID (a detection ID when the row has none) and
  frequency, a threat signature's frequencies, power, burst timings and
  test-match count, and counts the API returns (frequency, class, seen,
  frame, re-evaluation, row and delivery counts). The sweep list no longer
  builds inline `onclick` handlers from sweep IDs: they are data attributes, and
  sweep and device-cluster IDs are URL-encoded in requests. The pages no
  longer build CSS selectors from alert, node or floor-plan IDs or the URL
  hash, and the IQ capture dialog's fallback node option is built as text.
- Gateway: `POST /api/auth/change-password` checked the current password
  with no attempt limit. A stolen session could guess it without end
  (only 401 `Current password is incorrect`, nothing counted or audited)
  and, once it got it right, set a password of its choosing and log the
  owner's other sessions out. Each check is now reserved in the account
  lockout before its PBKDF2, atomically with the lockout check, as the
  login's is. So parallel guesses cannot exceed `UC_LOCKOUT_MAX` either.
  A wrong current password is audited as `auth_failure`, and a right one
  clears the count (see Upgrade notes).
- Gateway: the Content-Security-Policy allowed inline script
  (`script-src 'self' 'unsafe-inline' 'unsafe-hashes'`), and it replaces
  the bridge's stricter policy on every response. So had markup been
  injected into a dashboard page (a stored value some renderer failed to
  escape, say), an `onerror=` attribute or a `<script>` block in it would
  have run as script with the operator's session; no such injection is
  known. The policy is now `script-src 'self'` with `object-src 'none'`:
  injected markup cannot run script (see Upgrade notes). One shared table
  (`src/gateway/crates/sigrift-gateway-core/testdata/security_headers_parity.json`)
  pins the gateway's and the bridge's policies, and a static lock
  (`tests/bridge/test_csp_static_lock.py`) keeps inline script out of the
  templates, static pages, shipped JavaScript and the HTML the bridge
  builds. Every browser test now fails on a CSP violation, also in a
  window a page opens, and on the candidate gate on a page without the
  reviewed policy (`SIGRIFT_E2E_CSP=reviewed`); `tests/e2e/test_csp.py`
  checks that the browser suite records both.
- Gateway: the proxy forwarded the client's `Authorization` and
  `X-Session-Token` to the bridge whenever the gateway had not verified a
  session, and the bridge authenticates a session token itself. A
  session the gateway refused because it was bound to another client IP,
  sent as `Authorization: Bearer` or `X-Session-Token` from anywhere, so
  reached the bridge unchanged and was accepted there, since the shipped
  bridge does not check the binding. That held as well next to an API key
  the gateway accepted, as the bridge tries the session first. The proxy
  now drops both headers and sends the bridge only the session it
  verified (see Upgrade notes).
- Gateway: the session cookie was read, and dropped from proxied
  requests, only when it started with `session_token=`, while the bridge
  (Starlette's cookie parser) trims a cookie's name. A session sent as
  `Cookie: session_token =<token>` was thus no session to the gateway,
  reached the bridge unchanged and was accepted there from any client
  IP, whatever IP the session was bound to. The gateway now reads a
  cookie's name as the bridge does: such a cookie is the session, with
  the gateway's checks, and the proxy never forwards it.
- Gateway: the `Authorization` scheme was matched as `Bearer` exactly,
  while the bridge matches it in any letter case (RFC 9110 §11.1). A
  session sent as `bearer <token>` got 401 on the gateway's own routes
  and was proxied as an anonymous request with the token in it. The
  bridge authenticated it there without the gateway's IP binding check.
  Session lookup, logout, bearer API keys and the WebSocket cookie-origin
  rule now read the scheme in any letter case, as the bridge does. The
  shared table
  `src/gateway/crates/sigrift-gateway-core/testdata/session_token_parity.json`
  pins how both sides read a request's session token, the order of its
  sources included (`tests/bridge/test_session_token_parity.py` and the
  gateway's `session_tokens_are_read_as_on_the_bridge`). Bridge: an empty
  `Authorization: Bearer` or `X-Session-Token` stopped the session lookup
  there; it is now skipped, as on the gateway, and the next source read.
- Bridge with `BRIDGE_WORKERS` > 1: a key downgrade (or `revoked` /
  `enabled: false`) that one worker could not save (503 "Key change
  applied on this worker only") was retried by that worker's next save
  as the key's whole stale entry. If another worker had revoked or
  rotated the key in between, the retry wrote the key back with its old
  credential: a revoked key, or the leaked credential a rotation
  replaced, authenticated again on every worker and on the gateway, and
  the rotated-in credential stopped working. The retry now merges field
  by field: a key revoked on disk stays revoked, a rotated credential
  stays rotated (the downgrade is applied to it), and when both workers
  changed the role the lower one is kept. The pending worker also stops
  accepting such a key as soon as it re-reads `keys.json`.
- Account lockout with a `UC_LOCKOUT_WINDOW` above 1800: the bridge's
  periodic cleanup (every `BRIDGE_CLEANUP_INTERVAL`, default 1800 s)
  deleted every `account_lockout` failure older than its own 30-minute
  window, although the gateway counts the same table with its window.
  With `UC_LOCKOUT_WINDOW=86400` and `UC_LOCKOUT_MAX=10`, an attacker got
  about 10 password guesses per account every 30 to 60 minutes instead of
  10 a day. The bridge now keeps lockout failures for 24 hours (the
  gateway still prunes them to its own window every 5 minutes), and the
  gateway accepts a lockout window of at most 86400 seconds (see the
  upgrade note).
- Gateway: an API key stored in `keys.json` without a role, or with a
  value that names no role (null, a number, `""`, an unknown or padded
  name), authenticated as SENSOR on the gateway and as VIEWER on the
  bridge. So the gateway refused such a key on its own viewer routes
  (native detection queries, WebSocket feeds) while the bridge's routes
  served it, and took it for a node credential: with
  `BRIDGE_ALLOW_UNBOUND_NODE_KEYS=1`, or without a usable
  `UC_PROXY_SECRET`, it accepted the key's detection batches for any
  node. The gateway now reads it as VIEWER, as the bridge does (and as
  the admin key listing shows it), so it is refused on node routes with
  403 `Node endpoints require a node API key`; give a key that a node
  really uses the `node` or `sensor` role
  (`PUT /api/admin/keys/{key_id}/permissions`). A role-less key named
  after a registered node still submits for that node, but the gateway
  now decides that from its copy of `nodes.json` instead of asking the
  bridge to bind the key, so for a node registered in the last minute or
  so (before the bridge saves `nodes.json`) its batches get that 403
  until the file is saved or the key's first heartbeat binds it. The
  bridge's `master`
  key, which the bridge writes without a role and always reads as ADMIN,
  was SENSOR on the gateway (VIEWER once rewritten, KEYMASTER if stored
  so) and is now ADMIN there too. One shared table
  (`src/gateway/crates/sigrift-gateway-core/testdata/key_role_parity.json`)
  pins both services' role resolution.
- Audit chain: new entries (record format v3, bridge and gateway) also
  authenticate `target_ids` (the IDs of a bulk operation) and
  `tenant_id`, and length-prefix every field, so a database writer
  without the key can no longer rewrite the ID list of a bulk action,
  move an entry to another tenant's chain, or shift text between adjacent
  fields undetected. Older entries keep the coverage of their version.
- Audit chain: `GET /api/admin/audit/verify` (bridge and gateway) no
  longer returns the computed HMAC as an error's `expected`. It was the
  valid HMAC for the entry's tampered content, so anyone who could write
  the database and read the endpoint could re-sign the chain with it;
  `expected` is now a fixed description.
- Gateway: the proxy forwarded methods it does not know (`TRACE`,
  `CONNECT`, extension methods) to the bridge as `GET`, so the bridge
  ran another method than the one authentication and CSRF had checked.
  They now get 405 with an `Allow` header naming the methods the bridge
  serves.
- Gateway: the bridge gets X-Forwarded-Proto, X-Forwarded-Host and Host
  from the gateway on every proxied request. On HTTP/2 (no Host header)
  a client's own `X-Forwarded-Host` / `X-Forwarded-Proto` (and
  `Forwarded`, `X-Real-IP`, ...) reached the bridge, which builds its
  URLs from them and checks the scheme before handing out a rotated API
  key. On a plaintext listener the gateway claimed `https` itself. The
  HTTP/2 authority is now forwarded as `Host`, so the bridge's links and
  redirects no longer name its internal address.
- Gateway: a request with both `Content-Length` and
  `Transfer-Encoding`, which a front proxy and the gateway can frame
  differently (request smuggling), left its connection open, so the
  bytes after the chunked body were read as another request. When
  `Content-Length` comes first, the request now gets 400, before CORS
  (which answers every `OPTIONS`), the body limit, the path checks or
  authentication can answer it. When it comes after, hyper drops it,
  and the request is answered, framed by its chunks. Either way, and
  after every other HTTP/1.1 request with `Transfer-Encoding`, the
  gateway now closes the connection (RFC 9112 §6.1). The proxy also
  forwarded the client's `Content-Length` next to the chunked body, so
  the bridge got the body cut short, or waited until the proxy timeout
  for bytes that never came; it now frames every forwarded body by the
  bytes it read.
- Gateway: the WebSocket `Origin` check for ambient credentials is
  stricter. The scheme is compared too (an `http://` page on the
  gateway's host is no longer this origin for the `https` gateway).
  `X-Forwarded-Proto` and `X-Forwarded-Host` count only from a proxy in
  `UC_TRUSTED_PROXIES`, and only their last entry. Handshakes
  authenticated by a client certificate are now checked like
  session-cookie ones. API keys stay exempt, as does a request without
  an `Origin`.
- Gateway: the security headers (CSP, `X-Frame-Options`,
  `X-Content-Type-Options`, HSTS and the rest) now wrap the whole served
  app, so the refusals of the middlewares (authentication, CSRF, the
  body limit, the path and framing checks) carry them too. Before, only
  the routes' and the proxy's answers had them.
- Gateway: a client-certificate entry in the CA registry
  (`registry.json`) whose `role` the bridge CA would never write now
  authorises no certificate, and the gateway logs its serial and
  `field="role"` at WARN when it loads the registry. Before, `keymaster`
  in any letter case resolved the certificate to KEYMASTER, which is never
  delegated to a certificate, and an unknown, empty, non-string or missing
  role silently fell back to SENSOR. A role must now be exactly `sensor`,
  `node`, `viewer`, `analyst` or `admin`, as the bridge writes it, so
  `ADMIN` and other spellings are refused too. Entries the bridge wrote
  are unaffected; fix or reissue any hand-edited entry the gateway log
  names (see the upgrade notes).
- Bridge: a client-certificate assertion from the gateway
  (`x-auth-method: client-cert`) whose `x-auth-role` is `keymaster`, in
  any letter case, is no longer honoured, even with a valid
  `x-rust-proxy`. It counts as no credential and is logged at WARN, so
  KEYMASTER cannot reach a certificate even if a gateway ever forwarded
  it. Before, the gateway's registry check was the only thing that kept
  it from one.
- Gateway: CSRF no longer exempts a request with `Upgrade: websocket`
  (a session `PUT` with that header could change the security settings
  without the token), nor the batch ingest paths (`/batch`,
  `/api/detections/batch`): a batch sent with a user session now needs
  the `X-CSRF-Token`, as every other session `POST` does. API-key and
  client-certificate ingest still need none.
- Gateway: a mutating request authenticated by a client certificate
  skipped CSRF protection altogether, though a browser that holds the
  certificate presents it on any TLS handshake to the gateway. A
  cross-site form (`text/plain` or urlencoded `POST`, no preflight)
  could make an operator's browser with an admin certificate create an
  admin account or disable a user's MFA. Such a request (`POST`, `PUT`,
  `PATCH`, `DELETE`; no API key) is now refused with 403 when its
  `Origin` is another origin and is not listed in `UC_CORS_ORIGINS`, the
  rule a certificate's WebSocket handshake already got, whether CSRF
  protection is on or off. Agents send no `Origin` and are unaffected;
  certificates still need no CSRF token.
- Gateway: `/api/admin/keys*` is proxied to the bridge — the only writer
  of `keys.json`, which both services authenticate against — instead of
  being served from a gateway-only `api_keys` table that no
  authentication path read. Dashboard key management (list, create,
  revoke, re-role, rotate, rotate-and-deploy) now acts on the real keys.
- Gateway: `keys.json` is reloaded when it changes, so revoked keys stop
  working without a restart; `expires_at`, `revoked` and `enabled` are
  enforced.
- Bridge: a key change that `keys.json` could not record (a full disk, a
  read-only data volume) was reported as done (200 or 201, and audited),
  although only the worker that took it had it: the gateway and the other
  workers, which read `keys.json`, kept accepting a revoked key, or a key
  at its old role, until a later save succeeded, and a restart before then
  lost the change. Creating, rotating, re-roling, binding and revoking a
  key (`/api/keys/`, `/api/admin/keys`) now answer 503 in that case: 503
  `Key change could not be saved; try again` when nothing changed, or, for
  a revocation or a downgrade, which stays in effect on that worker, a 503
  that says so, audited with `"pending": "not yet saved"` (repeat it once
  `keys.json` can be written). A node key's first-use binding is refused
  too (the gateway answers 503), and the bridge refuses to start when it
  must save the initial master key, re-sync `BRIDGE_MASTER_KEY` or register
  `BRIDGE_LOCAL_NODE_KEY`, with a CRITICAL log line naming `keys.json`.
  See "Key changes return 503" in `TROUBLESHOOTING.md`.
- Gateway and bridge: API keys are looked up by their lookup hash and
  PBKDF2 runs off the async runtime with bounded concurrency, so a flood
  of random `X-API-Key` values no longer stalls the service; the
  in-stack node key is no longer seeded twice (which left an unindexed
  entry in every default deployment). Password and backup-code hashing
  are offloaded too, and parallel logins can no longer race past the
  lockout counter.
- Gateway: the per-IP login rate limit allowed one attempt fewer than
  `UC_RATE_LIMIT_MAX` per `UC_RATE_LIMIT_WINDOW` (4 a minute with the
  default 5, none at all with `UC_RATE_LIMIT_MAX=1`). It also recorded
  the attempts it refused, so a client that kept trying stayed limited for
  as long as it kept trying. It now allows exactly `UC_RATE_LIMIT_MAX`
  attempts per window, as the bridge does, and records only the attempts
  it allows: a limited client can log in again once its allowed attempts
  are older than the window. The check and the record are one atomic
  statement, so parallel logins cannot exceed the limit, and a login is
  still refused (503) when the limiter's state cannot be read or written.
  If you raised `UC_RATE_LIMIT_MAX` by one to get the number of attempts
  you meant, lower it again.
- Gateway MFA: a stored TOTP secret that is empty, not Base32 or decodes
  to an all-zero key no longer accepts codes anyone can compute (HMAC with
  an empty key). The gateway logs why, with the username, and a backup
  code still completes the login. MFA setup no longer replaces an enrolled
  user's TOTP secret and backup codes when the user lookup fails, or when
  MFA is enabled while setup runs (two tabs, a retried request): it
  answers 409, or 404 for a deleted user. For crates built on
  `sigrift-gateway-core`: `auth::totp::compute_hotp` and `compute_totp`
  now return `Result<String, InvalidSecret>`, because an unusable secret
  has no code.
- Gateway user accounts: an admin, or a leaked admin API key, could give
  a user account a machine role (`sensor`, `node`), which the bridge never
  allows, or create an account named `.` or `..`, with any role up to
  admin, that no `{username}` route (update, disable, password reset, MFA
  disable) can reach past the gateway's path guard, so nobody could
  disable, demote or reset it through the API. Both are now refused (see
  "Changed"). `POST /api/auth/change-password` accepted the current
  password as the new one, so a forced change (`must_change_password`, as
  for the generated bootstrap admin password) could be completed while
  keeping the exposed password, also by appending NUL characters, which
  hash the same. The new password is now checked against the stored hash
  and refused with 400 `Password has been used recently. Choose a
  different password.` whenever `UC_PASSWORD_HISTORY_COUNT` is above 0,
  and on a forced change even when it is 0.
- Gateway and bridge fail closed in production on a missing or invalid
  `BRIDGE_MFA_KEY` / `BRIDGE_AUDIT_KEY`, never encrypt TOTP secrets with
  an invalid key, and agree on one key-validity rule with the installers.
  The gateway's audit trail was silently disabled in the default compose
  deployment; it is now wired up.
- Edge agents (`node_agent`, `rf_scan`, `wifi_scan`,
  `detection_reporter`, `tools/signal_tester`, `lib/shiny/node_agent`)
  verify TLS by default instead of sending their API key over an
  unverified connection; the remote `iq_capture` command is
  bounds-checked.
- wifi-scan and bt-scan containers are no longer `privileged`; they get
  only the capabilities they need.
- Bridge: `X-Forwarded-Proto` and `X-Forwarded-Host` are believed only
  from the gateway (a valid `X-Rust-Proxy`) or a peer listed in
  `BRIDGE_TRUSTED_PROXIES` (loopback always). Before, any client could
  send `X-Forwarded-Proto: https` over plaintext and pass the TLS check
  on `POST /api/admin/keys/{id}/rotate`, which returns the new raw key,
  and could choose the host and scheme of generated links. A TLS
  terminator other than the gateway (nginx) must now be listed in
  `BRIDGE_TRUSTED_PROXIES` unless it connects over loopback.
- Bridge: a session whose `last_active` cannot be read as a timestamp
  (`''`, a blank, garbage, a non-text value) is refused and deleted, like
  an idle one. Before, such a value skipped the idle timeout and the next
  request reset it to now, so an idle session came back with a fresh
  idle clock (in bridge-only deployments, or through direct access to the
  bridge port). A session whose `expires_at` cannot be read is now deleted
  too, not only refused. Both timestamps are read in the gateway's one
  layout: `YYYY-MM-DD`, `T` or a space, `HH:MM:SS`, an optional fraction,
  and an optional `Z` or `±HH:MM` offset (no offset means UTC). Every
  writer of the sessions table produces it. Forms Python's `fromisoformat`
  also reads (`+0000` offsets, a comma fraction, the basic or date-only
  forms) are now refused, as the gateway refuses them. A NULL
  `last_active` (a session from before the column) still means "no idle
  information": only the absolute expiry applies until the first request
  sets it. A row edited by hand or restored from another tool must use
  that layout. The idle time counts whole seconds, as the gateway counts
  it, so a session idle for 30 minutes and half a second is still within
  the default limit in both services.
- Bridge: `POST /api/auth/logout` now ends a session that is past its
  absolute or idle limit, or whose times cannot be read: the row is
  deleted, the answer is 200 and `user_logout` is audited (as `unknown`),
  as the gateway's logout does. Before, the lookup for the audit name
  deleted such a row first, so the logout answered 401 and audited
  nothing.
- Bridge CA: a certificate revocation could silently come undone. Changes
  to `data/ca/registry.json` were serialised only within one process, so
  `scripts/pki_bootstrap.py` run against a live stack, or a second bridge
  worker, could write back a registry it had read before the revocation;
  `POST /api/ca/revoke/{serial}` had returned 200 and the gateway, which
  enforces revocation from that file, accepted the certificate again. The
  same race dropped certificates already handed out (then refused by the
  gateway) and failed changes on each other's temp file. Every issuance,
  revocation and CA creation now holds an advisory lock on
  `data/ca/.ca.lock` (a new, empty `0600` file; a symlink or anything
  other than a regular file there is refused). A change that cannot get
  the lock within 5 seconds (its holder is stopped or hung) fails with a
  503 and changes nothing; it waits on a thread of its own, so the
  bridge's other requests are not held up, and reads never wait for it. Run
  `pki_bootstrap.py` from the same release as the bridge: an older one
  takes no lock (see `PKI_ARCHITECTURE.md`, "Files").
- Gateway: a password reset or change did not stop logins and changes
  already under way with the old password. A pending MFA login (password
  step done, `mfa_token` not yet used) survived the reset, so whoever
  held the password and a second factor could still finish it within its
  5 minutes; a login whose password check (about a second of PBKDF2) was
  running when an admin reset the password still got a full session; and
  a `POST /api/auth/change-password` that was verifying or hashing when
  an admin reset the password committed afterwards, replacing the
  admin's password with its own (from a session the reset had revoked).
  Every password change, the admin reset included, now ends the user's
  pending MFA logins in the same transaction, and the MFA challenge, the
  session and the password change are each committed only while the
  password the request verified is still the stored one (a change also
  needs its session to still exist and the account to be enabled).
  Otherwise the login answers 401 `Invalid username or password` or
  `Invalid credentials`, and the change answers 401 `Current password is
  incorrect` or `Not authenticated` and changes nothing. The transparent
  upgrade of a legacy SHA-256 password hash no longer overwrites a reset
  committed while it was checked; that login is refused, as on the
  bridge.
- Bridge: the same password-reset gaps, in the bridge's own auth routes
  (bridge-only deployments behind a reverse proxy, and direct access to
  the bridge port). An admin reset or a change through the bridge
  (`POST /api/admin/users/{username}/reset-password`,
  `POST /api/auth/change-password`) left the user's pending MFA logins in
  `mfa_tokens`. The gateway shares `detections.db` and redeems those
  tokens, so with a gateway on the same database a login started before
  the reset could still be finished at the gateway's
  `/api/auth/mfa/verify`. A bridge login whose password check had passed
  when an admin reset the password still got a session (or an MFA
  challenge). A bridge change-password that was hashing its new password
  when an admin reset the password committed afterwards, replacing the
  admin's password from a session the reset had revoked. Every password
  write now ends the user's pending MFA logins in its own transaction. The
  session, the MFA challenge and the password change are each committed
  only while the password the request verified is still stored and the
  account is enabled. A change also needs its own session to still exist,
  and its replacement session is refused if a reset lands right after the
  change. Otherwise the login answers 401 `Invalid username or password`,
  and the change answers 401 `Current password is incorrect` or `Not
  authenticated` and changes nothing. A change whose replacement session
  is refused answers 200 with `reauthentication_required: true`, as it
  already did when that session could not be issued. The same binding
  applies to `routers/mfa.py`'s `/api/auth/mfa/verify` (401 `Invalid or
  expired MFA token`), which the shipped bridge does not mount.
- Bridge: `POST /api/auth/change-password` did not count wrong current
  passwords, so a stolen session could guess the account's password
  without limit: no attempt was recorded, nothing was audited, and the
  answer was never 429. Each attempt now counts against the account
  lockout the login uses (the `account_lockout` table the gateway's login
  also counts). A wrong current password is audited as `auth_failure`,
  and once the account has 10 failures in 30 minutes (logins and changes
  together) every login and change for it gets 429 `Account temporarily
  locked due to too many failed attempts.` with `Retry-After: 1800`, even
  with the right password. A correct current password clears the count,
  as a successful login does.
- Gateway: a certificate revocation written to the CA's `registry.json`
  within the same filesystem timestamp tick as the version the gateway
  had loaded (on Linux the mtime advances in ticks of a few
  milliseconds, so revoking right after issuing, or several revocations
  in a row) was never applied: the gateway reloaded the registry only
  when its mtime changed, so the revoked certificate went on
  authenticating, and its open WebSockets passed revalidation, until a
  later write. It now reloads when the mtime, size or inode changes, and
  reads again a version it read within 2 seconds of its mtime until a
  read falls outside that window, so even an in-place rewrite of the same
  size within one tick is seen.
- Bridge: an edge-decoded message's own `tenant_id` was stored as given.
  A sensor key could attach `decoded_messages` that named another tenant
  to its detection batch, and the row went into that tenant's view of a
  shared database (and was missing from the sender's own). Edge-decoded
  messages, and the ADS-B aircraft tracks they feed, are now stored under
  the bridge's own tenant: the decoded-message and aircraft stores ignore
  a record's `tenant_id` (for `POST /api/aircraft/` positions too). An
  ADS-B track from an edge's detection batch is now attributed to the
  batch's node, not to a node its metadata names. (`POST /api/aircraft/`
  still stored a position under the node it named until v0.2.0, which
  fixes that: GHSA-wh7r-c77f-pw6v.)
- Bridge: the 10 MB request-body limit checked only `Content-Length`, so
  a chunked body of any size reached the route, which buffered and parsed
  it before authenticating (an unauthenticated client got a 422, not a
  413). The bridge now also counts the bytes of a chunked body as they are
  read and answers 413 `Request body too large` once it passes the limit
  (64 MB for the gateway's `/api/internal/*` ingest hook), whatever the
  route makes of the refused read, as the gateway's limit already did. The
  limit now applies before the upperCrust ingest proxy
  (`/api/detections/batch`, `/batch`) too: that proxy buffered a whole
  body of any size, and forwarded a declared one over 10 MB. This matters
  where the bridge can be reached directly (the bare-metal dev flow); the
  default compose stack and the documented systemd unit put the gateway in
  front. Every 413 of this limit, also for a declared length and on the
  ingest proxy, now carries the security headers (CSP, `nosniff`,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`), as the
  gateway's own body-limit refusal does, and the `X-Correlation-ID`,
  `X-Request-ID` and `X-API-Version` headers, and is logged like any
  other API request. The declared-length 413 had none of them and was not
  logged. A request's logged duration now also counts the middleware's
  own checks.
- Bridge: the generated admin password file (`/tmp/sigrift-admin-pw`,
  written when no users exist and `BRIDGE_ADMIN_PASSWORD` is unset outside
  production) was opened by its fixed name without `O_EXCL`, so a symlink
  or file already there received the password, and the file was created
  with the umask's mode before it was made 0600. It is now created 0600
  with `O_EXCL` and `O_NOFOLLOW`. Whatever is already at that name is
  removed first, never written through. If it cannot be removed, for
  example another user's file in a shared sticky `/tmp`, no file is written
  and a warning is logged, as for any other write failure. The default
  container has its own `/tmp`. The risk was a shared `/tmp` in the
  bare-metal dev flow.
- Bridge: with `BRIDGE_ENV=production`, no users and no
  `BRIDGE_ADMIN_PASSWORD`, the bridge logged `Failed to seed default admin
  user` and started with no users, though the install guide says it
  refuses to start. It now refuses to start, before generating a password.
  The "Forced password change" section of the install guide, its
  "Admin password is never printed" note, the "Admin password lost"
  full reset in the troubleshooting guide and the bridge deployment
  guide's dev/production table now say so too. They described the
  generated password file for a plain `docker compose up -d`, whose
  default `BRIDGE_ENV` is production.
- Shiny dashboard: `viewer` keys, documented as read-only, could write:
  `POST /api/alerts/rules`, `PUT /api/alerts/{id}/ack`, `POST
  /api/jobs/`, `PUT /api/jobs/{id}/priority`, `POST
  /api/jobs/{id}/rerun`, `POST /api/jobs/schedules`, `PUT
  /api/jobs/schedules/{id}` and `POST
  /api/training/models/{id}/evaluate` accepted any valid key, and so did
  `POST /api/spectrum/connect` (an outbound connection from the
  dashboard host to any host and port the key holder named), `GET
  /api/spectrum/disconnect` (stopping every operator's live stream) and
  `PUT /api/spectrum/config` (retuning the receiver). They now need an
  `analyst` key, as the bridge's alert-rule, acknowledge, job and
  spectrum connect / disconnect routes do (see Upgrade notes). The
  dashboard, spectrum panel included, says so when a write is refused
  (403) instead of failing silently, and its API Keys panel shows each
  key's role and lets the master key pick the role of a new key.
- Shiny dashboard: the CSV exports (`GET /api/export/{nodes,alerts,
  training}?format=csv`) wrote cells as stored, so an alert rule named
  `=1+1` or a node host such as `@SUM(1+1)*cmd|' /C calc'!A0` ran as a
  formula in the spreadsheet of whoever opened the export. A cell that
  starts with `=`, `+`, `-`, `@`, TAB or CR is now prefixed with `'`, by
  the bridge export's rule (plain numbers such as `-85.5` are left as
  they are).
- Shiny dashboard and Bridge: the JSON exports HTML-escaped strings in
  dicts but not dict keys or strings inside lists (a node capability
  `{"tags": ["<img ...>"]}` came back raw). Every string is now escaped,
  at any depth, by one rule on both.
- Shiny dashboard and Bridge: ids checked against `[a-zA-Z0-9_-]{1,64}`
  (node ids, key ids, the node a key is bound to) and Shiny job names
  accepted a trailing newline, so `edge-01\n` was registered as a second
  node that looks like `edge-01`; the bridge's `signal_class` and
  `backend` patterns had the same gap. All now refuse it with a 422, as
  the gateway's checks already did. The bridge's backup and learned-state
  bundle downloads (`GET /api/admin/backups/{filename}`, its `/verify`,
  and `GET /api/admin/baselines/exports/{filename}`) likewise let a name
  with one trailing newline through and now answer 400.

### Added
- Learned-state export/import bundles: admin API
  (`/api/admin/baselines/*`, `/api/admin/presets/*`) plus a
  `python -m sigrift.bridge.bundles` CLI for headless
  backup/restore/migration, built on a validated `.sigrift.tar.gz`
  format (spec: `docs/bundle-format.md`). Two kinds: `export`
  (lossless same-site backup — the restore direction the one-way
  `/backup` endpoint lacked) and `preset` (fully synthetic,
  site-transferable, RF-only).
- Four synthetic environment presets shipped in-repo (`urban-dense`,
  `suburban-residential`, `rural-quiet`, `office-commercial`) so a
  fresh install starts warm instead of spending ~300 detections per
  frequency bin in learning mode, plus `SIGRIFT_PRESET` first-boot
  seeding (idempotent, provenance-gated; never overwrites learned
  state, never blocks startup on a bad preset). Timing patterns
  still learn locally.
- Periodic crash-safe baseline autosave: the bridge persists dirty
  anomaly baselines every `BRIDGE_BASELINE_SAVE_INTERVAL` seconds
  (default 900; 0 disables; admin-runtime-configurable), not only at
  graceful shutdown.
- Deterministic preset generator
  (`training/generate_preset_bundles.py`) driven by the signal
  factory — presets contain no real-site data and are reproducible
  from committed profile configs.

### Fixed
- A backup encryption key (`BRIDGE_BACKUP_ENCRYPTION_KEY`) that is set but
  is not a valid Fernet key no longer gives an unencrypted backup.
  `POST /api/admin/backup` now refuses with HTTP 500 and writes nothing (no
  file, no audit entry, no pruning). Its message says how to fix or unset
  the key, without quoting the key. An unset or blank key still writes
  unencrypted backups, and a valid key works as before.
- Bundle imports now check the structure of `wifi_baselines.json` and
  `bt_baselines.json`. A member must be an object with a `baselines`
  object, field types must match what the bridge exports, `alpha` must be
  in (0, 1], and variances and counts must not be negative. A malformed
  member is now refused with the usual 422 validation report, on the dry run
  too, before anything is applied. Before, it passed the dry run, and the
  apply could replace earlier components and then fail with a 500, leaving
  no `bundle_provenance.json` and no import audit entry. RF baselines or a
  signal whitelist of the wrong shape now also get a 422 instead of a 500,
  and an apply decodes every component before it replaces any live state.
- Edge model training no longer replaces the served model with a partial
  file. `POST /api/edge-models/model/train` writes `family_classifier.pth`
  and `family_classifier.onnx` under hidden temporary names in the same
  directory and renames them into place (the ONNX last) only once both are
  complete. Before, a save or export that failed part-way (a full disk, for
  example) left a truncated ONNX that `GET /api/edge-models/model/download`
  served with HTTP 200 and a digest of the truncated bytes, so edges that
  verify the digest accepted it. A failed job still answers 500. The
  previous model, its digest and the in-memory classifier now stay as they
  were.
- Gateway ingest refuses detections dated more than 5 minutes ahead of the
  gateway's clock. Each one is dropped on its own and counted in the batch
  response's `rejected` and `rejected_reasons` under a new key,
  `future_timestamp`; the rest of the batch is stored and still gets 200.
  Before, such detections were stored. The correlation step reads the
  newest detections of the last 10 seconds first, at most 500, so
  future-dated detections from one node kept every other node's detections
  out of cross-node correlation until they were purged.
- The SQLCipher migration of an existing plaintext database
  (`encrypt_existing_db`, run at start-up when `pysqlcipher3` is installed
  and `BRIDGE_DB_ENCRYPTION_KEY` or `BRIDGE_DB_ENCRYPTION_KEY_FILE` is set)
  no longer fails with `no such function: sqlcipher_export`. It ran
  SQLCipher's export through the standard-library `sqlite3` module, which
  does not have that function; it now runs through `pysqlcipher3`. A failed
  migration removes `<db>.encrypted` instead of leaving an empty one, and a
  data directory whose path contains a single quote no longer breaks it.
  SQLCipher at rest still does not work end to end: with `pysqlcipher3` and
  a key, the bridge's start-up fails later with `TypeError: Row() argument 1
  must be sqlite3.Cursor`, because the shared connection uses the standard
  library's row type. The shipped images do not install `pysqlcipher3`.
- A non-finite `BRIDGE_FUZZ_MAX_DURATION` (`nan`, `inf`, `-inf`) is now
  treated as malformed: the bridge logs the existing warning and enforces
  the 60 s default. Before, `nan` switched off the TX duration check, the
  300 s hard cap included. No shipped code path calls the TX safety checks
  yet, so this was latent.
- The Wi-Fi scanner now always logs why a capture round ended when
  `tcpdump` exits by itself. On a slow host the scanner could see
  `tcpdump`'s output end a moment before the exit itself, and then started
  the next round without the `exited unexpectedly` line; the last error
  line `tcpdump` printed could also be lost. Capture itself was not
  affected.
- Scanners now survive a sensor being unplugged, re-plugged or replaced.
  Before, a one-second USB drop of the RTL-SDR stopped RF scanning until an
  operator re-ran `quickstart.sh`: the receiver container kept a dead device
  and still reported healthy, and Docker could not restart it because its
  one mapped device node had gone. The Wi-Fi scanner crash-looped while its
  adapter was away and exited with an error on every stop, and the
  Bluetooth scanner scanned nothing, silently, when its adapter vanished.
  Now every scanner follows one rule set
  ([docs/sensor-lifecycle.md](docs/sensor-lifecycle.md)):
  - **Unplugged:** the scanner waits, logs one line and reports
    `sensor_absent`; it does not crash-loop or flood the log.
  - **Same sensor back:** capture resumes by itself, even if its USB device
    number, interface index or `hciN` number changed. The Wi-Fi scanner
    re-applies monitor mode. One condition for the SDR: the host must let
    the scanner open the returned receiver (see `sensor_unusable` below).
  - **Back, but the host does not let the scanner open it:** reported as
    `sensor_unusable`. This is what a re-plugged RTL-SDR looks like on a
    host that needed `prepare-rtl`, because that preparation is temporary
    and a re-plug or reboot resets the device node. Run `prepare-rtl` again,
    or make it last with the new
    `scanner_setup.py prepare-rtl --usb=<port> --print-udev-rule`, which
    prints one udev rule for that receiver for you to install. The tool
    still writes no system files itself.
  - **Different sensor in its place:** when setup recorded an identity, it
    is not used and is reported as `sensor_changed`; run `quickstart.sh`
    again to select it.
  - **Stopping** a scanner is a clean exit in every state.
  The dashboard shows these states for every scanner kind (`sdr`, `wifi`,
  `bluetooth`, `zigbee`, `adsb`) and shows recovery without a reload.
  **What changes for operators:**
  - The `rtl-tcp` service now runs `sigrift.edge.rtl_tcp_supervisor`, which
    starts `rtl_tcp` and answers the receiver's state on port 1235 inside
    the Compose network. `scan` no longer waits for `rtl-tcp` to be healthy
    before starting.
    `rtl-tcp` shows as unhealthy while the receiver is away; that is
    expected.
  - With managed scanner setup, `rtl-tcp` is given the receiver's USB bus
    directory (`/dev/bus/usb/BBB`), where it was given one device node. It
    can therefore see the other device nodes on that bus; what it can open
    is still limited by each node's permissions. This is what lets a
    re-plugged receiver return without an operator. Because of it, setup
    now refuses a receiver whose device node belongs to group root, or to a
    group that another device on the same bus shares: run the printed
    `prepare-rtl` command first.
  - Setup refreshes a saved sensor whose device number changed (and its
    group, when the new group passes the rule above), and upgrades an
    overlay written by an earlier version, including while the earlier
    `rtl-tcp` container is still running; it still refuses a different
    sensor.
  - Scanner status reports may carry a `reason` (`starting`,
    `sensor_absent`, `sensor_changed`, `sensor_unusable`, `capture_failed`)
    with state `error`. A scanner that meets an older bridge sends its
    report again without it.
  - New variables set by setup: `MLRF_SDR_USB`, `MLRF_SDR_IDENTITY`,
    `MLRF_WIFI_IDENTITY`; `MLRF_RTL_STATUS_PORT` (default 1235);
    `MLRF_BT_ADAPTER` may be a Bluetooth address as well as `hciN`.
  - Not followed: a Wi-Fi adapter that returns under a different interface
    name, or any sensor moved to a different USB port. Both need setup to be
    run again. Bluetooth is still not part of managed scanner setup: a
    replaced Bluetooth adapter is noticed only when `MLRF_BT_ADAPTER` is an
    address, and is selected by changing that setting. The Bluetooth
    scanner no longer counts BlueZ's cached device list as a working scan
    of the selected adapter.
- RF scanner: signal classification now works at real receiver levels. The
  classifier was trained on windows scaled to unit average power, but the
  Compose scanner (`rf_scan`) passed it receiver-scaled samples. On
  synthetic test signals that took accuracy from 92% to 15–35%, and at
  typical receiver levels every window was labelled `ask` with high
  confidence. Each window is now scaled to unit power before inference
  (90–92% on the same test at every level tried). Reported power and SNR
  still describe the raw capture. Detections stored before this fix keep
  the label they were given.
- Signal families: the shipped model's classes `ask`, `psk`, `qam`, `fsk`,
  `msk` and `dsss` were given the family `UNKNOWN` by the gateway and the
  bridge, which raised their anomaly score and could trip the default
  "Novel Signal Detected" alert rule on ordinary signals. They now get
  `ASK`, `PSK`, `QAM`, `FSK`, `FSK` and `SPREAD_SPECTRUM`, and the scanner's
  own family labels cover all 16 classes (its `lora-css` summaries now say
  `SPREAD_SPECTRUM`, as the bridge always did). Rows stored earlier keep
  `UNKNOWN`.
- RF scanner: it no longer runs with class names that do not fit the model.
  If the model's `_metadata.json` is missing or lists a different number of
  classes than the model outputs, the scanner logs the reason and exits
  instead of mislabelling every detection, and it no longer borrows another
  model's metadata file from the same folder. `quickstart.sh` now refuses to
  activate a downloaded model whose metadata file is absent from the
  release, cannot be fetched or fails its checksum. With managed scanner
  setup it also refuses a local model that has no metadata file, changing
  nothing, and scanner setup refuses to start the SDR scanner without
  `models/open-default_metadata.json`; an older installation that starts its
  scanners itself gets a warning instead. **If
  you supply your own model, put its `<name>_metadata.json` (with a
  `classes` list in the model's output order) next to it.**
- RF scanner: the capture length, `edge_inference.py --benchmark` and its
  stdin mode now follow the model's input length (8,192 samples for the
  shipped model) instead of assuming 4,096. `MLRF_INPUT_SAMPLES` is used
  only for a model whose input length is not fixed.
- Docs: the classifier has about 420,000 parameters, not the 525,000 and
  800,000 that `training/README.md` and `edge.py` stated.
- Dashboard: muting alert sounds now silences every alert sound. A browser
  notification for a critical or warning alert was shown without
  `silent`, so the operating system could still play its notification
  sound, and an alarm already playing when the operator muted kept
  playing to its end. Notifications are now silent while muted, muting
  stops a sound in progress, and the mute follows the setting changed in
  another tab. The mute button also reports its state to assistive
  technology (`aria-pressed` and a label that says what it will do).
- Hourly detection aggregates kept only one family per signal class on
  every bridge start after the first. The start-up schema script
  re-created the family-less unique index `idx_agg_unique (hour, node_id,
  signal_class)` that migrations 34 and 37 had dropped, so `INSERT OR
  REPLACE` overwrote one family's row with another's (for example
  `802.11n` and `802.11ac` under `wifi`). The script now creates the
  family-aware `idx_agg_unique_v2` and drops the old index, which repairs a
  database earlier starts re-created it on; later starts change nothing.
  Hours aggregated while the old index was in place are not rebuilt.
- Dashboard edge-onboarding card: it showed "No edge agents are reporting
  yet" on every status poll, even while nodes reported, and never showed
  the "In-stack scanners registered, awaiting heartbeat" state for a
  quick-start stack whose scanner key is already registered. Two versions
  of the card's code were loaded and the older one won. The card now
  hides once any node reports, and Copy command puts only the command
  with the key placeholder turned into a `# REPLACE WITH YOUR KEY`
  comment on the clipboard (a second handler also copied the raw
  `--api-key YOUR_NODE_KEY` command, which runs and fails with 401 in a
  loop instead of failing at once). Hide still lasts until the browser
  tab is closed, reloads included; a browser that blocks site storage
  keeps it hidden until the next reload.
- Dashboard Summary: a Wi-Fi, Bluetooth, Zigbee or SDR source that has
  not answered since the page loaded now turns its group red after two
  poll cycles, as one that stops answering does; before, it never did.
- Dashboard frequency panels: 162.4–162.6 MHz is labelled NOAA Weather
  (it was VHF), and suspicious frequencies list high severity first, then
  medium, then low (high ranked with low, below medium).
- Alert rule builder: the signal-class value field suggests the classes
  seen in the last 24 hours. It read a field `/api/status` does not
  send, so it never suggested anything.
- RF anomaly queue: Purge Resolved now asks before it re-evaluates and
  dismisses every resolved anomaly server-side, as the Wi-Fi Purge
  Resolved does; one stray click dismissed them all. Select all, Dismiss,
  Escalate and Export name anomalies only by their stored row ID: an
  anomaly (or, grouped, a group) without one has a disabled selection
  box, where it was sent by its detection ID (refused, so nothing was
  dismissed) or by its list position (which dismissed whichever anomaly
  had that row ID). The Wi-Fi and Bluetooth queues follow the same rule:
  ticking an anomaly without an ID sent an empty ID (Bluetooth: ID 0)
  to bulk Dismiss and ticked Select all.
- RF, Wi-Fi and Bluetooth anomaly queues: the bulk-action bar (select
  all, "0 selected") now hides once the last anomaly is dismissed or
  gone, and a selection no longer counts anomalies that have left the
  queue.
- RF anomaly scoring legend: its icon opens the legend again (a click
  on it toggled the legend twice).
- RF deep dive: the Multi-Node Correlation step shows the icon of the
  grade it settles on, not the "—" of an unchecked step. View on an IQ
  capture opens the deep dive of that capture (class, node, frequency,
  captured waveform, feedback and Mark as known), not an empty
  "Unknown" one.
- Wi-Fi and Bluetooth: the "Also: ..." badge on an anomaly card now
  links a MAC seen by both panels; the panels called the dashboard's
  entity index with the wrong arguments, so nothing was ever linked.
- RF, Wi-Fi and Bluetooth: a critical or anomalous anomaly reaches the
  threat timeline once, not again on every refresh (each 15 s for RF
  and Bluetooth, 8 s for Wi-Fi). Bluetooth events are now drawn in the
  timeline's Bluetooth colour and row, not as unknown-protocol grey
  "BT observation" marks.
- Wi-Fi and Bluetooth: a whitelisted AP or device shows as Authorized
  as soon as the whitelist has reloaded, not at the next poll.
- Wi-Fi: a network or client without a signal reading (or a client
  without a data rate), or with an empty one, shows "--", not a bare
  " dBm" or " Mbps".
- Bluetooth: a node reported without an RSSI is no longer marked as the
  strongest observer of an anomaly, and a device search with no match
  says "No devices match the search", not "No all devices".
- Gateway image builds could ship a gateway compiled from other sources.
  The builder's cargo `target` cache mount is shared by every build on a
  host's BuildKit, and cargo takes a workspace crate as fresh when none of
  its source files is newer than its cached build; `COPY` keeps the
  checkout's mtimes. So building a checkout made before another
  checkout's build (two clones, a candidate run after another) reused
  that build's binary: cargo printed `Finished` with nothing compiled.
  The build now touches `src/gateway` first, so the workspace crates are
  always compiled from the sources being built (dependencies stay
  cached). A single checkout updated in place (`git pull`, `git checkout`
  rewrite the files they change) was rebuilt correctly before too.
- Dashboard and admin pages served by a bridge without a gateway: the
  documentation ("?") menu never opened, and the spectrogram's Export PNG
  button did nothing. Both ran from inline handlers, which the bridge's
  own policy (`script-src 'self'`) refuses. They are now bound by
  `static/docs_dropdown.js` and `static/spectrogram_viewer.js`, so they
  work under either service's policy. The dashboard's inline copy of
  `static/auth_guard.js` is gone too.
- Removed `static/sweeps.js` and `static/wifi_fingerprint.js`, which no
  page loaded (the former built `onclick=` markup, the latter read a
  session key nothing writes). The `/api/sweeps` and
  `/api/wifi/device-clusters` APIs are unchanged. The WiFi tab's Device
  Clusters panel, which only `wifi_fingerprint.js` would have filled,
  stays empty as before.
- Gateway: a page loaded a few seconds after the previous request could
  lose one of its scripts, or an API call, to a 502 "Proxy error"; when
  the dashboard lost a script it needs, it stayed blank. The gateway kept
  an idle connection to the bridge for reuse for 90 seconds, but the
  bridge (uvicorn) closes one idle for 5 seconds, and a request sent on a
  connection as the bridge closed it failed. The gateway now stops
  reusing a bridge connection idle for 2 seconds
  (`BACKEND_POOL_IDLE_TIMEOUT`), and the bridge image states its 5-second
  keep-alive (`--timeout-keep-alive 5`);
  `tests/bridge/test_gateway_backend_keepalive.py` keeps them apart.
- Dashboard and admin dialogs taller than the window could not be
  scrolled: centred, their top sat above the window and their bottom
  below it, out of reach. On a laptop screen the signal deep-dive with a
  spectrogram lost its close button and the spectrogram's controls,
  Export PNG included, and its investigation checklist. Such a dialog now
  scrolls from its top; one that fits stays centred.
- Node records saved with a value of the wrong type (by an earlier
  heartbeat, or edited by hand) no longer fail their readers: the node
  listings and WebSocket snapshot, `GET /api/status`, the admin node list
  and diagnostics, the bridge start-up and the heartbeat's alert checks
  (bridge and Shiny), and on the bridge the map and geo endpoints
  (`GET /api/geo/map`, `/heatmap`, `/coverage`, `/activity`,
  `GET /api/nodes/locations`, `GET /api/maps/overlay`), the TDOA position
  lookup, the spectrum node list and `POST /api/spectrum/connect`, and the
  SSH deploy of `POST /api/admin/keys/{key_id}/rotate` (whose 500 lost the
  key it had just rotated). A missing or unreadable `last_seen`, or one
  more than 60 s ahead of the server's clock, is status `unknown`; one
  without a UTC offset is read as UTC; a latitude or longitude that is not
  a number in range is no location (the node is left off the map, not
  every node); any other bad field reads as not reported. Of the
  `capabilities` only the monitor fields a heartbeat copies there are
  checked; the admin's other entries are listed as registered, also one
  named like another metric (`status: "lab"`). A non-numeric
  `disk_percent` or `mem_percent` no longer makes the heartbeat answer 500
  after its record was saved, which cost the node its queued commands.
- `POST /api/spectrum/connect`: a node whose stored host is not a valid
  hostname or IP address (also the empty host a registration without one
  stores) is a 409 `Node '<id>' has no valid host registered` instead of a
  500, and a stored `port` or `rtl_tcp_port` that is not a whole number
  from 1 to 65535 (also the `port` 0 a registration without one stores)
  reads as the default, 8080 for the HTTP fallback and 1234 for rtl_tcp,
  instead of a 500 or a connection to port 0.
- Dashboard Summary and admin Nodes tables: one node reporting a value that
  is not a number (for example `cpu_temp: "hot"`) left the table empty for
  every node, the dashboard's on "Loading nodes...". Each number a node
  view formats (CPU, memory, temperature, uptime, latency, detection rate,
  and the fleet overview and diagnostics figures) now shows `--` when it is
  not a finite number, and the other nodes render as before.
- Dashboard: Escalate on selected RF or Wi-Fi anomalies dismissed them
  (`PUT .../anomalies/bulk/dismiss`) and then reported them escalated. It
  now calls the new `POST /api/detections/anomalies/bulk/escalate` and
  `POST /api/wifi/anomalies/bulk/escalate` (analyst role, 1 to 100 IDs),
  which dismiss nothing and raise one critical `anomaly_escalated` or
  `wifi_anomaly_escalated` alert per request (stored, sent to the live
  alert feed, webhooks and syslog). The alert names every anomaly it
  escalates (`anomaly_ids`; the first five described in its message), so
  an escalation of many anomalies adds one alert to the 200-alert store
  instead of pushing older alerts out, and sends one webhook and syslog
  message. An anomaly that an unacknowledged escalation alert already
  names is not alerted again (`already_escalated`); acknowledging that
  alert lets its anomalies be escalated again. Unknown IDs, and those of
  another tenant, are listed in `not_found`. The answer gives the new
  alert's `alert_id` (`null` when none was raised). The dashboard says how
  many anomalies the alert covers and, for a selection of more than 100,
  says so instead of sending a request the server refuses. The gateway
  proxies both endpoints to the bridge.
- Dashboard: the RF Intelligence anomaly queue in its default, ungrouped
  view threw on the first anomaly and showed "Failed to load anomalies",
  so no RF anomaly could be listed or acted on there. It lists them again.
- Dashboard: the Wi-Fi and Bluetooth panels opened no live socket for a
  cookie session (a new tab, or a sign-in that left no stored token). They
  now do, as the status and alert sockets already did.
- Dashboard: an error response lost the server's reason (`detail`): every
  failure became `HTTP <status>`, so MFA, IQ capture, whitelist and bulk
  action errors showed a generic message. The reason is shown again, as
  text.
- Admin console: a failed API key listing showed "No API keys"; it now
  says the listing failed and why. A refused key role change was silent
  and the select kept showing the refused role; it now shows the reason
  and the role still in effect. A role change refused with 403 (a role
  above the admin's own, the keymaster role, the master key) signed the
  admin out; it is now reported like any other refusal, and the admin
  stays signed in. A keymaster key's role select showed "Sensor"; it
  shows Keymaster. The crypto key panel showed `HTTP <status>` instead of
  the server's reason, and a failed crypto key listing could leave "No
  crypto keys" on screen.
- SSIDs and device names showed HTML entities, such as `Joe&#x27;s
  iPhone` or `AT&amp;T`: both Wi-Fi ingest routes,
  `POST /api/bluetooth/ingest`, `POST /api/zigbee/ingest` and the Wi-Fi
  and Bluetooth whitelist forms HTML-escaped them before storing them, and
  the pages escaped them again. They are now stored as received (SSIDs
  still lose control characters and are cut to 32 bytes; Zigbee names to
  64 characters) and escaped where they are shown, as
  `POST /api/bluetooth/ingest-summary` already stored them. Wi-Fi security
  and frame text, and Bluetooth type, class name and manufacturer, follow
  the same rule, and Wi-Fi anomaly frame captures are no longer escaped a
  second time. Alert messages stay HTML-encoded once, as documented.
  The Summary tab's activity log showed every event with entities as well
  (a Wi-Fi auto-alert entry read `Joe&#x27;s &quot;Cafe&quot;`): the bridge
  stores activity events HTML-encoded once, and the dashboard now decodes
  that layer before showing them, as it does for alert messages.
  Saved Wi-Fi baselines (`wifi_baselines.json`, also in exported bundles)
  move to schema 2: a schema 1 file is decoded on load and saved as
  schema 2, so evil-twin matching keeps working for SSIDs with `&`, `<`,
  `>`, `"` or `'`. The decode undoes exactly the five entities the old
  escaping wrote (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#x27;`), so an SSID
  such as `Bob&copy` is kept as it is. A Bluetooth baseline that learned a
  name escaped matches the same name as heard, and keeps it from then on.
  Rolling back past this release needs the pre-upgrade baseline files:
  see the upgrade notes.
  **Data note:** rows stored before the upgrade (Wi-Fi networks and
  anomalies, Bluetooth devices from `/api/bluetooth/ingest`, Zigbee
  devices, whitelist SSIDs and names) are not rewritten and keep showing
  the entities until retention removes them. Whitelist notes are still
  stored escaped.
- Admin console: a condition rule's hover title showed its conditions
  escaped twice (`&amp;lt;`), and `<em>no conditions</em>` as text.
- `src/sigrift/bridge/UPGRADE.md`, Docker upgrade and rollback: the
  commands used names compose never creates. `docker tag gateway:latest
  gateway:previous` failed (compose builds `<project>-gateway`), retagging
  `bridge:*` did not change what compose runs, and the restore mounted a
  new, empty `bridge_data` volume instead of the stack's
  `<project>_bridge_data`, so it failed and `docker compose up -d` started
  the new release again. No Docker step made the
  `detections.db.pre-upgrade` it restored either. The upgrade now tags the
  running images (`docker compose images -q`) and copies the stopped
  database inside the volume through the bridge service; the rollback
  restores that copy the same way and gives the previous images the names
  compose runs for each service (`image_of`; `docker compose config
  --images gateway` also lists the bridge it depends on), starting nothing
  if a tag fails. Release installs pin the previous release's tag again
  instead.
- Node commands: the bridge (`POST /api/nodes/{id}/command`, `POST
  /api/admin/nodes/{id}/command`) and the Shiny dashboard (`POST
  /api/nodes/{id}/command`) now refuse `capture_start` and `capture_stop`
  with a 422. The edge agent has no handler for either and dropped them
  with an INFO log, while the bridge reported them queued and then
  dispatched. The accepted commands are `restart`, `update`,
  `update_config`, `status` and `ping`; IQ captures go through the
  bridge's `POST /api/nodes/{id}/capture`, as before.
- Bridge admin node routes: `POST /api/admin/nodes/{id}/command` took any
  command name for any node id, and both it and `PUT
  /api/admin/nodes/{id}/config` queued without a limit or a lease. Both now
  apply the checks of `POST /api/nodes/{id}/command`, before anything is
  queued or audited: a command outside the list above is a 422, a node
  that is not registered is a 404 (`Node '<id>' not found`), and a node
  with 100 commands already pending is a 429. Tooling that queued names of
  its own now gets that 422, as do `restart_scanner` and `run_diagnostics`,
  which older admin panels sent and the agent ignored. A command or config
  push that the node has not collected within 5 minutes is dropped, as
  other node commands already were: an admin `restart`, `update` or config
  push for a node offline longer than that no longer runs when the node
  comes back, and the response still reads `queued` (`config_queued:
  true`). Deregistering a node (`DELETE /api/admin/nodes/{id}` or `DELETE
  /api/nodes/{id}`) drops the commands still queued for it, so a node
  registered again under that id does not run them.
- Bridge admin panel: the nodes table's **Restart** button sent
  `restart_scanner`, which the edge agent ignored, so it did nothing. It
  now sends `restart`: the agent restarts every node service, `rf-edge`,
  `mlrf-bt-scanner` and `wifi-scan`, and then the node agent itself
  (`mlrf-agent`), and the node stops scanning and reporting while they
  restart. The confirmation says so. **Diag** queued
  `run_diagnostics`, which the agent cannot run; it now opens the node's
  diagnostics view, built from its heartbeats.
- Bridge: it now refuses to start on a database that a newer bridge has
  migrated (PRE-68), for example after the code alone was rolled back.
  When `schema_version` holds a migration newer than its own newest one,
  it logs CRITICAL and stops with `Database schema has migrations [...]
  newer than this build`, before it runs any schema statement. Before, it
  ran against a schema it did not know. Versions at or below its newest one
  (including the gaps 39 and 44) are accepted, and a database without
  `schema_version` starts as before. Bridges from before this release do
  not check. Rollbacks, and when a pre-upgrade restore is safe:
  `src/sigrift/bridge/UPGRADE.md`.
- Gateway: it now refuses to start on a database that a newer bridge has
  migrated, as the bridge does (PRE-68). When `schema_version` holds a
  migration newer than the bridge release the gateway was built with, it
  exits 1 with an error starting `schema: Database schema has migrations
  [...] newer than this gateway build`, before it changes anything in the
  database. It checks again when its wait for the bridge ends (the bridge
  answered, or 60 s passed), before it listens, so a gateway started
  before a newer bridge migrated the database refuses too when the bridge
  committed its migrations by then. A migration committed later (a bridge
  slower than that to start, or one upgraded on its own while the gateway
  runs) is refused only at the gateway's next start: upgrade and roll back
  the two together. Before, a gateway rolled back on its own (or run with
  `up --no-deps`, or outside compose) kept running against the newer
  schema, after adding its `sessions.scope` column and its `nodes`,
  `pending_commands` and `password_history` tables to it. Versions at or
  below the newest known one (including the gaps 39 and 44) are accepted.
  A database without `schema_version` (fresh, or not migrated by the
  bridge yet) starts as before. A `schema_version` that cannot be read
  refuses too. Gateways from before this release do not check: never
  start one on a database a newer release has migrated. Rollbacks:
  `src/sigrift/bridge/UPGRADE.md`. For crates built on
  `sigrift-gateway-core`: `BuilderError` has a new `Schema` variant for
  this refusal, so an exhaustive `match` on it needs an arm for it.
- The audit log's severity filter (`GET /api/admin/audit?severity=…`)
  failed with a 500, on the bridge and on the gateway, as soon as the log
  held an entry without details (a dismiss, account audits, bulk RF
  actions). Such entries now count as `info`, on both.
- Gateway `GET /api/admin/audit`: `total` was the size of the whole audit
  log whatever the filters (`action`, `operator`, `node_id`, `target_id`,
  `search`, `start`, `end`, `severity`), so a client paginating on it saw
  pages that did not exist. It now counts the entries the filters select,
  as on the bridge, read in the same snapshot as the page, and a failed
  count is a 500 instead of `total: 0`. (The bundled admin UI pages on
  the page size and was not affected.)
- Gateway `GET /api/admin/audit?search=…` treated `%` and `_` in the
  search term as LIKE wildcards, so searching for `%` or `_` listed
  nearly every entry. The term now matches literally (`\`, `%` and `_`
  are escaped), as on the bridge.
- Gateway `GET /api/admin/audit?severity=` (empty) listed nothing: it
  matched entries whose severity is the empty string. An empty severity
  is now no filter, as on the bridge.
- A genuine audit entry written with an integer, `None`, NaN, `-0.0` or
  boolean `freq_hz`, or with `None` as `signal_class`, `node_id`,
  `operator` or `note`, was reported as tampered: it was hashed as passed
  but verified as stored. These values are now stored, hashed and
  returned as they read back (`None` and NaN frequencies as `0.0`, `None`
  text as `""`), and a non-numeric `freq_hz` is refused. Entries written
  that way before this release still fail and need manual triage
  (`src/sigrift/bridge/UPGRADE.md`).
- Bridge CA: opening the CA with a key directory that is the CA
  directory under another name (a symlink, or `BRIDGE_SECRETS_DIR`
  pointing at the data directory) or a key path symlinked to the old
  `data/ca/ca.key` no longer deletes the CA private key. The key
  migration saw the same file twice and removed the "legacy" copy.
- Bridge: a `keys.json` whose `keys` section is not an object, or holds
  entries of which none is valid, is treated as unreadable: it is
  restored from `keys.json.bak` (or startup is refused), and at runtime
  the last good key set is kept. Before, it loaded as an empty key store
  and startup replaced `keys.json.bak` with it, losing every API key.
- Shiny dashboard: the master key can no longer be revoked (`DELETE
  /api/keys/master` is a 400; rotate it instead), and the dashboard no
  longer offers it. On an install that already revoked it, a restart
  writes a new master key to `initial-master-key.txt` (mode 0600) in the
  data directory, as on first start, and keeps every other key.
- Shiny dashboard: the key list flags a key the server rejects as expired
  (`expired`), and shows "Expired" for it, also when its stored expiry
  cannot be parsed (that used to read "Never").
- Bridge: both key lists (`GET /api/keys/`, `GET /api/admin/keys`) flag a
  key that bridge auth rejects as expired (`expired`), also when its stored
  `expires_at` cannot be parsed: `GET /api/keys/` lists that as `null`,
  which read as "never expires". A disabled or revoked key is not flagged.
  `GET /api/keys/` now lists `expires_at` as auth reads it: a stored value
  with surrounding whitespace is no longer listed as `null`, and one
  without a UTC offset is listed as UTC. `GET /api/admin/keys` keeps
  listing the stored value and adds `effective_expires_at`, the instant
  bridge auth applies (`null` when there is none or it cannot be parsed).
  The bridge admin panel's key list shows that instant, with its year, and
  EXPIRED from the flag, not from the browser's clock, date parser or time
  zone: a stored value without a UTC offset is no longer shown as local
  time, and one bridge auth cannot parse is shown as stored and EXPIRED,
  never as "Invalid Date" or as a date the browser guessed. The flag is
  bridge auth's verdict: the gateway reads a hand-edited `expires_at` with
  its own parser, so for example `2999-01-01T00:00` (no seconds) is listed
  as not expired and works on bridge routes but is refused by the
  gateway's own routes.
- Shiny and Bridge: a request body holding `NaN` or `Infinity` anywhere
  now gets a 422 instead of a 500, and an out-of-range key lifetime a 422
  instead of a 500 from the overflowing expiry date.
- Gateway proxy: an HTML page whose links the gateway rewrote (to hide
  `UC_PYTHON_URL`) kept the bridge's `Content-Length`, which no longer
  matched the body. Clients waited for bytes that never came, or misread
  the next response (a debug build panicked). The rewritten page now has
  its own length and a weak `ETag`. The rewrite no longer touches a
  longer port (`:8001` inside `:80010`), compressed bodies or byte
  ranges, or bytes that are not UTF-8. A `HEAD` for such a page has no
  `Content-Length` (it gave the length before the rewrite) and the weak
  `ETag`, and a `304` to a client holding the weak `ETag` sends it back
  weak. A bridge redirect to its own address (`Location` or
  `Content-Location`, e.g. a trailing-slash redirect) now goes out as
  the gateway path, unless that path starts with `//`, which a browser
  would follow to another host.
- Gateway proxy: a header the bridge sent more than once (several
  `Set-Cookie` fields) reached the client with only its last value, and
  a repeated request header reached the bridge with only its last value,
  although the gateway's own checks read the first. Every value is now
  forwarded, in order. Headers a `Connection` field names are no longer
  forwarded in either direction (RFC 9110 §7.6.1).
- Bridge: a `BRIDGE_SESSION_ABSOLUTE_TIMEOUT_HOURS` above 10000000
  (about 1141 years, the ceiling API key lifetimes have) is now logged
  and ignored, and the default of 24 hours applies. From about 7e7 hours
  up, the session expiry overflowed and every login (`POST
  /api/auth/login`) answered 500. A value below 1 is still ignored, and
  now logged too.
- Gateway: `BRIDGE_SESSION_ABSOLUTE_TIMEOUT_HOURS` and
  `BRIDGE_SESSION_IDLE_TIMEOUT_MINUTES` (and their command-line options)
  are read as the bridge reads them. A value of zero or less was used as
  it was, so every session expired as it was created, or was idle at its
  next request, and session logins were locked out; it now gives the
  default (24 hours, 30 minutes), with a warning in the gateway's log. So
  does a value that is not an integer, which stopped the gateway from
  starting, and one of more than 4300 digits, which Python's `int()`
  refuses. Surrounding whitespace, a `+` sign and underscores between
  digits (`1_000`) are accepted, as on the bridge. An absolute timeout
  above 10000000 hours gives the default, with a warning, as on the
  bridge. A value
  written with digits other than 0-9 (`１５`, which the bridge reads as
  15) still stops the gateway from starting, now with a message that
  names the variable: the gateway does not read it, and its default could
  keep sessions the bridge has ended.
- Gateway: a huge absolute session timeout no longer breaks logins. From
  about 2.3e9 hours every login panicked and the client lost its
  connection; from about 7e7 hours the login got a session that its first
  request deleted, because its expiry was past year 9999, which neither
  the gateway nor the bridge reads. A session's expiry is now never later
  than `9999-12-31T23:59:59+00:00`. `PUT /api/admin/settings/security`
  now refuses with 400 a `session_absolute_timeout_hours` above 10000000,
  and a session timeout that is not an integer (it used to ignore one and
  answer 200); a refused request applies and records nothing. A
  `session_idle_timeout_minutes` above 9223372036854775807 is used as
  9223372036854775807 (no idle limit), so a JavaScript client that reads
  that value and writes it back (`9223372036854776000`) is not refused.
- Storage writes that fail now roll back instead of leaving the SQLite
  write lock held, which stalled every other writer for the busy
  timeout and made the write queue drop detection batches.
- ADS-B decoding: altitude (Q-bit position, Gillham for Q=0), airborne
  velocity bit offsets and the CPR longitude-zone function were wrong;
  they now match the Mode S reference vectors.
- Meshtastic: decryption used the wrong AES-CTR nonce layout (real
  traffic never decrypted), accepted wrong keys about half the time,
  parsed Position fields with the wrong wire types, and the LoRa path
  used made-up preset keys. All now follow the firmware.
- Edge nodes relearned their anomaly baselines from zero on every
  restart; they now persist them when `MLRF_DATA_DIR` is set
  (compose sets it via the new `edge_data` volume; the systemd unit
  via `StateDirectory=sigrift-edge`).
- BT baseline prune was defined but never invoked; it now runs on
  the autosave path.
- Learned baselines were only written at graceful shutdown, so an
  ungraceful stop (crash, OOM kill, power loss) lost them; the
  periodic autosave bounds the loss to one save interval.
- Bridge: `PUT /api/admin/detection-config` stored any value it was sent.
  After a string `rf_anomaly_insert_threshold`, every `POST
  /api/detections/batch` answered 500 after storing the batch's
  detections, so edges resent batches already stored; a string weight
  went into the live RF scorer, whose scoring then failed silently. Every
  value is now checked before anything is stored, snapshotted or audited,
  and a request with a refused value is a 422 whose string `detail` names
  each problem (a body that is not a JSON object gets FastAPI's usual 422,
  whose `detail` is a list). Thresholds, scores and
  `rf_min_confidence_floor` must be numbers from 0 to 1; the seen counts,
  `wifi_anomaly_cooldown_seconds` and `rf_min_learning_detections` whole
  numbers from 0 to 1000000000, and the snooze hours whole numbers from 0
  to 87840; each dimension weight a number from 0 to 1; `protocol_detection`
  `true` / `false` for protocols the bridge knows; `auto_rescan` the `POST
  /api/admin/auto-rescan` body; `iq_capture_enabled` `true` / `false`.
  Booleans, strings, `null`, NaN and infinities are not numbers. A weight
  object and `protocol_detection` hold at most 64 entries, counted as
  stored (a partial object merges into the stored one, so `PUT`s that
  each add names cannot grow it past 64), and one object's weights, as
  stored, sum to at most 2.0, as bundle validation already required (an
  export of a configuration `PUT` had accepted could fail to import).
  A key the bridge does not know is refused, unless it is sent with the
  value already stored, so the configuration `GET` returns can always be
  sent back. The 0.1.0 bridge accepted all of these: a client that sent a
  number as a string, or a key of its own, now gets a 422. A partial
  `protocol_detection` now merges into the stored toggles, as the weights
  do; it replaced them, so every protocol it left out went back to its
  default. Bundle import and preset apply check a bundle's
  `detection_config` with the same rules (keys and protocol names of
  another version stay allowed there) and refuse the bundle otherwise;
  a bundle whose weights or toggles, merged into the configuration in
  force, would break those bounds fails a `detection_config merge` check
  (a dry run reports it, `force=true` does not override it) and is
  refused (422) before any of its components is applied.
- Bridge: a stored detection-config value these rules refuse, one a 0.1.0
  bridge stored or one a configuration snapshot taken before this release
  brings back on restore, went to every reader: a restored string
  `rf_anomaly_insert_threshold` made ingest answer 500 again. Such a value
  is now left out when the configuration is read, so its default applies
  (for a weight or a protocol toggle, only that entry: the rest of its
  object is kept); the bridge logs a warning naming each one, and the
  next write drops them from `detection_config.json`.
- Bridge: `PUT /api/admin/protocols` turned a protocol on for any value
  Python counts as true, the string `"false"` included. A value that is not
  `true` / `false` is now a 422 that changes nothing (the rule
  `protocol_detection` has in `PUT /api/admin/detection-config`); a name
  the bridge does not list is still ignored.
- Bridge: `POST /api/admin/auto-rescan`, and the `auto_rescan` key of `PUT
  /api/admin/detection-config` and of bundles, converted strings and
  booleans (`"false"` became `false`, `"0.4"` 0.4, `true` a `max_retries`
  of 1). They are now strict: such a value is a 422, not converted.
- Bridge: `PUT /api/admin/protocols`, before any toggle was saved, wrote
  the toggle into the factory defaults in memory
  (`PersistenceManager.get_detection_config` copied them shallowly), so
  until a restart the defaults `GET /api/admin/detection-config` reported,
  and every other reader in that process, had that protocol toggled.
  `get_detection_config` now returns a deep copy.
- Bridge: with `BRIDGE_BACKGROUND_TASKS=false` (documented in the
  operations guide), shutdown failed with `UnboundLocalError` on the
  periodic tasks that were never started. It stopped before the final
  persistence save, the baseline saves, the write-queue drain and the
  database close, so node, alert and history changes since the last
  auto-save were lost, and learned baselines since the start. It now
  cancels only the tasks that were started and runs to its end.
- Bridge: the deprecated `AppState.create_session()` raised `NameError`
  (its module had no `logger`) instead of logging a warning and
  returning an empty token. Nothing in the bridge calls it.
- Shiny dashboard: queueing a model evaluation (`POST
  /api/training/models/{id}/evaluate`) stored a job without a name, and
  `GET /api/jobs/` and `GET /api/jobs/{id}` then answered 500 for every
  user until the job was deleted. Evaluations are now stored as complete
  jobs, one already stored without a name is listed as
  `evaluate-<model>`, a rerun of an evaluation is an evaluation again,
  and a stored job record that is not a valid job is left out of the
  list instead of failing it.
- Shiny dashboard: a stored job record that is not a valid job (a
  hand-edited `jobs.json`) still made `GET /api/jobs/{id}`, `PUT
  /api/jobs/{id}/priority` (after storing the new priority) and `POST
  /api/jobs/{id}/rerun` answer 500; one that is not an object did the
  same to `DELETE /api/jobs/{id}` and `GET /api/status`, and one with an
  unknown state could not be removed. The three now answer 409 and
  change nothing, the master key can always remove such a record, the
  status leaves it out, and it is logged once per defect instead of on
  every request.
- Shiny dashboard: a job whose stored `job_id` differs from its key in
  `jobs.json` was listed under an id that the job's own routes answered
  404 for; it is listed under its key. Jobs of equal priority are listed
  oldest first by the instant they were created (a time with another UTC
  offset, or none, used to sort as text).
- Shiny dashboard and Bridge: `GET /api/export/training` answered 500
  for CSV, and miscounted the runs in JSON, when `history.json` held an
  entry that is not a run (a hand-edited file). Such an entry is left
  out, as `/api/training/history` does.
- Admin console: a condition rule row whose value was left blank (the
  empty "Signal Class equals" row every new rule starts with) was saved
  as `<field> eq 0`, which no detection matches, so the rule was created
  and never fired. Saving now names the row that has no value and keeps
  the form open until it is filled in or removed, and a rule with no
  conditions (which never fires) is refused with "Add at least one
  condition"; a typed `0` is still kept.
- Admin console: the new or rotated API key dialog closed on Escape or a
  click outside before the admin ticked "I have stored this key
  securely", discarding a key that is never shown again. It now stays
  open until the key is acknowledged.
- Admin console, Config Versions: comparing two snapshots counted a file
  only one of them has as one line longer, with a phantom empty `+` or
  `-` line, so a removed one-line file read "2 changes". It now counts
  only that file's own lines.
- Admin console, ML Advisor: HIGH recommendations were sorted as LOW and
  listed below MEDIUM ones. "Active Nodes" always read 0/N and every
  multi-node fleet was told "N node(s) offline": the advisor counted
  nodes whose status is `online`, which `/api/nodes/` never reports; it
  now counts `active` nodes.
- Admin console, Database: a maintenance task that vacuums showed the
  database size twice, in KB on the first line and again on the VACUUM
  line (`DB size: 3072.0 KB` then `DB size: 3.0 MB`). It is now shown
  once, in B, KB or MB, as the VACUUM line shows it.
- Dashboard, Deployment table: an SSID, interface, firewall policy or
  ONNX model name containing `&`, `<`, `>` or quotes was shown with HTML
  entities (`Ops &amp; Lab`), and a model name with `&` was always
  flagged as drift. They are escaped once and compared as reported. A
  verified node that reports no disk usage showed `--` in green; it is
  now uncolored. After a refused Restart the node's Update button read
  "Restart" (and the reverse after a refused Update); each button keeps
  its own label.
- Shiny dashboard: `GET /api/training/history` and `GET
  /api/training/runs/{run_id}` answered 500 whenever training history
  was stored (`history.json` maps a node to its runs). The history now
  lists every stored run with its `node_id`, and a run is found by its
  `run_id`.
- Shiny dashboard: `GET /api/alerts/history` answered 500 for a `start`
  or `end` without a UTC offset (`2026-03-01`). Such a bound, and a
  stored time without an offset, is now read as UTC, as
  `/api/export/alerts` already read its date bounds.

---

## [0.1.0] — 2026-06-12

Private preview, tagged before the public repository existed and never
published. The public v0.1.0 release includes this section and
everything listed under [Unreleased] above.

### Added
- PKI Phase A: embedded certificate authority in the bridge
  (`/api/ca` routes), gateway mTLS client-certificate verification,
  cert wiring for all five scanners, and the `scripts/pki_bootstrap.py`
  provisioning tool. Additive — API-key auth is unchanged when disabled. See
  `PKI_ARCHITECTURE.md`.
- Spectrum retention: `spectrum_materialized` is now pruned by the
  periodic cleanup loop via `BRIDGE_SPECTRUM_RETENTION_DAYS` (falls back
  to `BRIDGE_RETENTION_DAYS`, default 90). Previously the table grew
  unbounded.
- Playwright end-to-end harness (`tests/e2e/`) and in-repo training
  tooling for the 16-class open-default model.
- Edge summarization: Bluetooth edge summarize, a unified
  `MLRF_SUMMARIZE` env var across the WiFi/BT scanners, replace-per-flush
  semantics for the RF detection reporter, and a runtime
  `MLRF_SUMMARIZE` toggle (flip via the bridge admin `update_config`,
  no node restart).
- Operator docs: `TAILSCALE.md` (remote access), `PRODUCTION_READINESS.md`
  (hardening checklist).

### Changed
- Dashboard/admin UX wave: tab-overflow menu, admin nav grouped into
  five clusters with ARIA tablist semantics, native `alert()` /
  `prompt()` callers replaced with non-blocking toasts and modals,
  severity dual-coding with shape-encoded indicators, viridis spectrum
  colormap, focus/scroll preservation across refreshes, risk-tiered
  admin maintenance buttons, login-page dark theme + caps-lock
  indicator.
- Upgraded FastAPI 0.128.0 → 0.136.3 and Starlette 0.50.0 → 1.2.1; see
  `src/sigrift/bridge/UPGRADE.md` for the migration notes.
- Bridge runs a single uvicorn worker to keep the SQLite WAL bounded;
  WAL checkpoints in `TRUNCATE` mode on a write-locked schedule.
- Cross-correlator queries use indexes plus a per-node throttle.
- Dependency bumps: RustCrypto digest-0.11 stack (sha1/sha2 0.11, hmac
  0.13, pbkdf2 0.13), tokio-tungstenite 0.29, axum-server 0.8,
  torch 2.12.0.

### Fixed
- Bluetooth/WiFi summary ingest rejected the edge scanner's gzipped
  bodies with `400`; the summary routes now decompress them (and
  truncated/corrupt gzip yields `400`, not `500`).
- BLE discovery produced zero devices inside the container: the
  `bluetoothctl`→`hcitool lescan` fallback was unreachable, `lescan` ran
  without `CAP_NET_ADMIN`, and its buffered output was lost on `SIGTERM`
  (now stopped with `SIGINT`).
- Write-queue idle busy-loop that pinned a CPU core; the flush deadline
  now rolls forward when idle.
- SQLite WAL stability batch: `busy_timeout` set before
  `journal_mode=WAL` (worker startup race), checkpoint task actually
  runs in `TRUNCATE` mode under the write lock, migration 53 split +
  orphan backup cleanup, corrupt-DB guard before applying migrations,
  and the spectrum materializer recovers its watermark + chunks inserts
  to stop WAL bursts.
- WebSocket auth: `require_ws_auth` raises `WebSocketException` (not
  `HTTPException`), and the WS connection limiter sees the real client
  IP instead of the gateway's Docker IP.
- BT and Zigbee hourly aggregation wired into the periodic cleanup
  loop.
- Alert ordering: "high" severity sorts between critical and warning.

---

## [0.1.0-rc1] — 2026-05-16

Private preview release candidate; never published.

### Highlights
- Rust gateway (`sigrift-gateway-core` library + `sigrift-gateway`
  binary) with no licence-verification code or crypto keys.
- Python bridge (FastAPI, 46 routers, 35 storage backends in the
  community tree) with plugin-based extension for commercial
  features.
- 82 TSCM threat signatures seeded on first boot.
- Base protocol decoders: ADS-B, UAT, Meshtastic, LoRa PHY, DMR,
  P25.
- Multi-node RF correlation, anomaly scoring, FHSS detection.
- RSS-based geolocation.
- MFA/TOTP authentication, HMAC-SHA256 tamper-evident audit chain.
- Bluetooth vulnerability scanner with CVE match.
- Real-time WebSocket feeds for detections, alerts, spectrum.
- Docker Compose and from-source install paths.
- AGPL-3.0 licensed.

### Added
- `INSTALL.md`, `QUICKSTART.md`, `TROUBLESHOOTING.md` — community
  install and first-run documentation.
- `CHANGELOG.md` (this file).
- **Session binding admin toggle.** New `GET` / `PUT
  /api/admin/session-binding` endpoints + a card in the admin
  dashboard's **System** tab for toggling between `strict` / `ip` /
  `warn` / `none`. Persists to `data/session_binding.json`. Flagged
  with a "restart required" banner when the saved preference drifts
  from the gateway's active env-var value. Ships disabled (`none`);
  see `SECURITY.md` for tradeoffs and enable procedure.
- **Edge-agent onboarding banner.** When zero nodes have checked in,
  the dashboard Summary tab surfaces a first-run card with copy-paste
  install instructions. New public `GET /api/edge/install.sh`
  endpoint serves a host-install script that blacklists the DVB
  kernel modules, installs apt + Python deps, writes a `chmod 600`
  env file, and starts a `sigrift-edge.service` systemd unit. The
  script is idempotent and never embeds secrets — the caller passes
  `--api-key` at runtime.

### Changed
- `ARCHITECTURE.md` rewritten: replaced the 4-tier feature-licensing
  table with a two-column community-vs-commercial editions matrix.
  Added Provider Plugin System rows for `FingerprintProvider`,
  `FuzzProvider`, `OidcProvider`.

### Removed
- `docs/LICENSE_SIGNING.md` — HSM key-management doc relocated to
  the commercial edition; not relevant to community users.

### Security
- Enterprise-feature code (fingerprinting, protocol fuzzing, OIDC
  routers, STIX export, TDOA storage) no longer ships in the
  community source. Community builds fall back to null providers
  that decline those features with 402 / 404 responses. CI enforces
  this via a community-source boundary check.
- Moved the auto-generated admin password temp file from the shared
  `bridge_data` docker volume to `/tmp` inside the bridge container.
  Closes the cross-container read path where a compromised gateway
  could read the plaintext admin password during the 60-second
  auto-delete window (SEC-M18 hardening). Read it now with
  `docker compose exec bridge cat /tmp/sigrift-admin-pw`.
- Bumped transitive `fastrand` dependency from 2.4.0 (yanked) to
  2.4.1 (no CVE; hygiene). `SECURITY.md` now explicitly documents
  the `bridge_data` volume-sharing threat model + the
  `BRIDGE_AUDIT_KEY` dev-mode tradeoff.
