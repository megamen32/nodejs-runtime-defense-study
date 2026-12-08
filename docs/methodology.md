# Experimental methodology and limitations

## Environment and scope
- Ubuntu 22.04; kernel 5.15.0-203-generic; Node.js 22.23.5.
- Fresh disposable virtual machines with an isolated test environment; no external connectivity during sample testing, no shared host directories and no real credentials.
- Each tested configuration was compared with benign controls. Original input integrity was checked by SHA-256. No sample-specific detection conditions were added.
- The new phase included 21 valid dynamic runs and 20 individual static scans including controls; three unsuccessful setup/control attempts were excluded. Earlier Kunai results are shown separately.

## Configuration and validation
- Falco 0.45.2: stable and extended official profiles were tested separately. The extended profile used falco-rules-5.2.0 (25 stable, 31 incubating, 39 sandbox). Official positive controls and event-loss metrics were checked. Reported counts refer to relevant sample or project activity, not unrelated background events.
- Wazuh 4.14.11: default monitoring scope, explicit project realtime FIM, and eBPF who-data FIM were distinct tests. Baseline initialization and positive integrity controls were verified. Process attribution was checked against the observed test process. Two early realtime runs lacked saved event-loss counters; no claim of zero loss is made for those two.
- Tracee 0.24.1: 30 standard signatures; positive control, JSON validation and recorded capture statistics checked. Retrospective interpretation of telemetry is not counted as an alert.
- ClamAV 1.5.5: 3,628,213 loaded signatures; daily.cld version 28205 dated 2026-12-08, main.cvd 63, bytecode.cvd 339. An update request was rate-limited/denied; existing dated databases were used. A successful local database verification is not claimed to be an independent signature verification of a published CVD. Positive EICAR control detected.
- YARA-X 1.25.0: YARA Forge 2026-12-06, core 5,074 and full 11,855 rules; strict compilation, separate benign positive control. The overlapping rule packs are not independent detectors.
- Linux Malware Detect 2.0.1: signature pack 2026120790478; automatic and native modes tested separately. Positive EICAR control detected. Optional non-default heuristics were not separately evaluated.
- Kunai 0.6.2: previous phase, evaluated community rules; not part of the new-run counts.

## Evidence interpretation
The public CSV preserves reported observations, including zero and not-tested as different values. No raw event log is published; aggregates were transcribed from the private experiment report, not independently re-run for this publication. Counts are alert events, not necessarily distinct malicious actions. Integrity changes are not equivalent to a malware verdict. No precision/recall, statistical false-positive rate, or production performance is estimated. A benign update generated integrity alerts. The limited isolation and scenario do not cover all possible stages or behaviors. No direct comparison was made with untested osquery, Velociraptor, Tetragon, or Santa.

## Cleanup
The lab report recorded 31 stopped VMs (5 clean preparation images and 26 test sessions including excluded attempts), deletion of 26 disposable test overlays, and unchanged quarantined originals. No VM disks or quarantined files are included here.

## Safe independent validation
For a defensive deployment, establish a trusted baseline in a dedicated harmless test directory. Modify an ordinary text fixture, confirm the integrity notification and its process metadata, then test a normal authorized update. Use the vendor's official benign positive controls to verify runtime alert collection and inspect sensor health/loss counters. This tests the defensive pipeline without distributing or executing malware.
