# Node.js runtime defense: a small comparative study

**Experiment date:** 2026-12-08. **Scope:** two quarantined JavaScript samples, identified by SHA-256, plus benign controls. This is a defensive, observational study, not a general antivirus ranking.

[Русская версия](docs/report.ru.md) · [Methodology](docs/methodology.md) · [Results (CSV)](data/results.csv) · [Sample identifiers](data/samples.csv) · [Deployment recommendations](docs/defense.md)

## Main findings

- Falco with the extended official rules produced 11 behavioral alerts for sample A. Its stable profile alone produced no relevant alert.
- Wazuh file integrity monitoring (FIM) with the application directory explicitly enrolled detected 12 changed dependencies and one added file. Its eBPF who-data mode attributed all 13 alerts to the actual process.
- Sample B did not produce a useful alert in the configurations and scenario tested. This is a limitation of the experiment, not evidence that any product cannot detect this family.
- ClamAV, YARA Forge and Linux Malware Detect reported no matches for the two sample files. Tracee and Kunai provided telemetry but no useful sample-specific alert in the evaluated profiles.
- Ordinary file updates also produce integrity alerts. Behavioral and integrity evidence must be interpreted in the context of authorized changes.

## Results

| Detector / configuration | A (Lilith) | B (Ghost) |
| --- | --- | --- |
| Falco 0.45.2, stable | 0 relevant alerts | 0 |
| Falco 0.45.2, extended official rules | 11 behavioral alerts | 0 |
| Wazuh 4.14.11, default FIM scope | 0 project alerts | 0 |
| Wazuh 4.14.11, project realtime FIM | 13 project alerts | 0 |
| Wazuh 4.14.11, project eBPF who-data | 13 attributed alerts | Not rerun |
| Tracee 0.24.1, 30 official signatures | 0 alerts; useful telemetry | 0 |
| ClamAV 1.5.5 | 0 matches | 0 |
| YARA-X 1.25.0 + YARA Forge core/full | 0 matches | 0 |
| Linux Malware Detect 2.0.1, two modes | 0 matches | 0 |
| Kunai 0.6.2 + community rules, earlier study | Not distinguished from control | Not distinguished from control |

The extended Falco profile and explicitly enrolled Wazuh directory are not default configurations. No sample-specific signatures or indicators were added. The new phase comprises 21 valid dynamic runs and 20 individual static file checks, including controls and alternative modes. Three unsuccessful setup/control attempts were excluded. Kunai belongs to an earlier phase.

## Responsible publication

This repository contains a curated, aggregate transcription of the lab report. It does **not** contain live malware, payloads, executable samples, private raw traces, reproduction harnesses for malware, credentials, or deployment-specific host information. Sample hashes identify the tested bytes only. Raw logs remain restricted. Sample B's provenance as an original attacker file has not been independently established.

Do not infer detection rates, false-positive rates, production performance, or product-wide coverage from this limited experiment. A zero is an observed outcome under the tested conditions, not proof of a generally ineffective product. See [SECURITY.md](SECURITY.md) for reporting concerns and [upstream references](docs/references.md).
