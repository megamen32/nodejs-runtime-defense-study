# Node.js runtime defense — comparative study and reproducible lab

**Historical experiment:** 2026-12-08. Two quarantined JavaScript samples and benign controls. This repository includes a runnable safe workload, independent ground truth, a detector-output verifier and versioned configuration examples.

## Start here

    git clone https://github.com/megamen32/nodejs-runtime-defense-study.git
    cd nodejs-runtime-defense-study
    make test
    make demo

[Lab runbook](lab/README.md) · [Behavior models](docs/behavior.md) · [Lab architecture](docs/architecture.md) · [Rules and acceptance criteria](docs/rules-and-validation.md) · [Historical evidence](data/historical-observations.json) · [All engine repositories and versions](data/tools.csv) · [Русский отчёт](docs/report.ru.md)

The public lab executes fixed harmless text-fixture operations. It contains no runnable malware. The historical observations below are **not** results of the public self-test. A fresh live sensor test requires a disposable Linux VM and separately verified health.

## Tested open-source engines

| Engine | Source repository | Version tested |
| --- | --- | --- |
| [Falco](https://github.com/falcosecurity/falco) | [Pinned official rules](https://github.com/falcosecurity/rules/tree/falco-rules-5.2.0) | 0.45.2 |
| [Wazuh](https://github.com/wazuh/wazuh) | [FIM rules](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0015-ossec_rules.xml) | 4.14.11 |
| [Tracee](https://github.com/aquasecurity/tracee) | [Release](https://github.com/aquasecurity/tracee/releases/tag/v0.24.1) | 0.24.1 |
| [Kunai](https://github.com/kunai-project/kunai) | [Releases](https://github.com/kunai-project/kunai/releases) | 0.6.2 |
| [ClamAV](https://github.com/Cisco-Talos/clamav) | [Release](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5) | 1.5.5 |
| [YARA-X](https://github.com/VirusTotal/yara-x) | [YARA Forge rules](https://github.com/YARAHQ/yara-forge) | 1.25.0 |
| [Linux Malware Detect](https://github.com/rfxn/linux-malware-detect) | [Release](https://github.com/rfxn/linux-malware-detect/releases/tag/v2.0.1) | 2.0.1 |

## Public release validation

[Machine-readable validation results](data/public-release-validation.json): 16 tests passed, four real benign scenarios, Falco lab rule and all 95 pinned upstream rules passed syntax validation. Wazuh XML fragments parsed successfully. [GitHub Actions](https://github.com/megamen32/nodejs-runtime-defense-study/actions/runs/48192743621) confirmed all 16 tests both natively and inside Docker Compose, including image build and cleanup. Two fresh QEMU/KVM guests with Falco 0.45.2 and Wazuh 4.14.11 booted and responded through the guest agent; the new live sensor alert test was not completed. Vagrantfile syntax passed, but Vagrant boot remains unverified. Historical counts below derive from the earlier isolated lab, not the public self-test.

## Primary historical observations

[Evidence provenance and redaction](docs/evidence.md) · [Per-run data](data/historical-runs.csv) · [24 observed alert records](data/observed-alerts.csv) · [Static scan records](data/static-checks.csv). These are derived from the verified original archive, not synthetic logs.

## Historical study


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
