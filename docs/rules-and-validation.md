# Detector rules, test protocol and acceptance criteria

## Historical definitions

| Engine | Historical profile | Primary definition |
| --- | --- | --- |
| Falco | Stable | [falco_rules.yaml, 5.2.0](https://github.com/falcosecurity/rules/blob/falco-rules-5.2.0/rules/falco_rules.yaml) |
| Falco | Incubating | [falco-incubating_rules.yaml](https://github.com/falcosecurity/rules/blob/falco-rules-5.2.0/rules/falco-incubating_rules.yaml) |
| Falco | Sandbox | [falco-sandbox_rules.yaml](https://github.com/falcosecurity/rules/blob/falco-rules-5.2.0/rules/falco-sandbox_rules.yaml) |
| Wazuh | FIM | [0015-ossec_rules.xml, v4.14.11](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0015-ossec_rules.xml) |
| Tracee | 30 official signatures | [source v0.24.1](https://github.com/aquasecurity/tracee/tree/v0.24.1) |
| Kunai | Community rules, earlier phase | [upstream project](https://github.com/kunai-project/kunai) |
| Static scanners | Pinned databases / rule bundles | [versions and links](../data/tools.csv) |

Historical Falco alerts: Create Hidden Files or Directories (9, Notice) and Interpreted procs outbound network activity (2, Notice). Both are unmodified official rule conditions, verified in the sandbox rule file at the pinned tag. All three upstream files were retrieved by their Git blob IDs and validated together by Falco 0.45.2. The extended profile enabled all 95 rules (25 stable, 31 incubating, 39 sandbox) with all-match evaluation. Stable and extended results remain separate. The exact upstream rule bytes can be downloaded and verified with lab/fetch_rules.py; this repository does not relicense upstream code.

Wazuh: rule 550 (changed integrity checksum, level 7), rule 554 (added file, level 5); the new lab also checks for unexpected rule 553 (deleted file). File content reporting is disabled. Directory enrollment is a configuration change, not a sample-specific rule. The observed historical 13 who-data events had process attribution.

The historical configs in lab/config/ are reconstructed from the report, not guaranteed identical to the private exported configurations.

## Acceptance criteria

| Gate | Pass condition |
| --- | --- |
| G1 Environment | Recorded versions, dedicated test environment, fresh baseline |
| G2 Input | Expected fixture contents and hashes before execution |
| G3 Sensor | Successful initialization, positive control and evidence of readiness |
| G4 Execution | Exit status and workload marker confirm actual execution |
| G5 Integrity | Independent before/after SHA-256 manifest confirms expected changes |
| G6 Detection | Expected file + rule pairs appear during the recorded window |
| G7 Attribution | Where applicable, PID matches the actual workload |
| G8 Data quality | No malformed records; capture health/loss counters recorded |
| G9 Clean control | No unexpected relevant alerts during clean workload |
| G10 Benign update | Record expected integrity alerts from a normal update separately |

Do not label a failed setup or an unexecuted workload as a missed detection. Do not equate missing health metrics with zero loss. Deduplicate file/rule pairs for coverage while recording raw event counts. A zero is specific to the tested scenario and configuration, not the general capability of a product.

## New lab rule and evaluator

[falco-lab.rules.yaml](../lab/config/falco-lab.rules.yaml) is a new narrow benign pipeline control: checks write-intent opens in a fixed fixture directory, includes PID and path, and must not be conflated with historical stock Falco alerts. [verify.py](../lab/verify.py) scores expected file/rule pairs against an independent manifest. Tests check missing events, wrong PIDs, malformed input, duplicates, stale alerts, and real benign workloads.

- [Falco rule selectors](https://falco.org/docs/concepts/rules/controlling-rules/)
- [Falco rule fields](https://falco.org/docs/reference/rules/rule-fields/)
- [Falco JSON output](https://falco.org/docs/concepts/outputs/channels/)
- [Wazuh syscheck](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/syscheck.html)
- [Wazuh eBPF who-data](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
