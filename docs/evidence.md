# Evidence provenance and redaction

The public release now includes normalized observations from the original historical experiment, not just a narrative summary:

- [historical-runs.csv](../data/historical-runs.csv): 21 valid dynamic experiments and two static scan batches; includes original host-record and result-record SHA-256, health and control status, and counts.
- [observed-alerts.csv](../data/observed-alerts.csv): one normalized record for each of the 11 Falco alerts and 13 Wazuh who-data alerts selected in the report. This is a redacted projection of actual detector events, NOT synthetic test logs.
- [static-checks.csv](../data/static-checks.csv): 12 individually scanned files from ClamAV/YARA-X profiles and two LMD scan batches covering 8 files. The LMD positive control is a separate row.
- [archive-provenance.json](../data/archive-provenance.json): archive integrity and export policy.
- [public-release-validation.json](../data/public-release-validation.json): entirely separate benign public harness validation.

The private evidence ZIP was retrieved from the original research archive and all 128 entries in its SHA-256 manifest were verified; each historical run's host record was also matched to the hash in the original highlights index. Source record hashes are preserved for authorized auditors. They are provenance identifiers, not public access to the private originals.

Only allowlisted scalar fields were exported. Actual detector event counts, official rule IDs/names, levels and attribution matches are retained; the original event order is deliberately not retained. Wazuh paths have been replaced with per-run anonymous file IDs. We omit raw command lines, application content, network endpoints, credentials, actual paths, process IDs, fine-grained timing, payloads and private infrastructure information.

## Field interpretation

- A/B are the two sample IDs in samples.csv. Control and benign-preserve are normal workloads.
- Run status passed means the test ran successfully, NOT that the detector caught malware.
- Execution-confirmed is only populated for sample cases.
- Blank fields are unavailable or not applicable. A blank is not false and is not zero.
- Reported loss or errors: for Falco the recorded final capture drop counter; for Wazuh the analysisd dropped-event counter; for Tracee the sum of provided drop/error counters. These are different metrics and are not directly comparable. Two Wazuh realtime runs lack the saved counter.
- Rule counts are relevant to the tested process or monitored project scope, not the total number of background alerts. The two positive runs are R04 and R23. The 24 normalized event rows are not all events across all configurations.
- LMD batch rows are four file scans per mode; the positive health-control row is excluded from the count of 20 historical static file checks.
- Three failed setup/control attempts are excluded (as recorded in the source report). Historical Kunai results belong to a previous phase and are not included in this per-run table.

The public tests reconcile run counts and the selected observed alerts against the run table, and preserve missing metrics. The data does not estimate general detection rates or prove independent replication of the historical samples.
