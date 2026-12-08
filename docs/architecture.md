# Lab architecture and reproducibility boundary

## Historical experiment

```mermaid
flowchart TD
    A[Trusted clean Ubuntu image] --> B[Fresh disposable VM]
    B --> C[Installed detector and baseline]
    C --> D[Positive control]
    D --> E[Single isolated test scenario]
    E --> F[Detector alerts and independent file snapshots]
    F --> G[Compare expected effects and observed alerts]
    G --> H[Stop VM and discard disposable disk]
```

The historical environment was QEMU/KVM, Ubuntu 22.04, kernel 5.15.0-203-generic, Node 22.23.5. Packages were installed before testing. The report records no guest NIC, no shared host directories, only fictitious data, an unprivileged workload, and local guest-agent control. Each test had a fresh overlay. No host identities or executable samples are included here.

The original evidence archive remains restricted. The public historical dataset is a curated transcription of the report rather than a raw trace export; [historical-observations.json](../data/historical-observations.json) distinguishes those observations from new self-tests.

## Public safe track

```mermaid
flowchart LR
    A[Fixed benign fixture] --> B[Node or authorized copy]
    B --> C[Independent SHA-256 manifest]
    B --> D[Falco or Wazuh]
    C --> E[Verifier]
    D --> E
    E --> F[Coverage and attribution report]
```

The public code runs actual harmless fixture workloads without external dependencies. A separate disposable Linux VM is the environment for live kernel sensor checks. Docker Compose provides only the unprivileged offline self-test; it is not the historical virtualization layer and does not run live kernel sensors. There is intentionally no sample-loading or malware-execution interface.

The [lab runbook](../lab/README.md) covers installation references, initialization, controls, capture, evaluation and cleanup. Public results and historical counts are kept separate.
