# Reproducible defensive lab

## Quick start

Requirements: Linux/macOS, Python 3.10+, Node.js and make. No npm dependencies.

    make test
    make demo

These execute real, harmless Node.js and filesystem operations. Unit tests for alert parsing use synthetic records. They do not prove a live sensor emitted any alerts.

Alternatively, on a machine with Docker Compose:

    docker compose build
    docker compose run --rm selftest

Build downloads system packages. The container runs with no network, no host mounts, no added capabilities and a read-only root filesystem. It shares the host kernel: it is NOT a malware sandbox and does not run kernel sensors.

## What is actually tested

| Scenario | Workload | Independent expected change |
| --- | --- | --- |
| clean | Node reads two text fixtures | 0 changes |
| write | Node writes ordinary text | 2 changed, 1 new |
| hidden | Node creates harmless health marker | 1 new |
| authorized-copy | Python copies a known release text fixture preserving source metadata | 1 changed |

The runner writes only fixed text fixtures in a freshly initialized directory. No executable dependency modification, network traffic, actual credentials, remote execution, or downloaded code. It refuses to overwrite an existing workspace. One run per workspace.

## Live sensor track

Use a fresh disposable Linux VM per scenario. The historical experiment used Ubuntu 22.04, kernel 5.15.0-203-generic, Node 22.23.5. An optional Vagrant/libvirt starter is included under vm/ (not independently tested in this public release); it provisions only the benign workload prerequisites. On Linux with Vagrant, KVM and vagrant-libvirt:

    cd lab/vm
    vagrant up --provider=libvirt
    vagrant ssh

Inside the VM, clone the public repository. Install the relevant detector using its pinned [upstream release and installation instructions](../docs/references.md). Record the real installed versions, kernel and provider. Use the vendor instructions for installation rather than modifying the host machine. No malware loader is included.

Run from repository root as the ordinary test user:

    python3 lab/stand.py init

This creates /var/tmp/nodejs-defense-lab/files and the baseline. For the next case use a fresh VM/snapshot or a different dedicated workspace with matching sensor configuration. Do not rerun initialization on an existing directory.

### Falco

Validate the lab-specific rule and start the dedicated sensor in a separate terminal:

    make validate-falco
    sudo falco -c lab/config/falco-lab.yaml > /tmp/lab-falco.jsonl 2>/tmp/lab-falco.stderr

Wait for capture readiness. The positive write case must produce relevant events; inspect stderr and capture loss counters. The narrow lab rule checks write-intent opens in the fixture directory. It is not the historical upstream rule set.

### Wazuh

Install the manager/agent on the disposable lab infrastructure. Merge one XML fragment from config/ into the existing syscheck block, restart the lab service, wait for the initial FIM scan, and confirm the configured provider. In who-data mode, a fallback to audit does not count as an eBPF pass. Export only lab NDJSON alert lines from the manager's alerts.json; never export production logs.

### Run and evaluate

    python3 lab/stand.py run write

The manifest records actual PID, before/after SHA-256, file sizes, timestamps and exactly which files changed. Wait for alert delivery. Then:

    python3 lab/verify.py --sensor falco --manifest /var/tmp/nodejs-defense-lab/manifest.json --alerts /tmp/lab-falco.jsonl
    python3 lab/verify.py --sensor wazuh --manifest /var/tmp/nodejs-defense-lab/manifest.json --alerts /tmp/lab-wazuh.jsonl --require-who-data

Remove --require-who-data for the realtime-only comparison. Run clean, hidden and authorized-copy in separate fresh environments. Do not treat a clean run as evidence without a separate successful positive control. Preserve the manifest, relevant redacted alerts, version and health information. Destroy the disposable VM after testing. The verifier checks file/rule coverage and attribution but does not automatically certify sensor health.

## Historical rule set

    python3 lab/fetch_rules.py
    falco -V lab/upstream/falco_rules.yaml -V lab/upstream/falco-incubating_rules.yaml -V lab/upstream/falco-sandbox_rules.yaml

The three defensive files come from the historical upstream tag and are checked against pinned Git blob hashes. See [rule sources and acceptance criteria](../docs/rules-and-validation.md), [architecture](../docs/architecture.md) and [historical methodology](../docs/methodology.md). Historical profiles are reconstructed, not exact private exports. The public live-sensor procedure is documented but not yet independently rerun. Actual malware and its execution harness are not distributed.

## Verification update — 2026-12-09

[GitHub Actions run 48192743621](https://github.com/megamen32/nodejs-runtime-defense-study/actions/runs/48192743621) passed both the native and Docker Compose self-tests (16 tests each). A fresh QEMU/KVM boot smoke test succeeded for two previously prepared clean guests with Falco and Wazuh: their versions and loopback-only network were verified, then both guests were stopped and temporary overlays deleted. Sensor alert capture in these new guests was not completed; Vagrantfile syntax is valid but a Vagrant/libvirt boot is not verified. See the [validation record](../data/public-release-validation.json).
