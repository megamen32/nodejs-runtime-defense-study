# Sample behavior: what the defenders actually observed

The models below are non-executable descriptions of observed behavior, derived from the December 8 report and earlier sample review. They omit operational payloads, command protocol, target-discovery routines and the implementation of malicious actions.

## Lilith (A)

A JavaScript backdoor with dependency-tampering and sensitive-data-access behavior according to the earlier static review. Dynamic evidence confirmed a change in dependency contents, sensitive-access telemetry with fictitious data, and network activity in the isolated lab. Modification timestamps alone did not reflect the content changes.

```text
OBSERVATION MODEL A
    context = application runtime
    integrity = 12 changed dependency files + 1 addition
    metadata = content differs from trusted baseline
    sensitive_access = observed using fictitious data
    network_activity = observed in isolated lab
    defender_verdict = investigate integrity and process evidence
```

This is a record of observable states, not instructions for performing those actions. Wazuh identified the modifying process; Falco provided behavioral signals. Independent file snapshots confirmed the integrity changes.

## Ghost (B)

The earlier static review described HTTP-related backdoor behavior. A harmless marker in the isolated lab confirmed anomalous application behavior inside the existing Node.js process. Its provenance as an original attacker file remains unverified.

```text
OBSERVATION MODEL B
    context = running application
    application_response = unauthorized test marker observed
    integrity_verification = compare with trusted application artifacts
    defender_verdict = investigate unexpected application behavior
```

The tested stock/configured detectors provided no useful warning in this single scenario. This is not a general claim about the engines or the malware family. For the defender, response validation, trusted dependencies and application-level telemetry complement OS-level monitoring.

## Detection requirements

| Observable category | Defensive evidence |
| --- | --- |
| Deployed code integrity | Known-good content hashes, authorized release provenance |
| File activity | Process attribution and change-control context |
| Sensitive-data exposure | Access audit and least privilege; never publish contents |
| Network activity | Expected application destinations and identity |
| In-process behavior | Trusted artifacts and application-response validation |

Legitimate updates can cause integrity alerts, and hidden files can be ordinary application metadata. The public lab tests harmless operations and the detection pipeline rather than recreating either threat.
