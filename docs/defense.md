# Defensive rollout recommendations

The strongest practical combination for the tested dependency-integrity scenario is Wazuh FIM with process attribution and Falco runtime monitoring. They serve different purposes: integrity evidence and behavioral evidence. Neither alone is a comprehensive malware verdict or an automatic prevention guarantee.

1. Establish a trusted code/dependency baseline from a verified clean release before enrolling monitored paths. Monitor deployed application code and sensitive configuration integrity; avoid collecting secret contents.
2. Begin with a single pilot host in alert-only mode. Verify kernel/driver support, event collection, manager connectivity, file attribution, and sensor health. Use benign fixture changes and official positive controls, not live samples.
3. Tune against normal deployments, package updates, service restarts and representative workload. Keep versioned, reviewed rules; distinguish official from locally authored rules.
4. Measure CPU, memory, disk growth, event drops, time-to-alert, and false-positive burden. Ensure log rotation and access control. Expand only after acceptance.
5. For in-process threats, add trusted dependency and artifact verification, least privilege, secret isolation and runtime restrictions appropriate to the application. Treat missing alerts as an evidence gap, not a clean bill of health.
6. Retain static scanning for other threat classes where justified. This experiment is insufficient to discard entire products.

Wazuh's all-in-one quickstart recommends 4 vCPU, 8 GiB and 50 GB for 1–25 agents and 90 days of indexed alerts. A single manager plus endpoint agents is preferable to a central stack per host. Falco can run as a host service with a supported driver; if Kubernetes is used, avoid redundant sensor installations. Centralize selected alerts, not unrestricted raw telemetry.

See the official documentation in [references.md](references.md).
