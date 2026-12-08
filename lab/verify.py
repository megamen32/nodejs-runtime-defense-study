"""Compare live detector NDJSON with an independently recorded benign manifest."""
import argparse
import datetime as dt
import json
from pathlib import Path
import re

FALCO_RULE = "Lab fixture opened for writing"


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Missing timestamp")
    value = re.sub(r"(\.\d{6})\d+", r"\1", value).replace("Z", "+00:00")
    out = dt.datetime.fromisoformat(value)
    if out.tzinfo is None:
        raise ValueError("Timestamp must have timezone")
    return out


def read_ndjson(path):
    events = []
    with Path(path).open(encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except ValueError as e:
                raise ValueError(f"Invalid JSON at line {i}") from e
            if not isinstance(event, dict):
                raise ValueError(f"Expected object at line {i}")
            events.append(event)
    return events


def pid_matches(value, pid):
    try:
        return int(value) == int(pid)
    except (ValueError, TypeError):
        return False


def verify(manifest, events, sensor, require_who_data=False, tail=30):
    if manifest.get("kind") != "benign-ground-truth" or manifest.get("schema") != 1:
        raise ValueError("Expected benign ground-truth manifest")
    if sensor not in ("falco", "wazuh"):
        raise ValueError("Unknown sensor")
    if require_who_data and sensor != "wazuh":
        raise ValueError("who-data applies to Wazuh")
    root = Path(manifest["directory"])
    start = timestamp(manifest["started_at"])
    end = timestamp(manifest["finished_at"]) + dt.timedelta(seconds=tail)
    expected = {(str(root / n), "550") for n in manifest["modified"]}
    expected |= {(str(root / n), "554") for n in manifest["added"]}
    if sensor == "falco":
        expected = {(path, FALCO_RULE) for path, _ in expected}
    seen, relevant, wrong_pid = set(), 0, []
    for event in events:
        if sensor == "falco":
            rule = event.get("rule")
            fields = event.get("output_fields") or {}
            path = fields.get("fd.name")
            pid = fields.get("proc.pid")
            t = event.get("time")
            if rule != FALCO_RULE:
                continue
        else:
            rule = str((event.get("rule") or {}).get("id"))
            if rule not in {"550", "553", "554"}:
                continue
            fields = event.get("syscheck") or {}
            path = fields.get("path")
            pid = ((fields.get("audit") or {}).get("process") or {}).get("id")
            t = event.get("timestamp")
        if not isinstance(path, str) or not path.startswith(str(root) + "/"):
            continue
        if not start <= timestamp(t) <= end:
            continue
        relevant += 1
        key = (path, rule)
        if sensor == "falco" or require_who_data:
            if not pid_matches(pid, manifest["pid"]):
                wrong_pid.append({"path": path, "rule": rule})
                continue
        seen.add(key)
    missing = expected - seen
    unexpected = seen - expected
    return {"sensor": sensor, "scenario": manifest["scenario"],
            "require_who_data": require_who_data,
            "expected_pairs": len(expected), "matched_pairs": len(expected & seen),
            "relevant_alert_events": relevant,
            "missing": sorted(missing), "unexpected": sorted(unexpected),
            "wrong_pid": wrong_pid, "passed": not (missing or unexpected or wrong_pid),
            "health_verified": False,
            "note": "Coverage only; confirm baseline, positive control, event loss and provider separately."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest", required=True)
    p.add_argument("--alerts", required=True)
    p.add_argument("--sensor", required=True, choices=["falco", "wazuh"])
    p.add_argument("--require-who-data", action="store_true")
    p.add_argument("--tail", type=int, default=30)
    a = p.parse_args()
    if not 0 <= a.tail <= 300:
        p.error("--tail must be in [0,300]")
    result = verify(json.loads(Path(a.manifest).read_text()), read_ndjson(a.alerts),
                    a.sensor, a.require_who_data, a.tail)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["passed"] else 1)


if __name__ == "__main__":
    main()
