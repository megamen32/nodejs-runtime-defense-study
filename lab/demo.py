"""Execute the four harmless filesystem scenarios in temporary directories."""
import json
from pathlib import Path
import tempfile
from stand import EXPECTED, prepare, run

with tempfile.TemporaryDirectory(prefix="nodejs-defense-demo-") as directory:
    rows = []
    for name in EXPECTED:
        m = run(prepare(Path(directory) / name), name)
        rows.append({"scenario": name, "modified": m["modified"], "added": m["added"],
                     "deleted": m["deleted"], "workload_ok": m["output"] == "LAB_OK"})
    print(json.dumps({"kind": "benign-workload-self-test", "live_sensor_test": False,
                      "results": rows}, indent=2))
