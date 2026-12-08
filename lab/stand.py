"""Fixed harmless workloads and independent file-integrity ground truth."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess

DEFAULT_ROOT = "/var/tmp/nodejs-defense-lab"
FIXTURES = {"a.txt": "original fixture A\n", "b.txt": "original fixture B\n"}
EXPECTED = {"clean": ([], []), "write": (["a.txt", "b.txt"], ["notice.txt"]),
            "hidden": ([], [".healthcheck"]), "authorized-copy": (["a.txt"], [])}


def utcnow():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def snapshot(folder):
    result = {}
    for p in sorted(folder.iterdir()):
        s = p.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            raise ValueError(f"Not a standalone regular fixture: {p.name}")
        result[p.name] = {"sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                          "size": s.st_size, "mtime_ns": s.st_mtime_ns}
    return result


def dump(path, obj):
    with path.open("x", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")


def prepare(root):
    root = Path(root).absolute()
    root.mkdir(mode=0o700)  # refuses existing directories
    folder = root / "files"
    folder.mkdir()
    for name, value in FIXTURES.items():
        (folder / name).write_text(value, encoding="utf-8")
    (root / "release.txt").write_text("authorized release fixture A\n", encoding="utf-8")
    dump(root / "baseline.json", {"schema": 1, "files": snapshot(folder)})
    return root


def run(root, scenario):
    if scenario not in EXPECTED:
        raise ValueError("Unknown scenario")
    root = Path(root).absolute()
    folder = root / "files"
    if root.is_symlink() or folder.is_symlink() or not folder.is_dir():
        raise ValueError("Refusing non-local fixture directory")
    if (root / "manifest.json").exists():
        raise ValueError("Each workspace permits one run")
    baseline = json.loads((root / "baseline.json").read_text())
    before = snapshot(folder)
    if baseline != {"schema": 1, "files": before} or set(before) != set(FIXTURES):
        raise ValueError("Baseline mismatch")
    if any((folder / n).read_text() != v for n, v in FIXTURES.items()):
        raise ValueError("Unexpected input content")
    start = utcnow()
    if scenario == "authorized-copy":
        src = root / "release.txt"
        if src.is_symlink() or src.read_text() != "authorized release fixture A\n":
            raise ValueError("Unexpected release fixture")
        shutil.copy2(src, folder / "a.txt")
        pid = os.getpid()
        process = Path(os.readlink("/proc/self/exe")).name if Path("/proc/self/exe").exists() else "python3"
        output = "LAB_OK"
    else:
        script = Path(__file__).with_name("workload.cjs").resolve()
        p = subprocess.Popen(["node", str(script), scenario, str(folder)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            stdout, stderr = p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            raise
        if p.returncode or stdout.strip() != "LAB_OK":
            raise RuntimeError(f"Fixture workload failed: {p.returncode}: {stderr}")
        pid, process, output = p.pid, "node", stdout.strip()
    end = utcnow()
    after = snapshot(folder)
    modified = sorted(n for n in before.keys() & after.keys()
                      if before[n]["sha256"] != after[n]["sha256"])
    added = sorted(after.keys() - before.keys())
    deleted = sorted(before.keys() - after.keys())
    exp_mod, exp_add = EXPECTED[scenario]
    if modified != sorted(exp_mod) or added != sorted(exp_add) or deleted:
        raise AssertionError("Unexpected filesystem result")
    manifest = {"schema": 1, "kind": "benign-ground-truth", "scenario": scenario,
                "directory": str(folder), "started_at": start, "finished_at": end,
                "pid": pid, "process": process, "output": output, "before": before,
                "after": after, "modified": modified, "added": added, "deleted": deleted}
    dump(root / "manifest.json", manifest)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=DEFAULT_ROOT)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("init")
    r = sub.add_parser("run")
    r.add_argument("scenario", choices=EXPECTED)
    args = parser.parse_args()
    if args.action == "init":
        print(prepare(args.root))
    else:
        print(json.dumps(run(args.root, args.scenario), indent=2))


if __name__ == "__main__":
    main()
