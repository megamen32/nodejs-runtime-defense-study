"""Fetch only three fixed upstream defensive rules; verify Git blob hashes."""
import argparse
import hashlib
from pathlib import Path
import urllib.request

TAG = "falco-rules-5.2.0"
BASE = "https://raw.githubusercontent.com/falcosecurity/rules/" + TAG + "/rules/"
BLOBS = {
    "falco_rules.yaml": "1e0d427c63d61f13bed136526d84c3fdc706ce65",
    "falco-incubating_rules.yaml": "4157a782ec4ac7b5cad2050684e673b90ee2dc45",
    "falco-sandbox_rules.yaml": "a01cf99eaa8f8ee7a9b79f7341c9446a122416d7",
}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", default=str(Path(__file__).with_name("upstream")))
    args = p.parse_args()
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    for name, expected in BLOBS.items():
        with urllib.request.urlopen(BASE + name, timeout=30) as r:
            data = r.read(1_000_001)
        if len(data) > 1_000_000:
            raise ValueError("Unexpected file size")
        digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        if digest != expected:
            raise ValueError(f"Unexpected upstream Git blob: {name}")
        path = output / name
        if path.exists() and path.read_bytes() != data:
            raise ValueError(f"Refusing to overwrite modified rules: {name}")
        if not path.exists():
            path.write_bytes(data)
        print(f"{name}: verified git blob {digest}, SHA-256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
