"""Verify native compiled test dependencies, checksums and retained notices."""
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def go(*args):
    return subprocess.check_output(
        ["go", *args], cwd=ROOT, encoding="utf-8",
        env=dict(os.environ, GOWORK="off", CGO_ENABLED="0"),
    ).splitlines()


def main():
    system, arch, version = go("env", "GOOS", "GOARCH", "GOVERSION")
    platform = f"{system}/{arch}"
    if platform not in ("linux/amd64", "windows/amd64"):
        raise ValueError("SBOM covers only Linux/Windows amd64")
    bom = json.loads((ROOT / "docs/sbom.cdx.json").read_text(encoding="utf-8"))
    actual = set(filter(None, go(
        "list", "-mod=readonly", "-deps", "-test", "-f",
        "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", "./...",
    )))
    sums = {}
    for line in (ROOT / "go.sum").read_text(encoding="utf-8").splitlines():
        name, revision, checksum = line.split()
        sums[f"{name} {revision}"] = checksum
    expected = set()
    stdlib = False
    for component in bom["components"]:
        props = component.get("properties", [])
        for prop in props:
            if prop["name"] == "outgate:license:file":
                notice = (ROOT / "docs" / prop["value"]).resolve()
                if not notice.is_relative_to(ROOT / "docs/third-party") or not notice.is_file():
                    raise ValueError("Missing or invalid license notice")
        if not any(p["name"] == "outgate:license:file" for p in props):
            raise ValueError("Missing license reference")
        if component["purl"] == f"pkg:generic/go-stdlib@{version.removeprefix('go')}":
            stdlib = True
        if {"name": "outgate:platform", "value": platform} not in props:
            continue
        key = f"{component['name']} {component['version']}"
        if key in expected or {"name": "outgate:go:sum", "value": sums.get(key)} not in props:
            raise ValueError("Duplicate dependency or checksum mismatch")
        expected.add(key)
    if not stdlib or actual != expected:
        raise ValueError(f"SBOM drift on {platform}: missing={actual - expected}, stale={expected - actual}")
    print(f"PASS SBOM: {len(actual)} compiled dependency modules on {platform}")


if __name__ == "__main__":
    main()
