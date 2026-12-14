#!/usr/bin/env python3
"""Evaluate example manifests against every constraint with `opa eval`.

Approximates Gatekeeper admission offline: matches constraints on kind only
(namespace selectors are assumed to match tenant namespaces) and supplies
examples/compliant/namespace.yaml as the namespace inventory.

Exit 0 when every compliant manifest passes and every non-compliant
manifest is denied by at least one constraint.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
GK = ROOT / "policies" / "gatekeeper"
OPA = os.environ.get("OPA", "opa")


def docs(path: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def templates() -> dict[str, Path]:
    out = {}
    for t in GK.glob("*/template.yaml"):
        kind = docs(t)[0]["spec"]["crd"]["spec"]["names"]["kind"]
        out[kind] = t.parent
    return out


def constraints() -> list[dict]:
    return [d for f in sorted((GK / "constraints").glob("*.yaml")) for d in docs(f)
            if d.get("apiVersion", "").startswith("constraints.gatekeeper.sh")]


def matches(c: dict, obj: dict) -> bool:
    for k in c["spec"].get("match", {}).get("kinds", []):
        if obj["kind"] in k.get("kinds", []):
            return True
    return False


def inventory() -> dict:
    ns = {}
    for d in docs(ROOT / "examples" / "compliant" / "namespace.yaml"):
        if d["kind"] == "Namespace":
            ns[d["metadata"]["name"]] = d
    return {"inventory": {"cluster": {"v1": {"Namespace": ns}}}}


def evaluate(policy_dir: Path, c: dict, obj: dict, data_file: str) -> list[str]:
    pkg = next(line.split()[1] for line in (policy_dir / "src.rego").read_text().splitlines()
               if line.startswith("package "))
    inp = {"review": {"object": obj, "kind": {"kind": obj["kind"]}},
           "parameters": c["spec"].get("parameters", {})}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(inp, f)
    libs = [str(p) for p in (GK / "lib").glob("*.rego") if not p.name.endswith("_test.rego")]
    cmd = [OPA, "eval", "-f", "json", "-i", f.name, "-d", data_file,
           "-d", str(policy_dir / "src.rego"), *sum((["-d", lib] for lib in libs), []),
           f"data.{pkg}.violation"]
    res = json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout)
    os.unlink(f.name)
    value = res["result"][0]["expressions"][0]["value"] if res.get("result") else []
    return [v["msg"] for v in value]


def main() -> int:
    tmpl, cons = templates(), constraints()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(inventory(), f)
    ok = True
    for group, want_clean in (("compliant", True), ("non-compliant", False)):
        for path in sorted((ROOT / "examples" / group).glob("*.yaml")):
            for obj in docs(path):
                if obj.get("kind") == "Kustomization":
                    continue
                msgs = [f"{c['kind']}: {m}" for c in cons if c["kind"] in tmpl and matches(c, obj)
                        for m in evaluate(tmpl[c["kind"]], c, obj, f.name)]
                good = (not msgs) if want_clean else bool(msgs)
                ok &= good
                tag = "ok  " if good else "FAIL"
                print(f"{tag} {group}/{path.name} {obj['kind']}/{obj['metadata']['name']}: "
                      f"{len(msgs)} violation(s)")
                for m in msgs if not want_clean or not good else msgs[:4]:
                    print(f"       - {m}")
    os.unlink(f.name)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
