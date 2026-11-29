"""Turn the fetched repositories into one folder per source plus expected platforms, then run the harness.

    python tools/public-corpus/extract.py public-corpus          (needs: pip install pyyaml jinja2)
    cd backend && python -m app.corpus ../public-corpus/sets --out run.json
    python ../tools/public-corpus/extract.py public-corpus --score run.json

CML lab files embed each node's configuration in YAML; Iron Skillet templates are rendered with each variable's
default from its .meta-cnc.yaml. Fragments (show running-config | section ...) are kept: Unknown is the right answer.
"""
from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import re
import shutil

VM = {"iosv": "Cisco IOS", "iosvl2": "Cisco IOS", "csr1000v": "Cisco IOS", "cat8000v": "Cisco IOS", "cat9000v": "Cisco IOS",
      "iosxrv9000": "Cisco IOS XR", "iosxrv": "Cisco IOS XR", "nxosv9000": "Cisco NX-OS", "nxosv": "Cisco NX-OS", "asav": "Cisco ASA"}
NAPALM = {"eos": "Arista EOS", "ios": "Cisco IOS", "iosxr": "Cisco IOS XR", "iosxr_netconf": "Cisco IOS XR", "junos": "Juniper Junos",
          "nxos": "Cisco NX-OS", "nxos_ssh": "Cisco NX-OS"}


def extract(root: str) -> None:
    import jinja2
    import yaml
    src, sets = os.path.join(root, "src"), os.path.join(root, "sets")
    expect: dict[str, str | None] = {}

    def put(path, sub, name, vendor, text=None):
        d = os.path.join(sets, sub)
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, re.sub(r"[^\w.-]", "_", name))
        if text is None:
            shutil.copy(path, p)
        else:
            open(p, "w").write(text)
        expect[os.path.relpath(p, sets)] = vendor

    os.chdir(src)
    for f in glob.glob("batfish/**/*", recursive=True):
        if os.path.isfile(f) and "/.git/" not in f and os.path.getsize(f) < 5_000_000 and not f.endswith((".json", ".ref", ".md", ".bazel")):
            put(f, "batfish", "__".join(f.split("/")[-3:]), None)
    for f in glob.glob("avd/**/intended/configs/*.cfg", recursive=True):
        put(f, "avd", f.split("/")[-4] + "__" + os.path.basename(f), "Arista EOS")
    defaults = {}
    for m in glob.glob("iron-skillet/**/.meta-cnc.y*ml", recursive=True):
        for v in (yaml.safe_load(open(m)) or {}).get("variables", []) or []:
            if isinstance(v, dict) and "name" in v:
                defaults.setdefault(v["name"], v.get("default", ""))
    env = jinja2.Environment(undefined=jinja2.ChainableUndefined)
    env.filters["md5_hash"] = lambda s: "$1$synthetc$AAAAAAAAAAAAAAAAAAAAAA"
    for f in glob.glob("iron-skillet/templates/panos/**/*.xml", recursive=True) + glob.glob("iron-skillet/templates/panos/**/*.conf", recursive=True):
        put(None, "iron-skillet", os.path.basename(f), "Palo Alto PAN-OS", env.from_string(open(f).read()).render(**defaults))
    for f in glob.glob("napalm/test/*/mocked_data/**/*", recursive=True):
        if os.path.isfile(f) and re.search(r"running|show_run|get_config|startup", f, re.I) and not f.endswith((".json", ".py")):
            put(f, "napalm", "__".join(f.split("/")[2:]), NAPALM.get(f.split("/")[2]))
    for f in glob.glob("hier_config/**/fixtures/**/*", recursive=True) + glob.glob("ciscoconfparse/tests/fixtures/configs/*"):
        if os.path.isfile(f) and not f.endswith((".py", ".json", ".yml", ".yaml", ".md")):
            n = f.lower()
            v = ("Juniper Junos" if "junos" in n else "Cisco IOS XR" if "iosxr" in n else "Cisco NX-OS" if "nxos" in n else
                 "Arista EOS" if "eos" in n else None)
            put(f, f.split("/")[0], "__".join(f.split("/")[-2:]), v)
    for f in glob.glob("netconan/tests/**/*", recursive=True):
        if os.path.isfile(f) and not f.endswith((".py", ".md", ".json")) and os.path.getsize(f) > 200:
            put(f, "netconan", "__".join(f.split("/")[-2:]), None)
    for f in glob.glob("containerlab/lab-examples/**/*", recursive=True):
        if os.path.isfile(f) and re.search(r"\.(cfg|conf|txt|partial)$", f) and os.path.getsize(f) > 150:
            put(f, "containerlab", "__".join(f.split("/")[2:]), None)
    for f in glob.glob("cml/**/*.y*ml", recursive=True):
        try:
            lab = yaml.safe_load(open(f))
        except Exception:  # noqa: BLE001
            continue
        for node in (lab or {}).get("nodes") or [] if isinstance(lab, dict) else []:
            cfg, nd = node.get("configuration"), node.get("node_definition", "")
            if isinstance(cfg, list):
                cfg = "\n".join(c.get("content", "") for c in cfg if isinstance(c, dict))
            if isinstance(cfg, str) and len(cfg) > 200 and nd in VM:
                put(None, "cml", f"{os.path.basename(f)}__{node.get('label', 'n')}.{nd}.cfg", VM[nd], cfg)
    for f in glob.glob("fgt/**/*", recursive=True):
        if os.path.isfile(f) and re.search(r"\.(conf|tpl)$", f) and os.path.getsize(f) > 150:
            put(f, "fortigate-terraform", "__".join(f.split("/")[1:]), "Fortinet FortiGate")
    json.dump(expect, open(os.path.join(root, "expect.json"), "w"), indent=0)
    print(dict(collections.Counter(k.split("/")[0] for k in expect)))


def score(root: str, run: str) -> None:
    expect = json.load(open(os.path.join(root, "expect.json")))
    sets = os.path.abspath(os.path.join(root, "sets"))
    rows: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for r in json.load(open(run)):
        k = os.path.relpath(os.path.abspath(r["file"]), sets)
        c = rows[k.split("/")[0]]
        c["files"] += 1
        c[r["status"]] += 1
        if expect.get(k):
            c["known platform"] += 1
            c["detected right"] += r["vendor"] == expect[k]
    for s, c in sorted(rows.items(), key=lambda x: -x[1]["files"]):
        print(f"{s:22} " + "  ".join(f"{k} {v}" for k, v in c.items()))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("root", nargs="?", default="public-corpus")
    ap.add_argument("--score")
    a = ap.parse_args()
    root = os.path.abspath(a.root)
    score(root, a.score) if a.score else extract(root)
