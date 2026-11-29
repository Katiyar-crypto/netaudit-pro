#!/usr/bin/env bash
# Fetch the public configuration collections NetAudit is tested against (docs/CORPUS.md).
# Needs internet access and git. Nothing fetched here is shipped with NetAudit.
#   tools/public-corpus/fetch.sh [target-dir]      then      python tools/public-corpus/extract.py [target-dir]
set -euo pipefail
T="${1:-public-corpus}"
mkdir -p "$T/src" && cd "$T/src"
full()   { [ -d "$2" ] || git clone -q --depth 1 "https://github.com/$1.git" "$2"; }
sparse() { [ -d "$2" ] || { git clone -q --depth 1 --filter=blob:none --sparse "https://github.com/$1.git" "$2"; (cd "$2" && git sparse-checkout set --no-cone "${@:3}" /LICENSE); }; }
sparse batfish/batfish batfish 'projects/batfish/src/test/resources/org/batfish/grammar/**' 'tests/parsing-tests/**' 'networks/**'
sparse aristanetworks/avd avd '**/intended/configs/**'
full   PaloAltoNetworks/iron-skillet iron-skillet
full   napalm-automation/napalm napalm
full   netdevops/hier_config hier_config
full   mpenning/ciscoconfparse ciscoconfparse
full   intentionet/netconan netconan
sparse srl-labs/containerlab containerlab 'lab-examples/**'
sparse CiscoDevNet/cml-community cml 'lab-topologies/**'
sparse fortinet/fortigate-terraform-deploy fgt '**/*.conf' '**/*.tpl'
echo "Fetched into $T/src. Next: python tools/public-corpus/extract.py $T"
