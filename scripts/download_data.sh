#!/usr/bin/env bash
# Downloads the two public datasets used by this project into ./datasets (not committed to git).
#   Attack:  sbousseaden/EVTX-ATTACK-SAMPLES  (GPL-3.0)   - labelled attack EVTX samples
#   Benign:  NextronSystems/evtx-baseline      (see repo)  - clean Windows 10 and Windows 7 baseline logs
set -euo pipefail
mkdir -p datasets && cd datasets
[ -d EVTX-ATTACK-SAMPLES ] || git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git
for f in win10-client win7-x86; do
  if [ ! -d "$f" ]; then
    curl -sL -o "$f.tgz" "https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/$f.tgz"
    mkdir -p "$f" && tar -xzf "$f.tgz" -C "$f" && rm "$f.tgz"
  fi
done
echo "done"
