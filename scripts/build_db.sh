#!/usr/bin/env bash
# Parses the datasets into data/events.db. Takes roughly 10-15 minutes (python-evtx is pure Python).
# The two big Sysmon logs are sampled (every Nth 64 KB chunk / time-boxed) - see README "Limitations".
set -euo pipefail
rm -f data/events.db
python -m src.parse_evtx attack datasets/EVTX-ATTACK-SAMPLES --db data/events.db
W10=datasets/win10-client/Logs_Client
W7=datasets/win7-x86/win7-x86
python -m src.parse_evtx benign "$W10/Security.evtx" "$W10/Microsoft-Windows-PowerShell%4Operational.evtx" --db data/events.db
python -m src.parse_evtx benign "$W10/Microsoft-Windows-Sysmon%4Operational.evtx" --db data/events.db --stride 12 --max-events 100000 --max-seconds 240
python -m src.parse_evtx benign "$W7/Microsoft-Windows-Sysmon%4Operational.evtx" --db data/events.db --stride 3 --max-events 100000 --max-seconds 200
