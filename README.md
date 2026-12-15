# Winthreat: ATT&CK-mapped detection engineering on Windows event logs

A small, reproducible detection-engineering pipeline. It parses real Windows event logs (EVTX), loads them
into SQLite, runs **12 Sigma-style detection rules mapped to MITRE ATT&CK**, adds an **Isolation Forest
behavioural baseline**, and measures everything against **labelled attack samples and clean baseline logs**.

Everything here is defensive. It only reads public log datasets; no malware is built or run.

## Results (full tables in `reports/results.md`)

Measure

Result

Attack data

7,840 events in 275 labelled EVTX samples (EVTX-ATTACK-SAMPLES)

Benign data

56,925 events from clean Windows 10 and Windows 7 baselines

Rules

12, each with an ATT&CK technique and unit tests

Samples with at least one rule alert

84 / 275 (31%); 57 / 275 (21%) excluding R006

Benign alerts from all rules

0 in 56,925 events

Behavioural model (Isolation Forest)

AUC 0.3378. At the p99 training threshold, it flags 21.4% of attack samples at a 3.52% false-positive rate per event and finds 17 samples missed by the rules.

The honest reading: The rule-based detections are precise but narrow. The Isolation Forest did not generalise: its AUC of 0.34 is below chance, meaning it ranked attack process events as less anomalous than events from a held-out clean machine. With only 92 training events, it should not be used for alerting. It is kept in the repo as a documented negative result.
## Pipeline

```
EVTX files --parse_evtx.py--> SQLite events table --engine.py + rules/*.yml--> alerts --evaluate.py--> results
                                      |                                                         ^
                                      +--ml.py (Isolation Forest on Sysmon process creation)----+
```

| Path | Purpose |
|---|---|
| `src/parse_evtx.py` | EVTX to a normalised `events` table (common columns plus the full EventData as JSON) |
| `src/engine.py` | Minimal Sigma-style rule engine (selections, `contains/startswith/endswith/re/all`, boolean conditions) |
| `rules/R001..R012.yml` | Detections: PowerShell abuse, Office/WMI spawning shells, LOLBin proxy execution, LSASS access, scheduled-task and Run-key persistence, log clearing, credential-dumping command lines, PsExec-style service execution, discovery commands, script-block keywords, DCSync |
| `src/evaluate.py` | Runs all rules over both datasets; per-rule recall on labelled targets, tactic coverage, benign alerts |
| `src/ml.py` | Isolation Forest: train on one clean machine, test on a second unseen clean machine and on attack events |
| `sql/hunting_queries.sql` | Four hunting queries (rare parent-child pairs, user-writable paths, long encoded command lines, process-chain self-join) |
| `reports/threat_report_psexec_meterpreter.md` | One attack chain walked through step by step |
| `tests/test_rules.py` | 24 unit tests, a malicious and a benign case per rule |

## Reproduce

```bash
pip install -r requirements.txt
bash scripts/download_data.sh     # clones the two public datasets into ./datasets
bash scripts/build_db.sh          # parse EVTX into data/events.db (about 10-15 minutes)
bash scripts/run_eval.sh          # tests, rule evaluation, ML evaluation, writes reports/results.md
sqlite3 data/events.db < sql/hunting_queries.sql
```
The two large Sysmon baselines are time-boxed, so the benign event count varies by machine (56,925 on the author's final run).
Or with Docker: `docker build -t winthreat .` then run it with `datasets/` and `data/` mounted (see the Dockerfile comment).

## Limitations (read these before quoting any number)

1. **The rules were written while looking at the attack samples**, so recall is in-sample and optimistic. False positives were tuned on the Windows 10 baseline (two allow-list entries in R004) and checked on the Windows 7 baseline, which produced no alerts.
2. **"Target-file recall" uses labels I derived from file names** (patterns in each rule's `eval.target_files`). The dataset only labels samples by tactic folder, so these labels are approximate. Treat per-rule recall as indicative.
3. **Many samples contain telemetry these rules cannot use**, such as Security 5145 share access or ETW traces, so low recall is partly a data coverage issue, not only a rule issue.
4. **R006 (log cleared) fires in 28 samples, but in 27 of them event 1102 is the first record**: the authors cleared the log before capturing. That is a dataset artefact, so the headline coverage is reported with and without it.
5. **The benign set has few process-creation events** (369 Sysmon event 1 and 78 event 4688). "0 false positives" is real but is weak evidence for process-based rules. The two large Sysmon baseline logs are sampled (every Nth 64 KB chunk, time-boxed), not read in full.
6. The ML model trains on 92 benign events and is evaluated against 142 held-out benign events. Its false-positive rate is measured per event, while its recall is measured per attack sample, so the two numbers are not directly comparable.
7. The attack and baseline hosts differ in setup (Sysmon config, audit policy, Windows version), which affects both the rules and the model.

## Next steps

- Read the full baseline logs (faster parser such as `evtx_dump`) and add more clean hosts.
- Add correlation (several weak signals on the same host and time window) instead of single-event rules.
- Replay the same pipeline in PostgreSQL and add a small dashboard of alerts by ATT&CK tactic.

## Data sources and licences

- Attack samples: [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0). Not redistributed here.
- Benign baselines: [NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline). Not redistributed here.
- Rules and code in this repository are original work for this project; the rule format is a subset of the open [Sigma](https://github.com/SigmaHQ/sigma) syntax.
