# Evaluation results

- Attack set: 7,840 events in 275 labelled EVTX samples
- Benign set: 56,925 events from clean Windows baselines `WIN-VR474TJ38H3` (118), `DESKTOP-A8CALR3` (31,782), `evtx-PC` (25,025)
- **Rules alert on 84 of 275 attack samples (31%)**
- Excluding R006 (log-cleared; it fires in 27 samples only because the authors cleared the log before recording): **57 of 275 (21%)**
- **Benign alerts from all rules: 0 in 56,925 events**

## Per-rule results

| Rule | Detection | ATT&CK | Target-file recall | Attack files fired | Benign alerts |
|---|---|---|---|---|---|
| R001 | Suspicious PowerShell command line (encoded, hidden or download cradle) | T1059.001, T1027 | 1/12 | 7 | 0 |
| R002 | Script host, Office app or WMI provider spawning a shell or LOLBin | T1204.002, T1047, T1218 | 4/13 | 10 | 0 |
| R003 | Signed binary proxy execution with remote or script payload | T1218.005, T1218.010, T1218.011, T1105 | 8/24 | 14 | 0 |
| R004 | Suspicious process access to LSASS memory | T1003.001 | 8/17 | 13 | 0 |
| R005 | Scheduled task created to run a script host, LOLBin or user-writable binary | T1053.005 | 4/7 | 6 | 0 |
| R006 | Windows event log cleared | T1070.001 | 3/3 | 28 | 0 |
| R007 | Credential dumping tooling on the command line | T1003.002, T1003.003, T1003.001 | 0/14 | 3 | 0 |
| R008 | Autorun registry key set to launch a script host, LOLBin or user-writable file | T1547.001 | 2/3 | 6 | 0 |
| R009 | Service installed or PsExec-style remote execution | T1569.002, T1021.002, T1543.003 | 3/6 | 7 | 0 |
| R010 | Burst-style reconnaissance command (whoami /all, net group, nltest, systeminfo) | T1033, T1087, T1482, T1082 | 1/12 | 7 | 0 |
| R011 | PowerShell script block with credential-theft or in-memory abuse keywords | T1059.001, T1003, T1562.001 | 2/5 | 2 | 0 |
| R012 | Directory replication request by a non-computer account (DCSync pattern) | T1003.006 | 1/2 | 1 | 0 |

## Coverage by ATT&CK tactic folder

| Tactic | Samples | With >= 1 alert |
|---|---|---|
| AutomatedTestingTools | 8 | 5 |
| Command and Control | 6 | 1 |
| Credential Access | 37 | 20 |
| Defense Evasion | 36 | 4 |
| Discovery | 11 | 4 |
| Execution | 34 | 12 |
| Lateral Movement | 47 | 17 |
| Other | 8 | 2 |
| Persistence | 22 | 6 |
| Privilege Escalation | 66 | 13 |

## Behavioural model (Isolation Forest on Sysmon process creation)

- Trained on 92 benign events from one Windows 10 machine; held out 142 benign events from a Windows 7 machine; tested on 1491 attack process events in 145 samples
- Event-level AUC, attack vs held-out benign: **0.3378**

| Threshold (from training machine) | Held-out benign FP rate (per event) | Attack-sample recall | Samples found that rules missed |
|---|---|---|---|
| p99 of training scores | 3.5% | 21% | 17 |
| p95 of training scores | 22.5% | 23% | 19 |
| p90 of training scores | 57.0% | 68% | 66 |
