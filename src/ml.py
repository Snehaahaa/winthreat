"""Behavioural baseline: Isolation Forest over process-creation events (Sysmon event 1).

Design
  * Train ONLY on benign events from one clean machine (Windows 10 baseline).
  * Hold out a second clean machine (Windows 7 baseline) to measure false positives on a host the model
    has never seen.
  * Test on attack process-creation events; report event-level AUC and file-level recall at a threshold
    fixed on the *training* machine (no peeking at the test sets).
"""
import json
import math
import re
import sqlite3
from collections import Counter

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score

TRAIN_HOST = "DESKTOP-A8CALR3"
HOLDOUT_HOST = "evtx-PC"
LOLBINS = ["cmd.exe", "powershell", "rundll32", "regsvr32", "mshta", "wscript", "cscript", "certutil",
           "bitsadmin", "schtasks", "wmic", "net.exe", "net1.exe", "whoami", "reg.exe", "sc.exe"]
PATH_CLASSES = ["\\windows\\system32\\", "\\windows\\syswow64\\", "\\program files", "\\users\\", "\\temp\\",
                "\\programdata\\", "\\appdata\\", "\\users\\public\\"]
PARENT_CLASSES = ["explorer.exe", "services.exe", "svchost.exe", "cmd.exe", "powershell", "wmiprvse.exe",
                  "winword.exe", "excel.exe", "outlook.exe", "mshta.exe", "wscript.exe", "cscript.exe",
                  "rundll32.exe", "msiexec.exe"]


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def features(image, cmd, parent):
    image, cmd, parent = (image or "").lower(), (cmd or "").lower(), (parent or "").lower()
    longest_token = max((len(t) for t in re.split(r"\s+", cmd)), default=0)
    f = [
        len(cmd), len(cmd.split()), entropy(cmd), longest_token,
        sum(ch.isdigit() for ch in cmd) / (len(cmd) or 1),
        sum(not ch.isalnum() and ch not in " \\/.:-_\"" for ch in cmd),
        cmd.count(" -") + cmd.count(" /"),
        int("http" in cmd or "\\\\" in cmd.replace("\\\\?", "")),
        int(bool(re.search(r"[A-Za-z0-9+/=]{40,}", cmd))),
        int(image.split("\\")[-1] != cmd.strip('"').split("\\")[-1].split(" ")[0].strip('"') and bool(cmd)),
    ]
    f += [int(b in image) for b in LOLBINS]
    f += [int(p in image) for p in PATH_CLASSES]
    f += [int(p in parent) for p in PARENT_CLASSES]
    f += [int(b in parent) for b in LOLBINS[:6]]
    return f


def load(db):
    con = sqlite3.connect(db)
    q = ("SELECT dataset, computer, source_file, image, command_line, parent_image FROM events "
         "WHERE event_id=1 AND channel LIKE '%Sysmon%' AND image IS NOT NULL")
    return con.execute(q).fetchall()


def main(db="data/events.db", out="reports/ml_results.json", seed=7):
    rows = load(db)
    train = [r for r in rows if r[0] == "benign" and r[1] == TRAIN_HOST]
    hold = [r for r in rows if r[0] == "benign" and r[1] == HOLDOUT_HOST]
    atk = [r for r in rows if r[0] == "attack"]
    X = lambda rs: np.array([features(r[3], r[4], r[5]) for r in rs], dtype=float)
    Xtr, Xho, Xat = X(train), X(hold), X(atk)

    model = IsolationForest(n_estimators=300, contamination="auto", random_state=seed).fit(Xtr)
    s = lambda M: -model.score_samples(M)  # higher = more anomalous
    str_, sho, sat = s(Xtr), s(Xho), s(Xat)

    # Threshold fixed from the training machine only: 99th percentile of its own scores.
    thr = float(np.percentile(str_, 99))
    files = {}
    for r, sc in zip(atk, sat):
        files.setdefault(r[2], []).append(sc)
    flagged_files = sum(1 for v in files.values() if max(v) > thr)
    res = {
        "train_events": len(train), "holdout_benign_events": len(hold), "attack_events": len(atk),
        "attack_files_with_process_events": len(files),
        "threshold_from_train_p99": round(thr, 4),
        "holdout_benign_false_positive_rate": round(float((sho > thr).mean()), 4),
        "attack_event_recall_at_threshold": round(float((sat > thr).mean()), 4),
        "attack_file_recall_at_threshold": round(flagged_files / len(files), 4),
        "auc_attack_vs_holdout_benign": round(float(roc_auc_score(
            [0] * len(sho) + [1] * len(sat), np.concatenate([sho, sat]))), 4),
    }
    # Operating points chosen on the training machine only (percentiles of its own scores).
    from .evaluate import run as run_rules
    rules, rows_all, alerts = run_rules(db)
    rule_files = {a[3] for a in alerts if a[2] == "attack"}
    ops = {}
    for pct in (99, 95, 90):
        t = float(np.percentile(str_, pct))
        ml_files = {f for f, v in files.items() if max(v) > t}
        ops[f"train_p{pct}"] = {
            "holdout_benign_fp_rate": round(float((sho > t).mean()), 4),
            "attack_file_recall": round(len(ml_files) / len(files), 3),
            "files_found_by_ml_not_by_rules": len(ml_files - rule_files),
        }
    res["operating_points"] = ops
    res["attack_files_found_by_rules"] = len(rule_files)
    with open(out, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))
    return res


if __name__ == "__main__":
    main()
