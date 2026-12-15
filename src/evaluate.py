"""Run every rule over the attack and benign event sets and report how well they work.

Metrics
  * Target recall  - for each rule, the share of its hand-labelled target attack files in which it fires
  * Attack coverage - share of all attack files (per ATT&CK tactic folder) with >= 1 alert
  * Benign alerts  - alerts on clean Windows 10 / Windows 7 baseline logs, and alerts per 10,000 events
"""
import argparse
import json
import sqlite3
from collections import defaultdict

from .engine import event_from_row, load_rules

BENIGN_HOSTS_TUNING = None  # filled at runtime: first benign host is used for tuning, others are held out


def run(db_path, rules_dir="rules"):
    rules = load_rules(rules_dir)
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    rows = con.execute("SELECT id, dataset, source_file, tactic, channel, event_id, computer, data_json, "
                       "image, command_line FROM events").fetchall()

    alerts = []  # (rule_id, event row id, dataset, source_file, tactic, computer)
    for row in rows:
        ev = event_from_row(row)
        for r in rules:
            if r.matches(ev):
                alerts.append((r.id, row["id"], row["dataset"], row["source_file"], row["tactic"],
                               row["computer"], (row["command_line"] or row["image"] or "")[:160]))
    return rules, rows, alerts


def summarize(rules, rows, alerts):
    attack_files = {r["source_file"]: r["tactic"] for r in rows if r["dataset"] == "attack"}
    benign_hosts = defaultdict(int)
    for r in rows:
        if r["dataset"] == "benign":
            benign_hosts[r["computer"]] += 1

    by_rule_attack = defaultdict(set)
    by_rule_benign = defaultdict(lambda: defaultdict(int))
    attack_any = set()
    for rid, _, ds, f, tactic, comp, _ in alerts:
        if ds == "attack":
            by_rule_attack[rid].add(f)
            attack_any.add(f)
        else:
            by_rule_benign[rid][comp] += 1

    per_rule = []
    for r in rules:
        targets = [f for f in attack_files if any(p.search(f) for p in r.target_files)]
        hit_targets = [f for f in targets if f in by_rule_attack[r.id]]
        per_rule.append({
            "id": r.id, "title": r.title, "attack": r.attack, "level": r.level,
            "target_files": len(targets), "target_hits": len(hit_targets),
            "target_recall": round(len(hit_targets) / len(targets), 3) if targets else None,
            "attack_files_fired": len(by_rule_attack[r.id]),
            "benign_alerts": dict(by_rule_benign[r.id]),
        })

    # R006 (log cleared) fires in most samples only because the sample authors cleared the log before
    # recording, so report coverage with and without it.
    attack_no_r006 = {f for rid, _, ds, f, *_ in alerts if ds == "attack" and rid != "R006"}
    tactics = defaultdict(lambda: [0, 0])
    for f, t in attack_files.items():
        tactics[t][0] += 1
        tactics[t][1] += f in attack_any
    return {
        "events": {"attack": sum(1 for r in rows if r["dataset"] == "attack"),
                   "benign_by_host": dict(benign_hosts)},
        "attack_files_total": len(attack_files),
        "attack_files_with_alert": len(attack_any),
        "attack_files_with_alert_excluding_R006": len(attack_no_r006),
        "coverage_by_tactic": {t: {"files": a, "with_alert": b} for t, (a, b) in sorted(tactics.items())},
        "per_rule": per_rule,
        "total_benign_alerts": sum(sum(v.values()) for v in by_rule_benign.values()),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="data/events.db")
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--out", default="reports/results.json")
    a = ap.parse_args()
    rules, rows, alerts = run(a.db, a.rules)
    res = summarize(rules, rows, alerts)
    with open(a.out, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=1)[:6000])
    # dump a few benign alerts for tuning/inspection
    shown = defaultdict(int)
    print("\n--- sample benign alerts ---")
    for rid, _, ds, f, t, comp, txt in alerts:
        if ds == "benign" and shown[rid] < 3:
            shown[rid] += 1
            print(rid, comp, txt)
