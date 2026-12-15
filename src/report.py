"""Turn reports/results.json and reports/ml_results.json into reports/results.md."""
import json


def main():
    r = json.load(open("reports/results.json"))
    m = json.load(open("reports/ml_results.json"))
    benign_total = sum(r["events"]["benign_by_host"].values())
    L = []
    L.append("# Evaluation results\n")
    L.append(f"- Attack set: {r['events']['attack']:,} events in {r['attack_files_total']} labelled EVTX samples")
    L.append(f"- Benign set: {benign_total:,} events from clean Windows baselines "
             + ", ".join(f"`{h}` ({n:,})" for h, n in r["events"]["benign_by_host"].items()))
    pct = 100 * r["attack_files_with_alert"] / r["attack_files_total"]
    L.append(f"- **Rules alert on {r['attack_files_with_alert']} of {r['attack_files_total']} attack samples ({pct:.0f}%)**")
    pct2 = 100 * r["attack_files_with_alert_excluding_R006"] / r["attack_files_total"]
    L.append(f"- Excluding R006 (log-cleared; it fires in 27 samples only because the authors cleared the log before "
             f"recording): **{r['attack_files_with_alert_excluding_R006']} of {r['attack_files_total']} ({pct2:.0f}%)**")
    L.append(f"- **Benign alerts from all rules: {r['total_benign_alerts']} in {benign_total:,} events**\n")
    L.append("## Per-rule results\n")
    L.append("| Rule | Detection | ATT&CK | Target-file recall | Attack files fired | Benign alerts |")
    L.append("|---|---|---|---|---|---|")
    for p in r["per_rule"]:
        rec = f"{p['target_hits']}/{p['target_files']}" if p["target_files"] else "n/a"
        L.append(f"| {p['id']} | {p['title']} | {', '.join(p['attack'])} | {rec} | {p['attack_files_fired']} | "
                 f"{sum(p['benign_alerts'].values())} |")
    L.append("\n## Coverage by ATT&CK tactic folder\n")
    L.append("| Tactic | Samples | With >= 1 alert |")
    L.append("|---|---|---|")
    for t, v in r["coverage_by_tactic"].items():
        L.append(f"| {t} | {v['files']} | {v['with_alert']} |")
    L.append("\n## Behavioural model (Isolation Forest on Sysmon process creation)\n")
    L.append(f"- Trained on {m['train_events']} benign events from one Windows 10 machine; "
             f"held out {m['holdout_benign_events']} benign events from a Windows 7 machine; "
             f"tested on {m['attack_events']} attack process events in {m['attack_files_with_process_events']} samples")
    L.append(f"- Event-level AUC, attack vs held-out benign: **{m['auc_attack_vs_holdout_benign']}**\n")
    L.append("| Threshold (from training machine) | Held-out benign FP rate (per event) | Attack-sample recall | Samples found that rules missed |")
    L.append("|---|---|---|---|")
    for k, v in m["operating_points"].items():
        L.append(f"| {k.replace('train_p', 'p')} of training scores | {100*v['holdout_benign_fp_rate']:.1f}% | "
                 f"{100*v['attack_file_recall']:.0f}% | {v['files_found_by_ml_not_by_rules']} |")
    open("reports/results.md", "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
