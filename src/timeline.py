"""Print an alert-annotated event timeline for one attack sample (used for the threat report)."""
import sqlite3
import sys

from .engine import event_from_row, load_rules


def timeline(db, source_file, rules_dir="rules"):
    rules = load_rules(rules_dir)
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    out = []
    for row in con.execute("SELECT * FROM events WHERE dataset='attack' AND source_file=? ORDER BY time, id",
                           (source_file,)):
        ev = event_from_row(row)
        hit = [r.id for r in rules if r.matches(ev)]
        out.append((row["time"], row["event_id"], row["computer"], row["parent_image"], row["image"],
                    row["command_line"], hit))
    return out


if __name__ == "__main__":
    for t, eid, comp, parent, img, cmd, hit in timeline(sys.argv[1], sys.argv[2]):
        flag = f"  <-- {','.join(hit)}" if hit else ""
        print(f"{(t or '')[11:19]} eid={eid} {comp}\n   parent={parent}\n   image={img}\n   cmd={(cmd or '')[:230]}{flag}")
