"""Parse Windows .evtx files into a normalized SQLite table.

Every event becomes one row with a few common columns (for easy SQL hunting)
plus the full EventData as JSON (so detections can use any field).

Usage:
    python -m src.parse_evtx attack  <dir-with-attack-evtx>  data/events.db
    python -m src.parse_evtx benign  <evtx-file> [<evtx-file> ...] --db data/events.db --max-events 150000
"""
import argparse
import json
import os
import sqlite3
import sys
import xml.etree.ElementTree as ET

from Evtx.Evtx import Evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Common fields promoted to real columns (case as they appear in Sysmon/Security).
COMMON = {
    "image": ("Image", "NewProcessName", "ProcessName"),
    "command_line": ("CommandLine", "ProcessCommandLine"),
    "parent_image": ("ParentImage", "ParentProcessName"),
    "parent_command_line": ("ParentCommandLine",),
    "user": ("User", "SubjectUserName", "TargetUserName"),
    "target_filename": ("TargetFilename",),
    "target_object": ("TargetObject",),
    "logon_type": ("LogonType",),
    "ip_address": ("IpAddress", "SourceIp", "DestinationIp"),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dataset TEXT NOT NULL,          -- 'attack' or 'benign'
    source_file TEXT NOT NULL,
    tactic TEXT,                    -- ATT&CK tactic folder (attack set only)
    channel TEXT,
    event_id INTEGER,
    computer TEXT,
    time TEXT,
    image TEXT, command_line TEXT, parent_image TEXT, parent_command_line TEXT,
    user TEXT, target_filename TEXT, target_object TEXT, logon_type TEXT, ip_address TEXT,
    data_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ds ON events(dataset);
CREATE INDEX IF NOT EXISTS idx_events_eid ON events(event_id);
CREATE INDEX IF NOT EXISTS idx_events_file ON events(source_file);
"""


def parse_record(xml_text):
    """Return a flat dict for one event, or None if it cannot be parsed."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    sysn = root.find("e:System", NS)
    if sysn is None:
        return None

    def txt(tag):
        n = sysn.find(f"e:{tag}", NS)
        return n.text if n is not None else None

    tc = sysn.find("e:TimeCreated", NS)
    data = {}
    ed = root.find("e:EventData", NS)
    if ed is not None:
        for i, d in enumerate(ed.findall("e:Data", NS)):
            data[d.get("Name") or f"Data{i}"] = d.text or ""
    ud = root.find("e:UserData", NS)  # some channels use UserData instead
    if ud is not None:
        for child in ud.iter():
            if child.text and child.text.strip():
                data[child.tag.split("}")[-1]] = child.text.strip()

    if not txt("Channel"):
        return None  # ETW payloads with processing errors carry no usable fields

    row = {
        "channel": txt("Channel"),
        "event_id": int(txt("EventID") or 0),
        "computer": txt("Computer"),
        "time": tc.get("SystemTime") if tc is not None else None,
        "data_json": json.dumps(data),
    }
    for col, names in COMMON.items():
        row[col] = next((data[n] for n in names if data.get(n)), None)
    return row


def ingest_file(con, path, dataset, tactic=None, max_events=None, stride=1, offset=0, max_seconds=None):
    cols = ["dataset", "source_file", "tactic", "channel", "event_id", "computer", "time",
            *COMMON.keys(), "data_json"]
    sql = f"INSERT INTO events ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
    n, batch = 0, []
    import time as _t
    t0 = _t.time()

    def records(log):
        if stride == 1:
            yield from log.records()
            return
        # Sample every `stride`-th 64 KB chunk so a huge log is covered end to end.
        for i, chunk in enumerate(log.chunks()):
            if i % stride != offset:
                continue
            try:
                yield from chunk.records()
            except Exception:
                continue

    with Evtx(path) as log:
        for rec in records(log):
            if max_seconds and _t.time() - t0 > max_seconds:
                break
            try:
                row = parse_record(rec.xml())
            except Exception:
                continue
            if row is None:
                continue
            row.update(dataset=dataset, source_file=os.path.basename(path), tactic=tactic)
            batch.append(tuple(row.get(c) for c in cols))
            n += 1
            if len(batch) >= 5000:
                con.executemany(sql, batch)
                batch.clear()
            if max_events and n >= max_events:
                break
    if batch:
        con.executemany(sql, batch)
    con.commit()
    return n


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    a = sub.add_parser("attack")
    a.add_argument("root")
    a.add_argument("--db", default="data/events.db")
    b = sub.add_parser("benign")
    b.add_argument("files", nargs="+")
    b.add_argument("--db", default="data/events.db")
    b.add_argument("--max-events", type=int, default=150000)
    b.add_argument("--stride", type=int, default=1, help="read every Nth 64KB chunk")
    b.add_argument("--offset", type=int, default=0)
    b.add_argument("--max-seconds", type=int, default=None)
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.db) or ".", exist_ok=True)
    con = sqlite3.connect(args.db)
    con.executescript(SCHEMA)

    if args.mode == "attack":
        total = 0
        for dirpath, _, files in os.walk(args.root):
            for f in sorted(files):
                if f.lower().endswith(".evtx"):
                    tactic = os.path.relpath(dirpath, args.root).split(os.sep)[0]
                    n = ingest_file(con, os.path.join(dirpath, f), "attack", tactic)
                    total += n
        print(f"attack: ingested {total} events")
    else:
        for f in args.files:
            n = ingest_file(con, f, "benign", None, args.max_events, args.stride, args.offset, args.max_seconds)
            print(f"benign: {os.path.basename(f)} -> {n} events")


if __name__ == "__main__":
    sys.exit(main())
