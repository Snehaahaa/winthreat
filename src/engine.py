"""A small Sigma-style rule engine.

Rules are YAML files (see rules/). Supported subset of Sigma:
  * logsource: event_id (int or list), channel (substring match)
  * detection: one or more named selections, each a map of  field[|modifier]: value(s)
      - several fields in a selection are AND-ed, several values for one field are OR-ed
      - modifiers: contains, startswith, endswith, re, all (every value must match)
  * condition: boolean expression over selection names (and / or / not / parentheses)
Matching is case-insensitive. Rules also carry ATT&CK technique IDs and evaluation metadata.
"""
import glob
import json
import re
import yaml

TOKEN = re.compile(r"\(|\)|[A-Za-z_][A-Za-z0-9_]*")


def _as_list(v):
    return v if isinstance(v, list) else [v]


class Rule:
    def __init__(self, spec, path=""):
        self.path = path
        self.id = spec["id"]
        self.title = spec["title"]
        self.attack = spec.get("attack", [])
        self.tactic = spec.get("tactic", "")
        self.level = spec.get("level", "medium")
        self.description = spec.get("description", "")
        ls = spec.get("logsource", {})
        self.event_ids = {int(x) for x in _as_list(ls["event_id"])} if "event_id" in ls else None
        self.channel = ls.get("channel", "").lower()
        det = spec["detection"]
        self.condition = det["condition"]
        self.selections = {k: v for k, v in det.items() if k != "condition"}
        self.target_files = [re.compile(p, re.I) for p in spec.get("eval", {}).get("target_files", [])]
        self._check_condition()

    def _check_condition(self):
        for tok in TOKEN.findall(self.condition):
            if tok not in ("and", "or", "not", "(", ")") and tok not in self.selections:
                raise ValueError(f"{self.id}: unknown selection '{tok}' in condition")

    @staticmethod
    def _match_value(actual, mod, expected):
        a = (actual or "").lower()
        e = str(expected).lower()
        if mod == "contains":
            return e in a
        if mod == "startswith":
            return a.startswith(e)
        if mod == "endswith":
            return a.endswith(e)
        if mod == "re":
            return re.search(str(expected), actual or "", re.I) is not None
        return a == e

    def _eval_selection(self, sel, event):
        for key, values in sel.items():
            field, *mods = key.split("|")
            mod = next((m for m in mods if m != "all"), "equals")
            need_all = "all" in mods
            actual = event.get(field)
            if actual is None:
                return False
            hits = [self._match_value(str(actual), mod, v) for v in _as_list(values)]
            if not (all(hits) if need_all else any(hits)):
                return False
        return True

    def matches(self, event):
        if self.event_ids is not None and event.get("event_id") not in self.event_ids:
            return False
        if self.channel and self.channel not in (event.get("channel") or "").lower():
            return False
        results = {name: self._eval_selection(sel, event) for name, sel in self.selections.items()}
        expr = TOKEN.sub(lambda m: m.group(0) if m.group(0) in ("and", "or", "not", "(", ")")
                         else str(results[m.group(0)]), self.condition)
        return bool(eval(expr, {"__builtins__": {}}, {}))  # expr only contains True/False/and/or/not/()


def load_rules(folder="rules"):
    rules = []
    for p in sorted(glob.glob(f"{folder}/*.yml")):
        with open(p) as f:
            rules.append(Rule(yaml.safe_load(f), p))
    return rules


def event_from_row(row):
    """row: dict of DB columns -> flat event dict (EventData fields + a few columns)."""
    ev = json.loads(row["data_json"] or "{}")
    ev.update(event_id=row["event_id"], channel=row["channel"], source_file=row["source_file"])
    return ev
