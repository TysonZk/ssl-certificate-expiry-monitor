import datetime as dt
import json
import os
import sys

SEVERITY = {"expired": 0, "expiring": 1, "error": 2, "renewed": 3, "test": 4}


def days_left(not_after, now):
    return (not_after - now).total_seconds() / 86400


def _due(last_iso, now, hours):
    if not last_iso:
        return True
    return (now - dt.datetime.fromisoformat(last_iso)).total_seconds() >= hours * 3600


def evaluate(certs, errors, state, cfg, now):
    events, new_state = [], {}

    for c in certs:
        prev = state.get(c["key"], {})
        not_after = c["not_after"].isoformat()
        entry = {"not_after": not_after, "sent": [], "expired_at": None}
        if prev.get("not_after") == not_after:
            entry["sent"] = list(prev.get("sent", []))
            entry["expired_at"] = prev.get("expired_at")
        elif prev.get("sent") or prev.get("expired_at"):
            events.append(dict(c, type="renewed"))

        left = days_left(c["not_after"], now)
        if left <= 0:
            if _due(entry["expired_at"], now, cfg.repeat_hours):
                events.append(dict(c, type="expired"))
                entry["expired_at"] = now.isoformat()
        else:
            crossed = [d for d in cfg.alert_days if left <= d and d not in entry["sent"]]
            if crossed:
                events.append(dict(c, type="expiring"))
                entry["sent"] = sorted(set(entry["sent"]) | set(crossed))
        new_state[c["key"]] = entry

    for e in errors:
        entry = dict(state.get(e["key"], {}))
        if _due(entry.get("error_at"), now, cfg.repeat_hours):
            events.append(dict(e, type="error"))
            entry["error_at"] = now.isoformat()
        new_state[e["key"]] = entry

    events.sort(key=lambda ev: (SEVERITY[ev["type"]], ev.get("not_after") or now, ev["name"]))
    return events, new_state


def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        print(f"Warning: cannot read state file ({exc}), starting fresh.", file=sys.stderr)
        return {}


def save_state(path, state):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)
    os.replace(tmp, path)
