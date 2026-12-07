import json
import time
import urllib.error
import urllib.request

from . import VERSION
from .alerts import SEVERITY, days_left

ICONS = {"expired": "❌", "expiring": "⚠️", "error": "🔌", "renewed": "✅", "test": "🧪"}
COLORS = {"expired": 0xE5484D, "expiring": 0xF5A524, "error": 0x8B8D98,
          "renewed": 0x30A46C, "test": 0x5865F2}

TEXT = {
    "en": {
        "date": "%Y-%m-%d %H:%M UTC",
        "day": "day", "days": "days", "hours": "h",
        "file": "file", "served": "served by {address}",
        "expired": "expired {ago} ago ({date})",
        "expiring": "expires in {left} ({date})",
        "renewed": "renewed, valid until {date}",
        "error": "check failed: {error}",
        "title": "TLS certificates on {server}: {summary}",
        "count": {"expired": "{n} expired", "expiring": "{n} expiring",
                  "error": "{n} failed", "renewed": "{n} renewed"},
        "continued": "(continued)",
        "test_title": "cert-watch test on {server}",
        "test_ok": "The webhook works.",
        "test_mentions": "Mentions above will be used for: {kinds}.",
        "kinds": {"expired": "expired", "expiring": "expiring soon",
                  "error": "failed check", "renewed": "renewed"},
    },
    "fr": {
        "date": "%d/%m/%Y %H:%M UTC",
        "day": "jour", "days": "jours", "hours": "h",
        "file": "fichier", "served": "servi par {address}",
        "expired": "expiré depuis {ago} ({date})",
        "expiring": "expire dans {left} ({date})",
        "renewed": "renouvelé, valable jusqu'au {date}",
        "error": "vérification impossible : {error}",
        "title": "Certificats TLS sur {server} : {summary}",
        "count": {"expired": "{n} expiré(s)", "expiring": "{n} bientôt expiré(s)",
                  "error": "{n} en erreur", "renewed": "{n} renouvelé(s)"},
        "continued": "(suite)",
        "test_title": "Test cert-watch sur {server}",
        "test_ok": "Le webhook fonctionne.",
        "test_mentions": "Les mentions ci-dessus seront utilisées pour : {kinds}.",
        "kinds": {"expired": "expiré", "expiring": "bientôt expiré",
                  "error": "erreur", "renewed": "renouvelé"},
    },
}


class Messages:
    def __init__(self, cfg):
        self.cfg = cfg
        self.t = TEXT[cfg.language]

    def duration(self, days):
        days = abs(days)
        if days >= 1:
            n = int(days)
            return f"{n} {self.t['day'] if n == 1 else self.t['days']}"
        return f"{max(1, int(days * 24))} {self.t['hours']}"

    def date(self, d):
        return d.strftime(self.t["date"])

    def where(self, ev):
        if ev["source"] == "file":
            return self.t["file"]
        return self.t["served"].format(address=ev["address"])

    def event_line(self, ev, now):
        head = f"{ICONS[ev['type']]} **{ev['name']}**"
        if ev["type"] == "error":
            body = self.t["error"].format(error=ev["error"])
        else:
            left = days_left(ev["not_after"], now)
            body = self.t[ev["type"]].format(
                ago=self.duration(left), left=self.duration(left), date=self.date(ev["not_after"]))
        return f"{head} · {body} · {self.where(ev)}"

    def title(self, events):
        parts = []
        for kind, template in self.t["count"].items():
            n = sum(1 for e in events if e["type"] == kind)
            if n:
                parts.append(template.format(n=n))
        return self.t["title"].format(server=self.cfg.server_name, summary=", ".join(parts))


def plain(line):
    return line.replace("**", "")


def mention_text(cfg):
    parts = [f"<@&{r}>" for r in cfg.mention_roles] + [f"<@{u}>" for u in cfg.mention_users]
    if cfg.mention_everyone:
        parts.append("@everyone")
    return " ".join(parts)


def allowed_mentions(cfg, active):
    if not active:
        return {"parse": []}
    allowed = {"parse": ["everyone"] if cfg.mention_everyone else []}
    if cfg.mention_roles:
        allowed["roles"] = list(cfg.mention_roles)
    if cfg.mention_users:
        allowed["users"] = list(cfg.mention_users)
    return allowed


def _chunks(lines, limit):
    chunks, current = [], ""
    for line in lines:
        if current and len(current) + 1 + len(line) > limit:
            chunks.append(current)
            current = line
        else:
            current = f"{current}\n{line}" if current else line
    chunks.append(current)
    return chunks


def build(cfg, kind, title, lines, now, events=(), mention=False):
    fmt = cfg.webhook_format

    if fmt == "discord":
        continued = TEXT[cfg.language]["continued"]
        payloads = []
        for i, chunk in enumerate(_chunks(lines, 3800)):
            first = i == 0
            payload = {
                "username": "cert-watch",
                "embeds": [{
                    "title": title if first else f"{title} {continued}",
                    "description": chunk,
                    "color": COLORS[kind],
                    "footer": {"text": f"cert-watch {VERSION}"},
                    "timestamp": now.isoformat(),
                }],
                "allowed_mentions": allowed_mentions(cfg, mention and first),
            }
            if mention and first:
                payload["content"] = mention_text(cfg)
            payloads.append(payload)
        return payloads

    if fmt == "slack":
        slack_lines = [f"*{title}*"] + [line.replace("**", "*") for line in lines]
        return [{"text": chunk} for chunk in _chunks(slack_lines, 3500)]

    if fmt == "teams":
        return [{
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [{"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True}]
                    + [{"type": "TextBlock", "text": line, "wrap": True} for line in lines],
                },
            }],
        }]

    return [{
        "source": "cert-watch",
        "version": VERSION,
        "server": cfg.server_name,
        "generated_at": now.isoformat(),
        "title": title,
        "text": "\n".join(plain(line) for line in lines),
        "mentions": {"users": list(cfg.mention_users), "roles": list(cfg.mention_roles),
                     "everyone": cfg.mention_everyone} if mention else None,
        "events": [{
            "type": e["type"],
            "name": e["name"],
            "source": e["source"],
            "path": e.get("path"),
            "address": e.get("address"),
            "not_after": e["not_after"].isoformat() if e.get("not_after") else None,
            "days_left": round(days_left(e["not_after"], now), 2) if e.get("not_after") else None,
            "subject": e.get("subject"),
            "error": e.get("error"),
        } for e in events],
    }]


def alert_messages(cfg, events, now):
    msg = Messages(cfg)
    kinds = {e["type"] for e in events}
    worst = min(kinds, key=SEVERITY.get)
    mention = cfg.mentions_enabled and bool(kinds & cfg.mention_on)
    lines = [msg.event_line(e, now) for e in events]
    return build(cfg, worst, msg.title(events), lines, now, events, mention), lines


def test_messages(cfg, now):
    t = TEXT[cfg.language]
    lines = [f"{ICONS['test']} {t['test_ok']}"]
    if cfg.mentions_enabled:
        kinds = sorted(cfg.mention_on, key=SEVERITY.get)
        lines.append(t["test_mentions"].format(kinds=", ".join(t["kinds"][k] for k in kinds)))
    title = t["test_title"].format(server=cfg.server_name)
    return build(cfg, "test", title, lines, now, mention=cfg.mentions_enabled)


def _post_json(url, payload, timeout):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": f"cert-watch/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        resp.read()


def send(cfg, payloads):
    for payload in payloads:
        try:
            _post_json(cfg.webhook_url, payload, cfg.timeout)
        except urllib.error.HTTPError as exc:
            if exc.code != 429:
                raise
            try:
                wait = float(json.loads(exc.read() or b"{}").get("retry_after", 2))
            except ValueError:
                wait = 2
            time.sleep(min(wait, 30))
            _post_json(cfg.webhook_url, payload, cfg.timeout)
