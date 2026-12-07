import os
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

EVENT_TYPES = ("expired", "expiring", "error", "renewed")
FORMATS = ("auto", "discord", "slack", "teams", "json")
LANGUAGES = ("en", "fr")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    webhook_url: str
    webhook_format: str
    language: str
    mention_users: tuple
    mention_roles: tuple
    mention_everyone: bool
    mention_on: frozenset
    alert_days: tuple
    repeat_hours: float
    check_every_hours: float
    cert_globs: tuple
    served_hosts: tuple
    ignore: tuple
    server_name: str
    state_file: str
    timeout: float

    @property
    def mentions_enabled(self):
        return bool(self.mention_users or self.mention_roles or self.mention_everyone)


def split_list(value):
    return [item for item in re.split(r"[\s,]+", value or "") if item]


def detect_format(url):
    u = url.lower()
    if "discord.com/api/webhooks" in u or "discordapp.com/api/webhooks" in u:
        return "discord"
    if "hooks.slack.com" in u:
        return "slack"
    if any(k in u for k in ("webhook.office.com", "logic.azure.com", "powerplatform.com")):
        return "teams"
    return "json"


def _get(env, key, default=""):
    value = (env.get(key) or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1].strip()
    return value or default


def _choice(env, key, default, choices):
    value = _get(env, key, default).lower()
    if value not in choices:
        raise ConfigError(f"{key}: expected one of {', '.join(choices)}, got '{value}'")
    return value


def _number(env, key, default, minimum):
    raw = _get(env, key, str(default))
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{key}: expected a number, got '{raw}'") from None
    if value < minimum:
        raise ConfigError(f"{key}: must be at least {minimum:g}, got '{raw}'")
    return value


def _bool(env, key, default):
    raw = _get(env, key).lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{key}: expected true or false, got '{raw}'")


def _discord_ids(env, key):
    ids = []
    for item in split_list(_get(env, key)):
        digits = re.sub(r"\D", "", item)
        if not 15 <= len(digits) <= 21:
            raise ConfigError(f"{key}: '{item}' is not a Discord ID")
        if digits not in ids:
            ids.append(digits)
    return tuple(ids)


def _alert_days(env):
    raw = _get(env, "ALERT_DAYS", "20,14,7,3,1")
    try:
        days = sorted({int(d) for d in split_list(raw)}, reverse=True)
    except ValueError:
        raise ConfigError(f"ALERT_DAYS: expected a list of days, got '{raw}'") from None
    if not days or days[-1] < 1:
        raise ConfigError("ALERT_DAYS: needs at least one value greater than 0")
    return tuple(days)


def load(env=None):
    env = os.environ if env is None else env

    url = _get(env, "WEBHOOK_URL")
    if url and urlparse(url).scheme not in ("http", "https"):
        raise ConfigError("WEBHOOK_URL: must start with https://")

    fmt = _choice(env, "WEBHOOK_FORMAT", "auto", FORMATS)
    if fmt == "auto":
        fmt = detect_format(url)

    mention_on = frozenset(split_list(_get(env, "DISCORD_MENTION_ON", "expired,expiring,error").lower()))
    unknown = mention_on - set(EVENT_TYPES)
    if unknown:
        raise ConfigError(f"DISCORD_MENTION_ON: unknown value {', '.join(sorted(unknown))}, "
                          f"expected {', '.join(EVENT_TYPES)}")

    return Config(
        webhook_url=url,
        webhook_format=fmt,
        language=_choice(env, "MESSAGE_LANGUAGE", "en", LANGUAGES),
        mention_users=_discord_ids(env, "DISCORD_MENTION_USERS"),
        mention_roles=_discord_ids(env, "DISCORD_MENTION_ROLES"),
        mention_everyone=_bool(env, "DISCORD_MENTION_EVERYONE", False),
        mention_on=mention_on,
        alert_days=_alert_days(env),
        repeat_hours=_number(env, "REPEAT_HOURS", 24, 1),
        check_every_hours=_number(env, "CHECK_EVERY_HOURS", 12, 0.25),
        cert_globs=tuple(split_list(_get(env, "CERT_GLOB", "/etc/letsencrypt/live/*/cert.pem"))),
        served_hosts=tuple(split_list(_get(env, "SERVED_HOSTS"))),
        ignore=tuple(split_list(_get(env, "IGNORE"))),
        server_name=_get(env, "SERVER_NAME", socket.gethostname()),
        state_file=_get(env, "STATE_FILE", "/data/state.json"),
        timeout=_number(env, "TIMEOUT", 10, 1),
    )


def describe(cfg):
    host = urlparse(cfg.webhook_url).netloc
    mentions = [f"role {r}" for r in cfg.mention_roles] + [f"user {u}" for u in cfg.mention_users]
    if cfg.mention_everyone:
        mentions.append("@everyone")

    def join(items, empty="none"):
        return ", ".join(str(i) for i in items) if items else empty

    rows = [
        ("Webhook", f"{host} ({cfg.webhook_format})" if host else "not set, no alert will be sent"),
        ("Language", cfg.language),
        ("Mentions", join(mentions)),
    ]
    if mentions:
        rows.append(("Mention on", join(sorted(cfg.mention_on))))
    rows += [
        ("Alert days", join(cfg.alert_days)),
        ("Repeat", f"every {cfg.repeat_hours:g} h while expired or failing"),
        ("Check", f"every {cfg.check_every_hours:g} h"),
        ("Certificates", join(cfg.cert_globs)),
        ("Served hosts", join(cfg.served_hosts)),
        ("Ignored", join(cfg.ignore)),
        ("Server", cfg.server_name),
    ]
    width = max(len(label) for label, _ in rows)
    return "\n".join(f"{label:<{width}}  {value}" for label, value in rows)
