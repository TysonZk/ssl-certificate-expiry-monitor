import argparse
import datetime as dt
import json
import shutil
import signal
import sys
import time
import urllib.error

from . import VERSION, alerts, certs, config, notify


def now_utc():
    return dt.datetime.now(dt.timezone.utc)


def cmd_list(cfg):
    now = now_utc()
    found, errors = certs.collect(cfg)
    for c in sorted(found, key=lambda c: c["not_after"]):
        left = alerts.days_left(c["not_after"], now)
        status = "EXPIRED" if left <= 0 else f"{left:.1f} d"
        where = c["path"] if c["source"] == "file" else c["address"]
        print(f"{status:>9}  {c['not_after']:%Y-%m-%d %H:%M}  {c['name']}  ({where})")
    for e in errors:
        print(f"{'ERROR':>9}  {e['name']}: {e['error']}")
    if not found and not errors:
        print("No certificate found. Check CERT_GLOB and SERVED_HOSTS.")
    return 0


def cmd_test(cfg):
    if not cfg.webhook_url:
        print("WEBHOOK_URL is not set.", file=sys.stderr)
        return 2
    try:
        notify.send(cfg, notify.test_messages(cfg, now_utc()))
    except (urllib.error.URLError, OSError) as exc:
        print(f"Webhook error: {exc}", file=sys.stderr)
        return 1
    print("Test message sent.")
    return 0


def cmd_run(cfg, dry_run=False):
    now = now_utc()
    found, errors = certs.collect(cfg)
    state = alerts.load_state(cfg.state_file)
    events, new_state = alerts.evaluate(found, errors, state, cfg, now)

    if not events:
        print(f"Nothing to report ({len(found)} certificates checked).")
        if not dry_run:
            alerts.save_state(cfg.state_file, new_state)
        return 0

    payloads, lines = notify.alert_messages(cfg, events, now)

    if dry_run:
        for p in payloads:
            print(json.dumps(p, indent=2, ensure_ascii=False))
        return 0

    if not cfg.webhook_url:
        print("WEBHOOK_URL is not set, alerts not sent:", file=sys.stderr)
        print("\n".join(notify.plain(line) for line in lines), file=sys.stderr)
        return 2

    try:
        notify.send(cfg, payloads)
    except (urllib.error.URLError, OSError) as exc:
        print(f"Webhook error: {exc}", file=sys.stderr)
        return 1

    alerts.save_state(cfg.state_file, new_state)
    print(f"{len(events)} alert(s) sent:")
    print("\n".join(notify.plain(line) for line in lines))
    return 0


def cmd_loop(cfg):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(f"cert-watch {VERSION}\n{config.describe(cfg)}\n", flush=True)
    while True:
        try:
            cmd_run(cfg)
        except Exception as exc:
            print(f"Unexpected error: {exc}", file=sys.stderr)
        sys.stdout.flush()
        sys.stderr.flush()
        time.sleep(cfg.check_every_hours * 3600)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="certwatch", description="Webhook alerts for expiring TLS certificates.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--loop", action="store_true", help="run continuously")
    mode.add_argument("--list", action="store_true", help="list certificates and expiry dates")
    mode.add_argument("--dry-run", action="store_true", help="print pending alerts without sending")
    mode.add_argument("--test", action="store_true", help="send a test message")
    mode.add_argument("--check-config", action="store_true", help="validate and print the configuration")
    parser.add_argument("--version", action="version", version=f"cert-watch {VERSION}")
    args = parser.parse_args(argv)

    if not shutil.which("openssl"):
        print("openssl not found.", file=sys.stderr)
        return 2

    try:
        cfg = config.load()
    except config.ConfigError as exc:
        print(f"Invalid configuration: {exc}", file=sys.stderr)
        return 2

    if args.check_config:
        print(config.describe(cfg))
        return 0
    if args.list:
        return cmd_list(cfg)
    if args.test:
        return cmd_test(cfg)
    if args.loop:
        return cmd_loop(cfg)
    return cmd_run(cfg, dry_run=args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
