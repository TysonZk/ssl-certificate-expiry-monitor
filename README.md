# cert-watch: SSL/TLS certificate expiry monitor

Self-hosted SSL/TLS certificate expiration monitoring. Sends a webhook alert before and after
a certificate expires, to Discord (embeds and role/user mentions), Slack, Microsoft Teams or any
JSON endpoint. Optionally renews Let's Encrypt certificates with certbot through the Cloudflare
DNS API, which also works when the Cloudflare proxy is enabled.

- Reads certificate files (`/etc/letsencrypt/live/*/cert.pem` by default)
- Checks the certificate actually served on a host and port, to catch a server that was not reloaded
- One alert per threshold (20, 14, 7, 3 and 1 days by default), a daily reminder once expired,
  and a notice when an alerted certificate is replaced
- Messages in English or French
- Python standard library only, runs in a small read-only container

## Requirements

- Docker with the Compose plugin
- Python 3 on the host (used by the installer)
- For `certwatch renew`: certbot and `python3-certbot-dns-cloudflare`

## Install

```sh
git clone https://github.com/TysonZk/ssl-certificate-expiry-monitor.git /opt/cert-watch
sudo sh /opt/cert-watch/scripts/install.sh
sudo certwatch config
sudo certwatch test
```

The installer creates `.env` from `.env.example`, links `certwatch` into `/usr/local/bin`,
builds the image and starts the container. Run it again after pulling updates: existing values
in `.env` are kept and new options are added.

## Commands

| Command | Description |
|---|---|
| `certwatch config` | Edit `.env`, validate it and apply it |
| `certwatch check` | Show the current configuration |
| `certwatch test` | Send a test message, with mentions |
| `certwatch list` | List certificates and expiry dates |
| `certwatch preview` | Show pending alerts without sending them |
| `certwatch now` | Run a check now |
| `certwatch logs` | Follow the logs |
| `certwatch update` | Rebuild and restart |
| `certwatch renew` | Renew certificates through Cloudflare |

## Configuration

All settings live in `.env`.

| Variable | Default | Description |
|---|---|---|
| `WEBHOOK_URL` | | Discord, Slack, Teams or JSON endpoint |
| `WEBHOOK_FORMAT` | `auto` | `auto`, `discord`, `slack`, `teams` or `json` |
| `MESSAGE_LANGUAGE` | `en` | `en` or `fr` |
| `DISCORD_MENTION_ROLES` | | Role IDs to mention |
| `DISCORD_MENTION_USERS` | | User IDs to mention |
| `DISCORD_MENTION_EVERYONE` | `false` | Mention `@everyone` |
| `DISCORD_MENTION_ON` | `expired,expiring,error` | Alert types that trigger mentions |
| `ALERT_DAYS` | `20,14,7,3,1` | Days before expiry when an alert is sent |
| `REPEAT_HOURS` | `24` | Reminder interval for expired or failing certificates |
| `CHECK_EVERY_HOURS` | `12` | Interval between checks |
| `CERT_DIR` | `/etc/letsencrypt` | Certificate directory on the host |
| `SERVED_HOSTS` | | Hosts to check over TLS, `name[@address][:port]` |
| `IGNORE` | | Certificate names to skip, patterns allowed |
| `SERVER_NAME` | hostname | Name shown in messages |
| `CLOUDFLARE_API_TOKEN` | | Token used by `certwatch renew` |
| `RENEW_BEFORE_DAYS` | `30` | Default renewal threshold |
| `RELOAD_COMMAND` | `nginx -t && systemctl reload nginx` | Run after a renewal |

`CLOUDFLARE_API_TOKEN`, `RENEW_BEFORE_DAYS` and `RELOAD_COMMAND` are only read on the host
and are never passed to the container.

### Discord mentions

Enable Developer Mode in Discord (User Settings > Advanced), then right-click a role or a member
and choose Copy ID. IDs can be pasted as `123…`, `<@123…>` or `<@&123…>`.

Only the configured IDs can be notified. A role is pinged only if it is mentionable or if the
webhook has permission to mention all roles.

## Renewal

`certwatch renew` uses the DNS-01 challenge with the Cloudflare API. Create a token with
**Zone > DNS > Edit** on the zones you need and set `CLOUDFLARE_API_TOKEN` in `.env`.

```sh
certwatch renew --list          # show what would be renewed
certwatch renew --dry-run       # test against the staging server
certwatch renew                 # renew expired and soon-to-expire certificates
certwatch renew example.com     # renew one certificate
certwatch renew --all           # renew everything
```

After a successful renewal it runs `RELOAD_COMMAND` and restarts cert-watch, which then sends a
renewed notice for certificates that had triggered an alert.

## License

MIT
