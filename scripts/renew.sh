#!/bin/bash
# Renew Let's Encrypt certificates with the Cloudflare DNS-01 challenge.
set -uo pipefail

PROJECT_DIR=$(dirname "$(dirname "$(readlink -f "$0")")")
ENV_FILE="${ENV_FILE:-$PROJECT_DIR/.env}"

env_get() {
    [ -f "$ENV_FILE" ] || return 0
    grep -E "^[[:space:]]*$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- \
        | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

CERT_DIR=$(env_get CERT_DIR); CERT_DIR=${CERT_DIR:-/etc/letsencrypt}
DAYS=$(env_get RENEW_BEFORE_DAYS); [[ "$DAYS" =~ ^[0-9]+$ ]] || DAYS=30
RELOAD_COMMAND=$(env_get RELOAD_COMMAND)
PROPAGATION=30
ALL=0
DRY=0
LIST=0
NAMES=()

usage() {
    cat <<EOF
Usage: certwatch renew [options] [certificate ...]

  (no name)     renew certificates expired or expiring within $DAYS days
  name ...      renew only these certificates
  --all         renew every certificate
  --days N      threshold in days (default: $DAYS)
  --dry-run     test against the Let's Encrypt staging server
  --list        show what would be renewed
  -h, --help    show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --all) ALL=1 ;;
        --days) DAYS="${2:?--days needs a number}"; shift ;;
        --dry-run) DRY=1 ;;
        --list) LIST=1 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) NAMES+=("$1") ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }

now=$(date +%s)
TODO=()
printf '%-32s %9s  %s\n' "CERTIFICATE" "LEFT" "ACTION"
for dir in "$CERT_DIR"/live/*/; do
    name=$(basename "$dir")
    cert="$dir/cert.pem"
    [ -f "$cert" ] || continue
    end=$(openssl x509 -noout -enddate -in "$cert" | cut -d= -f2)
    left=$(( ($(date -d "$end" +%s) - now) / 86400 ))

    selected=0
    if [ ${#NAMES[@]} -gt 0 ]; then
        for n in "${NAMES[@]}"; do [ "$n" = "$name" ] && selected=1; done
    elif [ $ALL -eq 1 ] || [ "$left" -lt "$DAYS" ]; then
        selected=1
    fi

    if [ "$left" -lt 0 ]; then state="expired"; else state="$left d"; fi
    if [ $selected -eq 1 ]; then
        TODO+=("$name")
        printf '%-32s %9s  %s\n' "$name" "$state" "renew"
    else
        printf '%-32s %9s  %s\n' "$name" "$state" "-"
    fi
done

for n in "${NAMES[@]}"; do
    [ -f "$CERT_DIR/live/$n/cert.pem" ] || echo "Unknown certificate: $n" >&2
done

if [ ${#TODO[@]} -eq 0 ]; then
    echo
    echo "Nothing to renew."
    exit 0
fi
[ $LIST -eq 1 ] && exit 0

if ! certbot plugins 2>/dev/null | grep -q dns-cloudflare; then
    echo "Missing certbot plugin: apt install python3-certbot-dns-cloudflare" >&2
    exit 1
fi

TOKEN=$(env_get CLOUDFLARE_API_TOKEN)
if [ -z "$TOKEN" ]; then
    echo "CLOUDFLARE_API_TOKEN is not set in $ENV_FILE" >&2
    exit 1
fi

umask 077
CREDS=$(mktemp)
trap 'rm -f "$CREDS"' EXIT
printf 'dns_cloudflare_api_token = %s\n' "$TOKEN" > "$CREDS"
unset TOKEN

echo
[ $DRY -eq 1 ] && echo "Dry run: using the staging server, no certificate is replaced."
OK=()
FAIL=()
for name in "${TODO[@]}"; do
    domains=$(openssl x509 -noout -ext subjectAltName -in "$CERT_DIR/live/$name/cert.pem" 2>/dev/null \
              | grep -o 'DNS:[^,]*' | cut -c5- | tr -d ' ')
    [ -n "$domains" ] || domains="$name"

    args=(certonly --non-interactive --config-dir "$CERT_DIR"
          --dns-cloudflare --dns-cloudflare-credentials "$CREDS"
          --dns-cloudflare-propagation-seconds "$PROPAGATION"
          --cert-name "$name" --force-renewal)
    for d in $domains; do args+=(-d "$d"); done
    [ $DRY -eq 1 ] && args+=(--dry-run)

    echo "$name ($(echo $domains | tr ' ' ','))"
    if out=$(certbot "${args[@]}" 2>&1); then
        OK+=("$name")
        echo "  ok"
    else
        FAIL+=("$name")
        echo "  failed:"
        echo "$out" | grep -Ei 'error|detail|problem|token|zone' | sed 's/^/    /' | head -8
    fi
done

if [ $DRY -eq 0 ] && [ ${#OK[@]} -gt 0 ]; then
    echo
    if [ -n "$RELOAD_COMMAND" ]; then
        if sh -c "$RELOAD_COMMAND"; then
            echo "Reload command succeeded."
        else
            echo "Reload command failed: $RELOAD_COMMAND" >&2
        fi
    fi
    if command -v docker >/dev/null && [ -n "$(docker compose -f "$PROJECT_DIR/docker-compose.yml" ps -q 2>/dev/null)" ]; then
        docker compose -f "$PROJECT_DIR/docker-compose.yml" restart >/dev/null 2>&1 \
            && echo "cert-watch restarted."
    fi
fi

echo
echo "Renewed: ${#OK[@]}  Failed: ${#FAIL[@]}"
if [ ${#FAIL[@]} -gt 0 ]; then
    echo "Failed: ${FAIL[*]}"
    echo "Details: /var/log/letsencrypt/letsencrypt.log"
    exit 1
fi
