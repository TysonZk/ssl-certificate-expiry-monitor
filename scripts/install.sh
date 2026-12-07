#!/bin/sh
set -eu

DIR=$(cd "$(dirname "$0")/.." && pwd)
cd "$DIR"

[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
command -v docker >/dev/null || { echo "Docker is required." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Compose plugin is required." >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required." >&2; exit 1; }

umask 077
python3 scripts/env-sync.py .env.example .env > .env.new
if [ -f .env ] && cmp -s .env .env.new; then
    rm .env.new
else
    [ -f .env ] && cp -p .env .env.bak
    mv .env.new .env
    echo ".env updated"
fi
chmod 600 .env
umask 022

chmod 755 certwatch scripts/*.sh scripts/*.py
ln -sf "$DIR/certwatch" /usr/local/bin/certwatch

docker compose build -q
docker compose up -d

echo
./certwatch check || true
echo
echo "Next: certwatch config, then certwatch test"
