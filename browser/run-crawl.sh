#!/usr/bin/env bash
# Run one local browser crawl. Configure access to the development SUT separately.
set -euo pipefail

dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
env_file="${ULTRAQA_CRAWL_ENV:-$HOME/.config/ultraqa/crawl.env}"
log_file="${ULTRAQA_CRAWL_LOG:-$HOME/.local/state/ultraqa-crawl.log}"

mkdir -p "$(dirname "$log_file")"
exec 9>"$log_file.lock"
if ! flock -n 9; then
  echo "Crawl already running"
  exit 0
fi

if [[ -f "$env_file" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$env_file"
  set +a
fi

: "${APP_URL:?Set APP_URL to the development Mini App URL}"
: "${TELEGRAM_BOT_TOKEN:?Set TELEGRAM_BOT_TOKEN for the development bot}"
if [[ -z "${ULTRAQA_TOKEN:-}" && -z "${JWT_SECRET:-}" ]]; then
  echo "Set ULTRAQA_TOKEN or JWT_SECRET for the ultraQA findings API" >&2
  exit 1
fi

export ULTRAQA_URL="${ULTRAQA_URL:-http://127.0.0.1:8007}"
curl --fail --silent --show-error --max-time 5 "$ULTRAQA_URL/healthz" >/dev/null
timeout "${CRAWL_TIMEOUT:-175}" node "$dir/crawl.mjs" >>"$log_file" 2>&1
