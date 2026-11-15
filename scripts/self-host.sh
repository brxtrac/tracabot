#!/usr/bin/env bash
# TRACaBot self-host setup. No sudo, no secret echo, no graph write, no bot start.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CHECK_ONLY=false
for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=true ;;
    --help|-h)
      cat <<'EOF'
Usage: bash scripts/self-host.sh [--check]

Prerequisites:
  - authenticated GitHub access to the private OpenDKG/tracabot repository
  - Node.js >= 22.20
  - your own BotFather Telegram token and numeric admin IDs

The script installs production dependencies, creates .env from .env.example only
when .env is absent, sets .env to mode 0600, and runs an offline check. It never
starts the bot, contacts Telegram, writes the DKG graph, uses sudo, or overwrites
an existing .env.
EOF
      exit 0
      ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

command -v node >/dev/null 2>&1 || { echo "Node.js is required." >&2; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "npm is required." >&2; exit 1; }

if [ ! -e .env ]; then
  if [ ! -e .env.example ]; then
    echo ".env.example is missing; this checkout is incomplete." >&2
    exit 1
  fi
  cp .env.example .env
  echo "Created .env from .env.example. Fill in your own token and admin IDs."
fi
chmod 600 .env

if [ "$CHECK_ONLY" = false ]; then
  npm install --omit=dev
fi

set +e
node ./bin/tracabot-setup.js --check .env
status=$?
set -e
if [ "$status" -ne 0 ]; then
  echo "Setup check failed. Fix the reported local configuration before starting." >&2
  exit "$status"
fi

cat <<'EOF'

Setup check passed. Next:
  1. Set TELEGRAM_BOT_TOKEN to your own BotFather HTTP API token (not the bot numeric ID).
  2. Set TRACABOT_ADMINS to one or more numeric Telegram admin IDs.
  3. Start local-only first: TRACABOT_DKG_WRITES=false, TRACABOT_GRAPH_PROJECTION=false.
  4. Run exactly one poller: node ./bin/tracabot.js
     Do not start a second process with the same token and do not set a webhook.
  5. Enable DKG/shared features only after verifying your own node, graph, audience and write authorization.
EOF
