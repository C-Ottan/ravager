#!/usr/bin/env bash
#
# RAVAGER installer for a fresh Debian/Ubuntu VPS.
#
#   curl -fsSL https://raw.githubusercontent.com/<you>/ravager/main/install.sh | sudo bash
#   or, from a clone:  sudo ./install.sh
#
# It installs the runtime dependencies, creates the service account, lays the
# tree out under /opt/ravager, runs the first-run wizard, issues a certificate
# for every phish host, writes the systemd unit, and starts the server.
#
# Re-running it is safe: the wizard is skipped once settings.json exists unless
# you pass --force.

set -euo pipefail

SERVICE=ravager
PREFIX=/opt/ravager
BIN=/usr/local/bin/ravager
LOG_DIR=/var/log/ravager
CERT_DIR=/etc/letsencrypt/live
DASH_ADDR=":8443"
FORCE=0
MODE=""

for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --local) MODE="local" ;;
    --vps|--production) MODE="vps" ;;
    -h|--help)
      sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "install.sh must run as root. Try: sudo ./install.sh" >&2
  exit 1
fi

# ── terminal styling ────────────────────────────────────────
# Colour and animation only when stdout is a real terminal; piped output and
# CI logs stay plain text.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ -z "${RAVAGER_PLAIN:-}" ]; then
  TTY=1
else
  TTY=0
fi

C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'
C_RED=$'\033[38;5;196m'; C_BLOOD=$'\033[38;5;160m'
C_GREEN=$'\033[38;5;46m'; C_YELLOW=$'\033[38;5;220m'
C_CYAN=$'\033[38;5;51m'; C_GRAY=$'\033[38;5;245m'; C_WHITE=$'\033[38;5;255m'

# The panther, rendered in 256-colour half blocks from dashboard/ui/ravager.png.
RAVAGER_ART='\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[48;5;52m▀▀▀▀\033[48;5;88m▀▀▀\033[48;5;52m▀▀\033[48;5;16m▀\033[48;5;52m▀\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[38;5;52m\033[48;5;52m▀▀\033[38;5;88m▀\033[48;5;88m▀\033[48;5;52m▀\033[48;5;88m▀▀\033[48;5;52m▀▀\033[48;5;88m▀\033[38;5;52m▀\033[48;5;16m▀\033[38;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀▀\033[48;5;52m▀\033[48;5;88m▀\033[48;5;52m▀\033[48;5;16m▀▀▀▀▀▀▀▀▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;52m▀▀▀\033[38;5;88m▀\033[38;5;124m▀\033[38;5;52m\033[48;5;88m▀▀▀\033[38;5;88m▀▀\033[38;5;16m\033[48;5;52m▀▀▀\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀\033[38;5;52m\033[48;5;52m▀\033[38;5;88m\033[48;5;124m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;16m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀\033[48;5;88m▀\033[48;5;16m▀▀▀▀▀\033[38;5;88m\033[48;5;88m▀\033[48;5;52m▀\033[38;5;52m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;52m▀▀▀\033[38;5;88m▀\033[38;5;160m\033[48;5;124m▀\033[38;5;88m\033[48;5;88m▀▀\033[38;5;160m▀\033[38;5;52m\033[48;5;52m▀▀▀\033[48;5;16m▀\033[38;5;16m▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀\033[38;5;52m\033[48;5;52m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;52m\033[48;5;124m▀\033[48;5;16m▀\033[38;5;124m▀\033[38;5;16m\033[48;5;52m▀▀\033[38;5;52m▀\033[38;5;88m\033[48;5;16m▀\033[38;5;124m\033[48;5;52m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;16m\033[48;5;16m▀\033[48;5;88m▀\033[38;5;88m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;16m▀\033[38;5;16m\033[48;5;52m▀▀▀\033[48;5;88m▀\033[38;5;88m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;88m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀\033[38;5;52m\033[48;5;88m▀▀\033[38;5;88m\033[48;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀▀\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀\033[48;5;88m▀\033[38;5;16m\033[48;5;16m▀▀\033[48;5;88m▀\033[38;5;52m▀\033[48;5;52m▀\033[38;5;124m▀▀\033[38;5;88m▀\033[38;5;16m\033[48;5;16m▀\033[48;5;52m▀▀\033[48;5;16m▀▀\033[38;5;52m\033[48;5;52m▀\033[38;5;124m\033[48;5;88m▀▀\033[38;5;88m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m\033[48;5;88m▀\033[48;5;52m▀\033[48;5;16m▀▀▀▀▀▀\033[48;5;88m▀▀\033[48;5;16m▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀\033[38;5;52m▀\033[38;5;124m\033[48;5;52m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;88m▀\033[38;5;16m\033[48;5;16m▀▀\033[38;5;88m\033[48;5;52m▀\033[48;5;124m▀\033[48;5;88m▀\033[48;5;52m▀\033[38;5;124m\033[48;5;124m▀\033[48;5;88m▀\033[38;5;16m\033[48;5;16m▀▀\033[48;5;52m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;124m▀\033[48;5;160m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;88m▀▀\033[38;5;52m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;88m▀▀\033[38;5;16m\033[48;5;16m▀▀\033[48;5;88m▀\033[38;5;88m\033[48;5;124m▀\033[48;5;52m▀\033[48;5;88m▀\033[48;5;16m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;124m▀\033[38;5;16m\033[48;5;88m▀\033[48;5;16m▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀▀▀\033[38;5;88m\033[48;5;52m▀\033[38;5;52m▀\033[38;5;16m\033[48;5;16m▀▀\033[38;5;88m\033[48;5;52m▀\033[48;5;88m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀▀\033[38;5;52m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;124m\033[48;5;88m▀▀\033[38;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;88m▀\033[38;5;88m\033[48;5;124m▀\033[48;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m▀\033[38;5;52m\033[48;5;124m▀▀\033[38;5;16m\033[48;5;52m▀\033[38;5;52m▀▀\033[38;5;16m▀\033[48;5;16m▀▀\033[38;5;52m▀\033[38;5;16m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;16m\033[48;5;88m▀\033[48;5;16m▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀\033[38;5;88m\033[48;5;52m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;16m\033[48;5;52m▀\033[48;5;16m▀▀\033[48;5;52m▀\033[38;5;52m▀▀\033[38;5;16m\033[48;5;16m▀\033[48;5;52m▀▀\033[38;5;52m▀\033[38;5;16m▀\033[48;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m\033[48;5;88m▀\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀▀\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀▀\033[38;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;52m\033[48;5;16m▀▀\033[38;5;16m\033[48;5;52m▀\033[48;5;16m▀▀\033[48;5;52m▀\033[38;5;88m\033[48;5;124m▀\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀\033[48;5;52m▀\033[48;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;16m▀\033[48;5;52m▀\033[38;5;16m▀\033[48;5;16m▀▀\033[38;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;16m▀\033[38;5;16m▀▀\033[38;5;52m\033[48;5;88m▀\033[38;5;16m\033[48;5;16m▀\033[48;5;52m▀\033[38;5;52m▀\033[48;5;88m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;124m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;88m▀▀\033[38;5;52m\033[48;5;88m▀\033[48;5;16m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;52m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;52m▀\033[38;5;88m▀\033[38;5;52m▀\033[38;5;16m▀\033[48;5;52m▀\033[38;5;52m▀\033[48;5;16m▀▀\033[38;5;16m▀\033[38;5;52m\033[48;5;88m▀\033[48;5;124m▀\033[48;5;16m▀\033[38;5;16m▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;16m▀\033[38;5;16m▀\033[48;5;52m▀\033[38;5;52m▀\033[48;5;16m▀\033[38;5;16m▀▀▀▀▀▀\033[48;5;88m▀\033[38;5;52m\033[48;5;124m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m▀\033[38;5;52m▀\033[38;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;88m▀\033[48;5;16m▀\033[38;5;52m▀\033[38;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;16m▀\033[38;5;16m▀▀\033[38;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m▀\033[38;5;52m▀▀\033[38;5;88m\033[48;5;16m▀\033[38;5;52m▀\033[38;5;16m▀▀▀▀\033[38;5;52m▀\033[38;5;16m▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀\033[38;5;88m\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;52m▀\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;16m▀\033[38;5;16m\033[48;5;88m▀\033[38;5;52m▀\033[48;5;16m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;16m▀▀▀\033[48;5;52m▀▀\033[38;5;16m\033[48;5;88m▀\033[48;5;52m▀\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;88m▀\033[38;5;16m\033[48;5;16m▀▀▀▀\033[48;5;52m▀\033[48;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;88m\033[48;5;88m▀▀\033[38;5;52m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀\033[48;5;52m▀\033[48;5;16m▀▀\033[38;5;52m▀▀\033[38;5;16m▀\033[38;5;52m▀\033[38;5;16m▀\033[48;5;52m▀\033[38;5;52m\033[48;5;124m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;52m▀\033[38;5;16m\033[48;5;52m▀\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀\033[38;5;52m▀\033[48;5;52m▀\033[38;5;16m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;88m▀\033[48;5;52m▀▀\033[48;5;16m▀▀\033[38;5;16m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;16m▀\033[48;5;52m▀\033[38;5;124m\033[48;5;88m▀\033[38;5;88m▀\033[38;5;52m▀\033[48;5;52m▀\033[48;5;16m▀\033[38;5;16m▀\033[48;5;52m▀▀\033[38;5;52m\033[48;5;16m▀▀\033[38;5;16m▀\033[48;5;52m▀\033[38;5;52m▀\033[38;5;124m▀\033[48;5;88m▀\033[38;5;88m▀▀\033[38;5;16m▀\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀\033[38;5;52m▀▀▀\033[48;5;52m▀\033[48;5;16m▀▀▀\033[48;5;88m▀\033[38;5;124m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;88m▀\033[38;5;124m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m\033[48;5;52m▀▀\033[38;5;52m▀\033[48;5;16m▀▀▀▀\033[48;5;52m▀\033[38;5;16m▀▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m▀\033[38;5;52m\033[48;5;52m▀▀\033[38;5;88m\033[48;5;16m▀\033[38;5;124m\033[48;5;52m▀\033[38;5;52m▀\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;16m▀\033[38;5;52m▀\033[38;5;16m▀\033[48;5;52m▀▀\033[38;5;88m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m▀▀▀▀▀▀▀▀\033[38;5;52m\033[48;5;52m▀▀\033[38;5;16m\033[48;5;16m▀▀\033[48;5;52m▀\033[38;5;52m▀\033[48;5;16m▀\033[38;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀▀\033[48;5;52m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m▀\033[38;5;16m\033[48;5;52m▀▀\033[38;5;52m▀\033[48;5;16m▀\033[38;5;16m▀▀▀▀▀▀▀▀▀▀\033[38;5;52m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;52m▀\033[38;5;16m▀\033[48;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[48;5;88m▀\033[38;5;16m▀▀▀\033[48;5;52m▀\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀\033[38;5;52m\033[48;5;124m▀\033[48;5;88m▀▀\033[38;5;16m▀▀▀\033[48;5;52m▀\033[38;5;88m▀\033[48;5;88m▀▀▀▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m▀\033[48;5;88m▀▀\033[48;5;52m▀▀▀▀▀\033[48;5;88m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀\033[48;5;52m▀\033[48;5;88m▀▀\033[38;5;88m\033[48;5;52m▀\033[38;5;52m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;88m\033[48;5;52m▀\033[48;5;88m▀\033[38;5;124m\033[48;5;52m▀▀\033[48;5;88m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;16m▀\033[48;5;88m▀▀▀▀▀▀\033[48;5;52m▀\033[48;5;88m▀\033[48;5;52m▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀\033[38;5;52m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;124m\033[48;5;88m▀\033[48;5;124m▀\033[48;5;52m▀▀\033[48;5;124m▀\033[38;5;88m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;52m\033[48;5;52m▀\033[38;5;124m\033[48;5;124m▀\033[48;5;160m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;16m\033[48;5;16m▀\033[48;5;88m▀\033[38;5;124m\033[48;5;124m▀\033[48;5;52m▀\033[38;5;16m▀\033[38;5;88m\033[48;5;124m▀\033[38;5;124m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;124m\033[48;5;124m▀▀\033[48;5;88m▀▀\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀\033[48;5;88m▀\033[38;5;124m\033[48;5;124m▀\033[48;5;88m▀▀▀\033[38;5;52m\033[48;5;16m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;124m\033[48;5;124m▀\033[48;5;52m▀▀\033[48;5;124m▀\033[38;5;52m▀\033[48;5;52m▀\033[38;5;88m▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀\033[48;5;52m▀\033[38;5;52m▀\033[48;5;124m▀\033[38;5;124m▀\033[38;5;88m▀\033[38;5;52m▀\033[38;5;88m▀\033[38;5;124m\033[48;5;88m▀\033[38;5;88m\033[48;5;16m▀\033[38;5;16m\033[48;5;88m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;88m\033[48;5;88m▀▀\033[38;5;124m\033[48;5;124m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;124m\033[48;5;52m▀\033[48;5;124m▀\033[38;5;52m▀\033[38;5;124m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;16m\033[48;5;88m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;88m\033[48;5;88m▀\033[48;5;124m▀▀\033[38;5;52m\033[48;5;52m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;88m\033[48;5;88m▀\033[48;5;160m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;124m▀\033[38;5;124m▀\033[48;5;88m▀\033[48;5;52m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m\033[48;5;52m▀\033[38;5;124m\033[48;5;124m▀▀\033[38;5;52m▀\033[48;5;160m▀\033[38;5;124m\033[48;5;88m▀\033[48;5;52m▀\033[38;5;52m\033[48;5;88m▀\033[48;5;16m▀\033[0m
\033[38;5;16m\033[48;5;16m▀\033[48;5;52m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;124m▀\033[38;5;160m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;124m\033[48;5;52m▀\033[48;5;124m▀\033[38;5;16m\033[48;5;88m▀\033[38;5;52m▀\033[38;5;160m▀\033[38;5;88m\033[48;5;16m▀▀▀\033[38;5;124m\033[48;5;52m▀\033[48;5;124m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;124m\033[48;5;52m▀\033[38;5;160m\033[48;5;88m▀\033[38;5;88m\033[48;5;16m▀\033[38;5;52m\033[48;5;124m▀\033[38;5;160m\033[48;5;88m▀\033[38;5;88m\033[48;5;16m▀\033[48;5;52m▀\033[38;5;124m\033[48;5;16m▀\033[48;5;88m▀\033[38;5;88m▀\033[48;5;52m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;88m▀\033[38;5;124m▀\033[48;5;88m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;160m\033[48;5;124m▀\033[38;5;124m▀\033[38;5;88m▀▀\033[38;5;52m\033[48;5;52m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;124m\033[48;5;124m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m▀\033[38;5;124m\033[48;5;52m▀\033[48;5;124m▀\033[38;5;52m▀\033[48;5;52m▀\033[38;5;16m▀\033[0m
\033[38;5;16m\033[48;5;16m▀\033[38;5;52m\033[48;5;52m▀▀\033[48;5;88m▀\033[48;5;52m▀\033[48;5;16m▀\033[48;5;52m▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[38;5;88m\033[48;5;124m▀\033[38;5;52m\033[48;5;16m▀\033[38;5;16m\033[48;5;124m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;88m\033[48;5;52m▀\033[38;5;16m\033[48;5;88m▀\033[38;5;52m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;52m\033[48;5;52m▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[48;5;16m▀\033[48;5;52m▀\033[38;5;88m\033[48;5;88m▀\033[38;5;52m\033[48;5;52m▀▀\033[0m
\033[38;5;52m\033[48;5;16m▀\033[38;5;88m▀\033[38;5;52m▀\033[38;5;16m▀▀▀▀▀\033[38;5;52m▀▀▀▀▀▀▀▀▀▀\033[38;5;16m\033[48;5;52m▀\033[38;5;88m▀\033[38;5;16m\033[48;5;16m▀\033[38;5;88m\033[48;5;124m▀\033[48;5;16m▀\033[38;5;52m\033[48;5;124m▀\033[38;5;88m\033[48;5;16m▀\033[38;5;52m\033[48;5;88m▀\033[38;5;124m\033[48;5;16m▀\033[38;5;16m▀\033[38;5;52m▀▀▀▀▀▀▀▀▀▀▀▀\033[38;5;16m▀▀▀▀▀▀\033[38;5;52m▀\033[38;5;88m▀\033[0m
\033[38;5;16m\033[48;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[38;5;52m\033[48;5;52m▀\033[48;5;16m▀\033[48;5;52m▀\033[48;5;16m▀▀▀\033[38;5;16m▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀\033[0m'

banner() {
  [ "$TTY" -eq 1 ] || return 0
  printf '\n'
  printf '%b\n' "$RAVAGER_ART"
  printf '  %sadversary-in-the-middle framework%s   %sv3.2.0%s\n\n' "$C_GRAY" "$C_RESET" "$C_GRAY" "$C_RESET"
}

banner

# Ask what kind of box this is. Localhost/lab uses the .test.local domain with a
# locally trusted certificate; VPS is the production path with a public domain
# and Let's Encrypt.
if [ -z "$MODE" ]; then
  if [ -t 0 ]; then
    printf '\n  Where is RAVAGER running?\n'
    printf '    [1] localhost / lab  (test.local, self-signed cert)\n'
    printf '    [2] VPS / production (public domain, Let'"'"'s Encrypt)\n'
    printf '  Choice [1/2]: '
    read -r MODE_ANS || true
    case "$MODE_ANS" in
      1|local|localhost|lab) MODE="local" ;;
      *) MODE="vps" ;;
    esac
  else
    MODE="vps"
  fi
fi
if [ "$MODE" = "local" ]; then
  LOCAL_DOMAIN="test.local"
fi

TOTAL_STEPS=10
STEP=0

if [ "$TTY" -eq 1 ]; then
  step() {
    STEP=$((STEP + 1))
    local width=26 filled i bar=""
    filled=$((width * STEP / TOTAL_STEPS))
    [ "$filled" -gt "$width" ] && filled=$width
    for ((i = 0; i < filled; i++)); do bar="${bar}█"; done
    for ((i = filled; i < width; i++)); do bar="${bar}░"; done
    printf '\n  %s%s%s  %s%d/%d%s  %s%s%s\n' \
      "$C_RED" "$bar" "$C_RESET" "$C_GRAY" "$STEP" "$TOTAL_STEPS" "$C_RESET" "$C_WHITE" "$*" "$C_RESET"
  }
  say()  { printf '\n%s==>%s %s%s%s\n' "$C_BLOOD$C_BOLD" "$C_RESET" "$C_BOLD" "$*" "$C_RESET"; }
  info() { printf '    %s%s%s\n' "$C_GRAY" "$*" "$C_RESET"; }
  ok()   { printf '    %s✓%s %s%s%s\n' "$C_GREEN" "$C_RESET" "$C_GRAY" "$*" "$C_RESET"; }
  warn() { printf '    %s!%s %s%s%s\n' "$C_YELLOW" "$C_RESET" "$C_YELLOW" "$*" "$C_RESET"; }
  die()  { printf '    %sx%s %s%s%s\n' "$C_RED" "$C_RESET" "$C_RED" "$*" "$C_RESET" >&2; exit 1; }
  spin() {
    # spin <label> <cmd...> — runs cmd behind a spinner, returns its exit code.
    local label="$1"; shift
    local frames='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏' i=0 rc=0
    "$@" >/dev/null 2>&1 &
    local pid=$!
    while kill -0 "$pid" 2>/dev/null; do
      local f="${frames:$((i % ${#frames})):1}"
      printf '\r    %s%s%s %s%s%s' "$C_CYAN" "$f" "$C_RESET" "$C_GRAY" "$label" "$C_RESET"
      i=$((i + 1))
      sleep 0.08
    done
    wait "$pid" || rc=$?
    printf '\r\033[2K'
    return "$rc"
  }
else
  step() { STEP=$((STEP + 1)); printf '\n==> [%d/%d] %s\n' "$STEP" "$TOTAL_STEPS" "$*"; }
  say()  { printf '\n==> %s\n' "$*"; }
  info() { printf '    %s\n' "$*"; }
  ok()   { printf '    ok  %s\n' "$*"; }
  warn() { printf '    ! %s\n' "$*"; }
  die()  { printf '    x %s\n' "$*" >&2; exit 1; }
  spin() { local label="$1"; shift; printf '    %s\n' "$label"; "$@" >/dev/null 2>&1; }
fi

have() { command -v "$1" >/dev/null 2>&1; }

# add_hosts_block <host...> — rewrite the RAVAGER block in /etc/hosts so the
# localhost mode resolves the phish hosts to loopback. Idempotent.
add_hosts_block() {
  local hosts=/etc/hosts tmp
  tmp=$(mktemp)
  grep -v -e '# RAVAGER START' -e '# RAVAGER END' -e '^127\.0\.0\.1  .*\.test\.local$' "$hosts" > "$tmp" 2>/dev/null || true
  {
    printf '# RAVAGER START\n'
    local h
    for h in "$@"; do printf '127.0.0.1  %s\n' "$h"; done
    printf '# RAVAGER END\n'
  } >> "$tmp"
  cat "$tmp" > "$hosts"
  rm -f "$tmp"
}

# stop_port <port> — stop whatever already listens on the port so the service
# can bind. Uses fuser, then ss, then lsof; silent if none is available.
stop_port() {
  local port="$1" pids=""
  if have fuser; then
    pids=$(fuser "${port}/tcp" 2>/dev/null | tr -s ' ' '\n' | grep -E '^[0-9]+$' || true)
  fi
  if [ -z "$pids" ] && have ss; then
    pids=$(ss -ltnpH "sport = :$port" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u || true)
  fi
  if [ -z "$pids" ] && have lsof; then
    pids=$(lsof -ti "tcp:$port" -sTCP:LISTEN 2>/dev/null || true)
  fi
  [ -n "$pids" ] || return 0
  local pid
  for pid in $pids; do
    [ "$pid" = "$$" ] && continue
    local name
    name=$(ps -p "$pid" -o comm= 2>/dev/null || echo "pid $pid")
    kill -9 "$pid" 2>/dev/null || true
    ok "stopped $name (pid $pid) on port $port"
  done
  sleep 0.5
}

# ── 1. base packages ─────────────────────────────────────────
step "Installing system packages"
export DEBIAN_FRONTEND=noninteractive

if have apt-get; then
  spin "apt-get update" apt-get update -qq
  spin "installing packages" apt-get install -y -qq \
    ca-certificates curl openssl tar gzip git \
    psmisc iproute2 lsof \
    certbot ufw
elif have dnf || have yum; then
  PM=$(have dnf && echo dnf || echo yum)
  spin "installing packages" $PM install -y -q \
    ca-certificates curl openssl tar gzip git \
    psmisc iproute lsof \
    certbot firewalld
  systemctl enable --now firewalld >/dev/null 2>&1 || true
else
  die "unsupported distribution: neither apt-get nor dnf found"
fi
ok "packages ready"

# ── 2. service account ──────────────────────────────────────
step "Creating the service account"
if ! id "$SERVICE" >/dev/null 2>&1; then
  useradd --system --home "$PREFIX" --shell /usr/sbin/nologin "$SERVICE"
  ok "user $SERVICE created"
else
  ok "user $SERVICE already exists"
fi

# ── 3. layout ───────────────────────────────────────────────
step "Laying out $PREFIX"
install -d -o "$SERVICE" -g "$SERVICE" -m 0755 "$PREFIX"
install -d -o "$SERVICE" -g "$SERVICE" -m 0755 "$PREFIX/data"
install -d -o "$SERVICE" -g "$SERVICE" -m 0755 "$PREFIX/phishlets"
install -d -o "$SERVICE" -g "$SERVICE" -m 0750 "$LOG_DIR"

SRC_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ok "source tree: $SRC_DIR"

as_service() {
  if have runuser; then
    runuser -u "$SERVICE" -- "$@"
  else
    su -s /bin/sh -c "$*" "$SERVICE"
  fi
}

# ── 4. binary ───────────────────────────────────────────────
step "Installing the ravager binary"
if [ -f "$SRC_DIR/ravager" ]; then
  install -m 0755 "$SRC_DIR/ravager" "$BIN"
elif [ -f "$SRC_DIR/ravager-linux-amd64" ] && [ "$(uname -m)" != "aarch64" ]; then
  install -m 0755 "$SRC_DIR/ravager-linux-amd64" "$BIN"
elif [ -f "$SRC_DIR/ravager-linux-arm64" ] && [ "$(uname -m)" = "aarch64" ]; then
  install -m 0755 "$SRC_DIR/ravager-linux-arm64" "$BIN"
elif [ -f "$SRC_DIR/ravager-linux-amd64" ]; then
  install -m 0755 "$SRC_DIR/ravager-linux-amd64" "$BIN"
else
  # No prebuilt binary in the tree: make sure Go is present, then build.
  if ! have go; then
    info "no prebuilt binary and no Go toolchain - installing Go"
    if have apt-get; then
      spin "installing golang-go" apt-get install -y -qq golang-go
    elif have dnf || have yum; then
      PM=$(have dnf && echo dnf || echo yum)
      spin "installing golang" $PM install -y -q golang
    fi
  fi
  if ! have go; then
    die "no ravager binary found and Go could not be installed. Build one with: GOOS=linux GOARCH=amd64 go build -o ravager ."
  fi
  spin "building ravager from source" \
    sh -c "cd '$SRC_DIR' && CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o '$BIN' ."
  chmod 0755 "$BIN"
fi
ok "installed $BIN"

# ── 5. phishlets + settings ─────────────────────────────────
step "Installing phishlets"
if [ -d "$SRC_DIR/phishlets" ]; then
  for f in "$SRC_DIR"/phishlets/*.json; do
    [ -e "$f" ] || continue
    if [ -e "$PREFIX/phishlets/$(basename "$f")" ] && [ "$FORCE" -eq 0 ]; then
      ok "kept existing $(basename "$f")"
    else
      install -o "$SERVICE" -g "$SERVICE" -m 0644 "$f" "$PREFIX/phishlets/"
      ok "installed $(basename "$f")"
    fi
  done
fi

if [ ! -f "$PREFIX/settings.json" ]; then
  if [ -f "$SRC_DIR/settings.example.json" ]; then
    install -o "$SERVICE" -g "$SERVICE" -m 0600 "$SRC_DIR/settings.example.json" "$PREFIX/settings.json"
  else
    install -o "$SERVICE" -g "$SERVICE" -m 0600 /dev/null "$PREFIX/settings.json"
    printf '{}\n' > "$PREFIX/settings.json"
  fi
  ok "settings.json created"
else
  ok "settings.json kept"
fi

# ── 6. first run ────────────────────────────────────────────
step "First-run setup"
CRED_FILE="$PREFIX/data/.creds"
rm -f "$CRED_FILE" 2>/dev/null || true
if [ -f "$PREFIX/settings.json" ] && grep -q '"setup_complete": *true' "$PREFIX/settings.json" && [ "$FORCE" -eq 0 ]; then
  info "already configured - minting a fresh dashboard password"
  ( cd "$PREFIX" && as_service env HOME="$PREFIX" "$BIN" -reset-pass -cred-file "$CRED_FILE" ) >/dev/null 2>&1 || true
else
  if [ ! -t 0 ]; then
    die "the wizard needs a terminal. Run install.sh interactively, not piped."
  fi
  FIRST_PHISHLET=$(ls "$PREFIX"/phishlets/*.json 2>/dev/null | head -1 || true)
  [ -n "$FIRST_PHISHLET" ] || die "no phishlets found in $PREFIX/phishlets"
  # The wizard prints the dashboard URL before the certificate exists, so tell
  # it the address the service will actually serve on.
  ( cd "$PREFIX" && as_service env HOME="$PREFIX" "$BIN" -setup \
      -phishlet "$FIRST_PHISHLET" -dash-addr "$DASH_ADDR" -dash-url "https://<domain>$DASH_ADDR" \
      -setup-mode "$MODE" -cred-file "$CRED_FILE" )
fi

ADMIN_USER=""
ADMIN_PASS=""
if [ -f "$CRED_FILE" ]; then
  ADMIN_USER=$(sed -n 's/^user=//p' "$CRED_FILE" | head -1)
  ADMIN_PASS=$(sed -n 's/^pass=//p' "$CRED_FILE" | head -1)
  rm -f "$CRED_FILE" 2>/dev/null || true
fi
if [ -z "$ADMIN_USER" ] && [ -f "$PREFIX/settings.json" ]; then
  ADMIN_USER=$(sed -n 's/.*"admin_user": *"\([^"]*\)".*/\1/p' "$PREFIX/settings.json" | head -1)
fi
[ -n "$ADMIN_USER" ] || ADMIN_USER="(see settings.json)"

# ── 7. domain and host list ─────────────────────────────────
DOMAIN=$(sed -n 's/.*"domain": *"\([^"]*\)".*/\1/p' "$PREFIX/data/campaigns.json" 2>/dev/null | head -1 || true)
if [ "$MODE" = "local" ] && [ -z "$DOMAIN" ]; then
  DOMAIN="test.local"
fi
[ -n "$DOMAIN" ] || die "no campaign domain found in $PREFIX/data/campaigns.json"

PHISHLET=$(ls "$PREFIX"/phishlets/*.json 2>/dev/null | head -1)
SUBS=""
if [ -n "$PHISHLET" ]; then
  SUBS=$(grep -o '"phish_sub": *"[^"]*"' "$PHISHLET" | sed 's/.*"\([^"]*\)"$/\1/' | tr -d '\r' | grep -v '^$' | sort -u || true)
fi

HOSTS="-d $DOMAIN"
COUNT=0
for s in $SUBS; do
  # Keep the certificate request under certbot's 100-name limit.
  COUNT=$((COUNT + 1))
  [ "$COUNT" -gt 90 ] && break
  HOSTS="$HOSTS -d $s.$DOMAIN"
done
step "Phishing domain: $DOMAIN"
ok "certificate will cover: $DOMAIN plus $(echo "$SUBS" | wc -w) subdomain(s)"

# Localhost mode: point the phish hosts at loopback in /etc/hosts.
if [ "$MODE" = "local" ]; then
  HOST_LIST="$DOMAIN"
  for s in $SUBS; do HOST_LIST="$HOST_LIST $s.$DOMAIN"; done
  # shellcheck disable=SC2086
  add_hosts_block $HOST_LIST
  ok "hosts file updated ($(echo $HOST_LIST | wc -w) names -> 127.0.0.1)"
fi

# ── 8. certificate ──────────────────────────────────────────
step "Requesting a TLS certificate"
TLS_OK=0

if [ "$MODE" = "local" ]; then
  # Localhost/lab: a locally trusted certificate, not Let's Encrypt.
  CERT="$PREFIX/certs/fullchain.pem"
  KEY="$PREFIX/certs/privkey.pem"
  install -d -o "$SERVICE" -g "$SERVICE" -m 0755 "$PREFIX/certs"
  if [ -f "$CERT" ] && [ -f "$KEY" ] && [ "$FORCE" -eq 0 ]; then
    ok "reusing $CERT"
    TLS_OK=1
  elif have mkcert; then
    spin "issuing a locally trusted certificate" \
      mkcert -cert-file "$CERT" -key-file "$KEY" "$DOMAIN" "*.$DOMAIN"
    chown "$SERVICE:$SERVICE" "$CERT" "$KEY" 2>/dev/null || true
    TLS_OK=1
    ok "mkcert pair written to $CERT"
  else
    spin "issuing a self-signed certificate" \
      openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
        -keyout "$KEY" -out "$CERT" -subj "/CN=$DOMAIN" \
        -addext "subjectAltName=DNS:$DOMAIN,DNS:*.$DOMAIN"
    chown "$SERVICE:$SERVICE" "$CERT" "$KEY" 2>/dev/null || true
    TLS_OK=1
    ok "self-signed pair written to $CERT"
  fi
else
  CERT="$CERT_DIR/$DOMAIN/fullchain.pem"
  KEY="$CERT_DIR/$DOMAIN/privkey.pem"
  if [ -f "$CERT" ] && [ -f "$KEY" ] && [ "$FORCE" -eq 0 ]; then
    ok "reusing $CERT"
    TLS_OK=1
  else
  EMAIL=${RAVAGER_EMAIL:-}
  if [ -z "$EMAIL" ]; then
    read -r -p "    email for Let's Encrypt expiry notices: " EMAIL
  fi
  if [ -n "$EMAIL" ]; then
    say "Ports 80/443 must be free and DNS must already point here"
    # shellcheck disable=SC2086
    if certbot certonly --standalone --agree-tos --no-eff-email \
        -m "$EMAIL" --non-interactive $HOSTS -q; then
      TLS_OK=1
      ok "issued $CERT"
    else
      warn "certificate issuance failed"
      warn "fix DNS for the names above, then run:"
      warn "  certbot certonly --standalone $HOSTS"
      warn "until then the proxy runs HTTP-only and secure cookies will not capture"
    fi
  else
    warn "no email given, skipping Let's Encrypt"
  fi
  fi
fi

# ── 9. firewall ─────────────────────────────────────────────
step "Opening the firewall"
if have ufw; then
  ufw allow 80/tcp  >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
  ufw allow 8443/tcp >/dev/null 2>&1 || true
  ufw --force enable >/dev/null 2>&1 || true
  ok "ufw: 80, 443, 8443 open"
elif have firewall-cmd; then
  firewall-cmd --permanent --add-service=http  >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-service=https >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-port=8443/tcp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
  ok "firewalld: 80, 443, 8443 open"
fi

# ── 10. systemd unit ────────────────────────────────────────
step "Writing the systemd unit"
DASH_TLS=""
if [ "$TLS_OK" -eq 1 ]; then
  DASH_TLS="-dash-cert $CERT -dash-key $KEY"
fi

if [ "$TLS_OK" -eq 1 ]; then
  EXEC_ARGS="-proxy-addr :443 -dash-addr $DASH_ADDR -cert $CERT -key $KEY $DASH_TLS -http-redirect=true -log-file $LOG_DIR/ravager.log"
else
  EXEC_ARGS="-proxy-addr :443 -dash-addr $DASH_ADDR -http-redirect=false -log-file $LOG_DIR/ravager.log"
fi

cat > "/etc/systemd/system/$SERVICE.service" <<UNIT
[Unit]
Description=RAVAGER
Documentation=https://github.com/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE
Group=$SERVICE
WorkingDirectory=$PREFIX
ExecStart=$BIN $EXEC_ARGS
Restart=always
RestartSec=3
TimeoutStopSec=25
KillSignal=SIGTERM
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$PREFIX $LOG_DIR
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT

# certbot renews on its own timer; the service has to pick the new certificate up.
if [ "$TLS_OK" -eq 1 ]; then
  install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
  cat > /etc/letsencrypt/renewal-hooks/deploy/ravager-restart.sh <<HOOK
#!/bin/sh
systemctl restart $SERVICE
HOOK
  chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/ravager-restart.sh
  ok "renewal hook installed"
fi

systemctl daemon-reload
systemctl enable "$SERVICE" >/dev/null 2>&1 || true

# Stop anything already holding the proxy or dashboard port so the service can
# bind on the first try instead of failing with "address already in use".
stop_port 443
stop_port 8443

systemctl restart "$SERVICE"
sleep 2

if systemctl is-active --quiet "$SERVICE"; then
  ok "service is running"
else
  warn "service did not stay up. Last lines:"
  journalctl -u "$SERVICE" -n 30 --no-pager || true
fi

# ── 11. summary ─────────────────────────────────────────────
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
if [ "$TTY" -eq 1 ]; then
  printf '\n%s╔══════════════════════════════════════════════════════════╗%s\n' "$C_GREEN$C_BOLD" "$C_RESET"
  printf '%s║  RAVAGER IS UP                                           ║%s\n' "$C_GREEN$C_BOLD" "$C_RESET"
  printf '%s╚══════════════════════════════════════════════════════════╝%s\n\n' "$C_GREEN$C_BOLD" "$C_RESET"
  kv() { printf '  %s%-11s%s %s%s%s\n' "$C_GRAY" "$1" "$C_RESET" "$C_WHITE" "$2" "$C_RESET"; sleep 0.09; }
  if [ "$TLS_OK" -eq 1 ]; then
  kv "Dashboard" "https://$DOMAIN:8443"
  else
    kv "Dashboard" "http://$IP:8443   (no TLS yet)"
  fi
  kv "Proxy"     "https://$DOMAIN"
  kv "Username"  "$ADMIN_USER"
  if [ -n "$ADMIN_PASS" ]; then
    printf '  %s%-11s%s %s%s%s\n' "$C_GRAY" "Password" "$C_RESET" "$C_YELLOW$C_BOLD" "$ADMIN_PASS" "$C_RESET"
    printf '              %sgenerated now. Copy it. It is not shown again.%s\n' "$C_YELLOW" "$C_RESET"
  else
    kv "Password"  "unchanged (change it in Settings > Account)"
  fi
  kv "Logs"      "tail -f $LOG_DIR/ravager.log"
  kv "Status"    "systemctl status $SERVICE"
  kv "Restart"   "systemctl restart $SERVICE"
  kv "Stop"      "systemctl disable --now $SERVICE"
  if [ "$MODE" = "local" ]; then
    printf '\n  %s%sHosts file lines (add to /etc/hosts)%s\n' "$C_CYAN$C_BOLD" "" "$C_RESET"
    printf '    %s127.0.0.1  %-30s%s\n' "$C_WHITE" "$DOMAIN" "$C_RESET"
    for s in $SUBS; do
      printf '    %s127.0.0.1  %-30s%s\n' "$C_WHITE" "$s.$DOMAIN" "$C_RESET"
    done
  else
    printf '\n  %s%sDNS records to create (all -> %s)%s\n' "$C_CYAN$C_BOLD" "" "$IP" "$C_RESET"
    printf '    %s%-40s A    %s%s\n' "$C_WHITE" "$DOMAIN" "$IP" "$C_RESET"
    for s in $SUBS; do
      printf '    %s%-40s A    %s%s\n' "$C_WHITE" "$s.$DOMAIN" "$IP" "$C_RESET"
    done
  fi
  printf '\n  %s%sNotes%s\n' "$C_CYAN$C_BOLD" "" "$C_RESET"
  printf '    %sCredentials were printed by the wizard above. They are not stored in clear text.%s\n' "$C_GRAY" "$C_RESET"
  printf '    %sChange the password in Settings > Account if you missed them.%s\n' "$C_GRAY" "$C_RESET"
  printf '    %sRe-run this script with --force to redo the wizard and re-issue the certificate.%s\n\n' "$C_GRAY" "$C_RESET"
else
  say "RAVAGER is up"
  if [ "$TLS_OK" -eq 1 ]; then
  info "Dashboard   https://$DOMAIN:8443"
  else
    info "Dashboard   http://$IP:8443   (no TLS yet)"
  fi
  info "Proxy       https://$DOMAIN"
  info "Username    $ADMIN_USER"
  if [ -n "$ADMIN_PASS" ]; then
    info "Password    $ADMIN_PASS"
  else
    info "Password    unchanged (change it in Settings > Account)"
  fi
  info "Logs        tail -f $LOG_DIR/ravager.log"
  info "Status      systemctl status $SERVICE"
  info "Restart     systemctl restart $SERVICE"
  info "Stop        systemctl disable --now $SERVICE"
  if [ "$MODE" = "local" ]; then
    say "Hosts file lines (add to /etc/hosts)"
    info "127.0.0.1  $DOMAIN"
    for s in $SUBS; do
      info "127.0.0.1  $s.$DOMAIN"
    done
  else
    say "DNS records to create (all -> $IP)"
    info "$DOMAIN    A    $IP"
    for s in $SUBS; do
      info "$s.$DOMAIN    A    $IP"
    done
  fi
  say "Notes"
  info "Credentials were printed by the wizard above. They are not stored in clear text."
  info "Change the password in Settings > Account if you missed them."
  info "Re-run this script with --force to redo the wizard and re-issue the certificate."
fi
