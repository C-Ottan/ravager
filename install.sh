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
#
#   sudo ./install.sh --update    refresh the binary and restart (no prompts)
#   sudo ./install.sh --restart   same as --update
#   sudo ./install.sh --force     redo the wizard and re-issue the certificate

set -euo pipefail

SERVICE=ravager
PREFIX=/opt/ravager
BIN=/usr/local/bin/ravager
LOG_DIR=/var/log/ravager
CERT_DIR=/etc/letsencrypt/live
DASH_ADDR=":8443"
FORCE=0
MODE=""
UPDATE=0

for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --update|--restart) UPDATE=1 ;;
    --local) MODE="local" ;;
    --vps|--production) MODE="vps" ;;
    -h|--help)
      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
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
# Two-pane header: the mark on the left, the write-up on the right, and the
# operation setup printed beneath it.
RAVAGER_LOGO=(
  '                      ▀▄▄  ▀▄▄▄ ▄               '
  '                         ▄▀▀█▀▄▀█               '
  '          ▄          ▄▀▄   ▄▀ ▄▄█               '
  '       ▄▄▀██        █▀ █  ▄▄███▀███  ▄          '
  '     ▄▄▀█▄ ▀▄▄█    ▄█▄ ▀▄    █▀▀█               '
  '     ▀█▄  ▄▄  ▀█ ▄▀██▄      ▄█▄                 '
  '    ▄  ▀     ▄  ▄▄ ██▀      ███▀ ▄       ▄▄     '
  '     ██      ▀▄█▀██▄   █▄▄  ▀█▀  ██   █▄█▀█ ▄▄  '
  '      ▀  ▀▄   ██ ▀▀   ▀▀███▄ ▄▄█  ▄  █▀   ▀ ██  '
  '          █   ▀▀        ▀██▀▀██▀ ███▄▄▄     █ ▀ '
  '           ▀▄            ▄▄▄▄     ▀ ██▀      █▀ '
  '     ▄█▀▀█   ▀▀   █   ▀▄▀▀▀ ▀ █▄   ▀▀   ▀ ▀  ▄▀ '
  '   ▄█▀ ▄          █     ██▀█▀▀   █   ▄▀     ▀▀  '
  '  ▄▀            █▀      ▄         ▀▀            '
  '  █  █        ▄█ ██    ▄     ▀▄                 '
  '  █  █▄    ▄▄▀█████          ▄▄▀▄               '
  '   █  ▀██▀▀  █ ██▀▄     ▄    ▀██▄█▄             '
  '    ▀ ▄     ▄█ ▄█▀▀ ▄  ▀▄      ▀ █▀             '
  '           █ █ ▀▀ ▄       ▀▀      ▄             '
  '          █    ▄ ▀         ▄▀   ▄▀              '
  '         ▄█                ▀▄   ▀▄▄▄▄▄          '
  ' ▄▄▄▄▄▄▄▄███▄▄▄ ▄▄▄▄▄  ▄▄  ▄▄█   █▄█▀██ ▄▄▄▄▄▄▄▄'
)

banner() {
  [ "$TTY" -eq 1 ] || return 0
  local colors=(160 196 202 208)
  local right=(
    ""
    ""
    ""
    ""
    ""
    ""
    ""
    "${C_RED}${C_BOLD}RAVAGER${C_RESET}"
    "${C_GRAY}adversary-in-the-middle framework${C_RESET}"
    ""
    "${C_WHITE}reverse proxy  ·  TLS terminator${C_RESET}"
    "${C_WHITE}lure gate  ·  admin console${C_RESET}"
    ""
    "${C_GRAY}one static binary · no runtime${C_RESET}"
    "${C_YELLOW}v3.2.0${C_RESET}"
  )
  local n=${#RAVAGER_LOGO[@]} i idx c
  printf '\n'
  for ((i = 0; i < n; i++)); do
    idx=$(( i * (${#colors[@]} - 1) / (n - 1) ))
    c=${colors[$idx]}
    printf '  \033[38;5;%sm%s\033[0m    %s\n' "$c" "${RAVAGER_LOGO[$i]}" "${right[$i]:-}"
  done
  printf '\n  %s── OPERATION SETUP ─────────────────────────────────────────%s\n' "$C_BLOOD$C_BOLD" "$C_RESET"
}

banner

# Ask what kind of box this is. Localhost/lab uses the .test.local domain with a
# locally trusted certificate; VPS is the production path with a public domain
# and Let's Encrypt.
# A re-run on an already configured box is an update: the mode is already
# recorded on disk, so do not ask again. A .test.local campaign is local mode;
# anything else is production.
if [ -z "$MODE" ] && [ -f "$PREFIX/settings.json" ] && grep -q '"setup_complete": *true' "$PREFIX/settings.json" 2>/dev/null; then
  if grep -q '"domain": *"test\.local"' "$PREFIX/data/campaigns.json" 2>/dev/null; then
    MODE="local"
  else
    MODE="vps"
  fi
fi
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

# ── fast path: update / restart ─────────────────────────────
# Re-running on a configured box with --update (or --restart) refreshes the
# binary, keeps every setting, phishlet and certificate, and restarts the
# service. No packages, no wizard, no prompts, no certificate request.
install_cert_helper() {
  install -d -m 0755 "$PREFIX/certs"
  cat > /usr/local/bin/ravager-cert <<'HELPER'
#!/bin/sh
set -e
# systemctl stop ravager kills every process in the service's cgroup, which
# would include this script when the dashboard launched it. Re-exec in a
# transient unit of our own so the stop does not take the helper with it.
if [ -z "${RAVAGER_CERT_DETACHED:-}" ]; then
  export RAVAGER_CERT_DETACHED=1
  if command -v systemd-run >/dev/null 2>&1 && systemd-run --quiet --collect \
      --unit="ravager-cert-$$" --setenv=RAVAGER_CERT_DETACHED=1 \
      /usr/local/bin/ravager-cert "$@"; then
    exit 0
  fi
  printf 'FAILED\ncould not start the detached certificate helper (systemd-run)\n' > /opt/ravager/data/cert-result.txt
  chown ravager:ravager /opt/ravager/data/cert-result.txt 2>/dev/null || true
  exit 1
fi
CERT_NAME="$1"; shift
# A wildcard (*.domain) cannot be validated by --standalone (HTTP-01); keep it
# in the request only when a DNS-01 capable certbot is configured, otherwise
# leave it out so the apex/dashboard host certificate still issues.
WILD=""
for h in "$@"; do
  case "$h" in
    \*.*) WILD="$h" ;;
  esac
done
# Attribute a hostname to the Cloudflare token that owns its zone: the token
# file for zone Z is /root/.secrets/cf-<labelled>.ini, and the file's token is
# probed against the Cloudflare API to find which zone it can edit. Results
# are cached raw (one line: "zoneid tokenfile") so each certbot call gets the
# right credentials file. Two Cloudflare accounts = two tokens = each domain,
# wildcard included, issued with its own DNS-01 credentials.
CF_API="https://api.cloudflare.com/client/v4"
creds_for_host() { # $1=host -> prints credentials file path or nothing
  h="$1"
  for f in /root/.secrets/cf-*.ini /root/.secrets/cloudflare*.ini; do
    [ -f "$f" ] || continue
    tok=$(sed -n 's/^[[:space:]]*dns_cloudflare_api_token[[:space:]]*=[[:space:]]*//p' "$f" | head -1 | tr -d '\r')
    [ -n "$tok" ] || continue
    # find the zone that is a suffix of h and that this token can read
    z="$h"
    while :; do
      if command -v curl >/dev/null 2>&1; then
        code=$(curl -s -o /tmp/cf_z.json -w '%{http_code}' -H "Authorization: Bearer $tok" "$CF_API/zones?name=$z&per_page=1")
        if [ "$code" = "200" ] && grep -q '"success":true' /tmp/cf_z.json && grep -q "\"$z\"" /tmp/cf_z.json; then
          echo "$f"; return
        fi
      fi
      case "$z" in
        *.*) z="${z#*.}" ;;
        *) break ;;
      esac
    done
  done
}
# Group hosts by the credential file that owns their zone. Each group is a
# separate certbot invocation (one DNS-01 token per call). The first group
# keeps the lineage's primary --cert-name (the campaign domain); later groups
# use their own apex as the lineage name, and every lineage's pair is copied
# into /opt/ravager/certs/ so the service can serve all of them.
PRIMARY_NAME="$CERT_NAME"
UNGROUPED=""
GROUPS=""   # lines of "file|hosts"
for h in "$@"; do
  f=$(creds_for_host "$h" || true)
  if [ -z "$f" ]; then
    UNGROUPED="$UNGROUPED -d $h"
    continue
  fi
  if printf '%s\n' "$GROUPS" | grep -q "^$f|"; then
    GROUPS=$(printf '%s\n' "$GROUPS" | awk -F'|' -v k="$f" -v v=" -d $h" '$1==k{$2=$2 v} {print}' OFS='|')
  else
    GROUPS=$(printf '%s\n' "$GROUPS"; echo "$f| -d $h")
  fi
done

  EMAIL=""
  if [ -f /opt/ravager/.cert-email ]; then EMAIL=$(cat /opt/ravager/.cert-email); fi
  if [ -z "$EMAIL" ]; then
    EMAIL=$(grep -ho '"email": *"[^"]*"' /etc/letsencrypt/accounts/*/*/*/regr.json 2>/dev/null | head -1 | sed 's/.*: *"//; s/"$//' || true)
  fi
  RES=/opt/ravager/data/cert-result.txt
  RUN=/opt/ravager/data/cert-running
  : > "$RES"
  echo "RUNNING" > "$RUN"
  systemctl stop ravager || true
  trap 'rm -f "$RUN"; chown ravager:ravager "$RES" 2>/dev/null || true; systemctl start ravager >/dev/null 2>&1 || true' EXIT
run_one_cert() { # $1=cert-name $2=hosts-string $3=creds-file-or-empty
  cname="$1"; chosts="$2"; cfile="$3"
  if [ -n "$cfile" ]; then
    if [ -n "$EMAIL" ]; then
      certbot certonly --dns-cloudflare --dns-cloudflare-credentials "$cfile" --expand --cert-name "$cname" \
        --agree-tos --no-eff-email -m "$EMAIL" --non-interactive $chosts >>"$RES" 2>&1 || echo "FAILED" >> "$RES"
    else
      certbot certonly --dns-cloudflare --dns-cloudflare-credentials "$cfile" --expand --cert-name "$cname" \
        --agree-tos --register-unsafely-without-email --non-interactive $chosts >>"$RES" 2>&1 || echo "FAILED" >> "$RES"
    fi
  else
    if [ -n "$EMAIL" ]; then
      certbot certonly --standalone --expand --cert-name "$cname" \
        --agree-tos --no-eff-email -m "$EMAIL" --non-interactive $chosts >>"$RES" 2>&1 || echo "FAILED" >> "$RES"
    else
      certbot certonly --standalone --expand --cert-name "$cname" \
        --agree-tos --register-unsafely-without-email --non-interactive $chosts >>"$RES" 2>&1 || echo "FAILED" >> "$RES"
    fi
  fi
}

# One certbot run per credential group. The first group takes the campaign
# lineage name; additional groups use the first host of that group as their
# lineage name.
first=1
while IFS='|' read -r cf chosts; do
  [ -n "$cf" ] || continue
  cname="$PRIMARY_NAME"
  if [ "$first" -eq 0 ] || ! printf '%s' "$chosts" | grep -q " $PRIMARY_NAME\b"; then
    # lineage name for a group outside the campaign's zone: its own apex so
    # the lineage is stable across re-issues.
    apx=$(printf '%s' "$chosts" | tr ' ' '\n' | grep -v '^-d$' | grep -v '^$' | grep -v '^\*' | grep -v '^-' | head -1)
    [ -n "$apx" ] && cname="$apx"
  fi
  first=0
  run_one_cert "$cname" "$chosts" "$cf"
  if ! grep -q '^FAILED$' "$RES"; then
    LIVE="/etc/letsencrypt/live/$cname"
    install -o ravager -g ravager -m 0644 "$LIVE/fullchain.pem" "/opt/ravager/certs/$cname.fullchain.pem"
    install -o ravager -g ravager -m 0600 "$LIVE/privkey.pem" "/opt/ravager/certs/$cname.privkey.pem"
    if [ "$cname" = "$PRIMARY_NAME" ]; then
      install -o ravager -g ravager -m 0644 "$LIVE/fullchain.pem" /opt/ravager/certs/fullchain.pem
      install -o ravager -g ravager -m 0600 "$LIVE/privkey.pem" /opt/ravager/certs/privkey.pem
    fi
  fi
  # reset FAILED between groups so one bad group does not mask a good one
  grep -q '^FAILED$' "$RES" && echo "FAILED group $cname" >> "$RES"
done <<GROUP
$GROUPS
GROUP
if [ -n "$UNGROUPED" ]; then
  run_one_cert "$PRIMARY_NAME" "$UNGROUPED" ""
  if ! grep -q '^FAILED$' "$RES"; then
    LIVE="/etc/letsencrypt/live/$PRIMARY_NAME"
    install -o ravager -g ravager -m 0644 "$LIVE/fullchain.pem" /opt/ravager/certs/fullchain.pem
    install -o ravager -g ravager -m 0600 "$LIVE/privkey.pem" /opt/ravager/certs/privkey.pem
  fi
fi
HELPER
  chown root:root /usr/local/bin/ravager-cert
  chmod 0755 /usr/local/bin/ravager-cert
  echo 'ravager ALL=(root) NOPASSWD: /usr/local/bin/ravager-cert' > /etc/sudoers.d/ravager-cert
  chmod 0440 /etc/sudoers.d/ravager-cert
  install_panel_helper
  ok "certificate helper installed"
}

# install_panel_helper writes the small root helper behind the dashboard's
# "Apply dashboard hostname" button. Setting a new panel hostname needs two
# root-only actions: the certificate has to include the name (only when the
# new host is outside the wildcard of the phish domains) and the service has
# to restart so main.go picks the new Host route up. Both are done by this
# helper so an admin who only has the panel URL never needs a terminal.
install_panel_helper() {
  cat > /usr/local/bin/ravager-panel <<'HELPER'
#!/bin/sh
set -e
# Same detached-unit trick as ravager-cert: the helper restarts ravager, and
# a plain systemctl stop from inside the service cgroup would kill us too.
if [ -z "${RAVAGER_PANEL_DETACHED:-}" ]; then
  export RAVAGER_PANEL_DETACHED=1
  if command -v systemd-run >/dev/null 2>&1 && systemd-run --quiet --collect \
      --unit="ravager-panel-$$" --setenv=RAVAGER_PANEL_DETACHED=1 \
      /usr/local/bin/ravager-panel "$@"; then
    exit 0
  fi
  printf 'FAILED\ncould not start the detached panel helper (systemd-run)\n' > /opt/ravager/data/panel-result.txt
  chown ravager:ravager /opt/ravager/data/panel-result.txt 2>/dev/null || true
  exit 1
fi
RES=/opt/ravager/data/panel-result.txt
RUN=/opt/ravager/data/panel-running
: > "$RES"
echo "RUNNING" > "$RUN"
trap 'rm -f "$RUN"; chown ravager:ravager "$RES" 2>/dev/null || true' EXIT

# argv: <cert-lineage-name> <dash-host> <all expected hosts...>
CERT_NAME="$1"; shift
HOST="$1"; shift
if [ -n "$HOST" ]; then
  # Is the host already covered by a certificate ravager currently serves?
  # Ask the helper-free way: look at the last pair copied into the service
  # tree. Wildcard names are matched by shell.
  COVERED=0
  if command -v openssl >/dev/null 2>&1; then
    for CERT in /opt/ravager/certs/*.fullchain.pem; do
      [ -f "$CERT" ] || continue
      if openssl x509 -in "$CERT" -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | sed 's/.*DNS://; s/^ *//' | while read -r n; do
          [ -z "$n" ] && continue
          case "$n" in
            "$HOST") echo yes ;;
            \*.*) suf=".${n#*.}"; case ".$HOST" in *"$suf") echo yes ;; esac ;;
          esac
        done | grep -qx yes; then
        COVERED=1
        break
      fi
    done
  fi
  if [ "$COVERED" = "0" ]; then
    # Re-issue using the same lineage the panel names; ravager-cert does the
    # stop/certbot/restart cycle. It restarts the service at the end, so the
    # new dashboard_domain routing is picked up on that restart.
    /usr/local/bin/ravager-cert "$CERT_NAME" "$@" >"$RES" 2>&1 || true
    if ! grep -q '^FAILED$' "$RES"; then
      echo "OK" >> "$RES"
    fi
    exit 0
  fi
fi
# Already covered: only the restart is needed.
systemctl restart ravager >/dev/null 2>&1 || true
echo "OK" >> "$RES"
HELPER
  chown root:root /usr/local/bin/ravager-panel
  chmod 0755 /usr/local/bin/ravager-panel
  echo 'ravager ALL=(root) NOPASSWD: /usr/local/bin/ravager-panel' > /etc/sudoers.d/ravager-panel
  chmod 0440 /etc/sudoers.d/ravager-panel
}

# schedule_daily_report installs the once-a-day Telegram status report in root's
# crontab. Called from both the fresh-install path and --update: the update
# path exits before the install sections, so a box updated from an older build
# never got the cron entry at all.
schedule_daily_report() {
  if ! have crontab; then
    # cron is not always present on a minimal image; without it nothing fires.
    if have apt-get; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cron >/dev/null 2>&1 || true
    elif have dnf || have yum; then
      PM=$(have dnf && echo dnf || echo yum)
      $PM install -y -q cronie >/dev/null 2>&1 || true
    fi
    systemctl enable --now cron >/dev/null 2>&1 || systemctl enable --now crond >/dev/null 2>&1 || true
  fi
  if have crontab; then
    CRON_LINE="17 8 * * * cd $PREFIX && $BIN -daily-report -log-file $LOG_DIR/ravager.log >/dev/null 2>&1"
    ( crontab -l 2>/dev/null | grep -v 'ravager -daily-report' || true; echo "$CRON_LINE" ) | crontab -
    ok "daily report scheduled (08:17 UTC)"
  else
    warn "crontab not available - daily report not scheduled"
  fi
}

if [ "$UPDATE" -eq 1 ]; then
  if [ ! -f "$PREFIX/settings.json" ]; then
    die "no existing install at $PREFIX - run ./install.sh first"
  fi
  step "Refreshing the ravager binary"
  SRC_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
  if [ -f "$SRC_DIR/ravager" ]; then
    install -m 0755 "$SRC_DIR/ravager" "$BIN"
  elif [ -f "$SRC_DIR/ravager-linux-amd64" ]; then
    install -m 0755 "$SRC_DIR/ravager-linux-amd64" "$BIN"
  elif [ -f "$SRC_DIR/ravager-linux-arm64" ] && [ "$(uname -m)" = "aarch64" ]; then
    install -m 0755 "$SRC_DIR/ravager-linux-arm64" "$BIN"
  else
    die "no prebuilt binary found in $SRC_DIR"
  fi
  ok "installed $BIN"

  # A phishlet in the repo is the template for every domain: the copies for
  # other domains (o365-unified-2, -3, ...) carry only their identity and
  # inherit the behaviour from it at load time. So the template is repo-owned
  # and is refreshed on every update, which is what makes one edit to the
  # template reach every domain at once. The operator's own per-install values
  # (the landing page and the answering domain) are carried over.
  if [ -d "$SRC_DIR/phishlets" ] && have python3; then
    for f in "$SRC_DIR"/phishlets/*.json; do
      [ -e "$f" ] || continue
      dst="$PREFIX/phishlets/$(basename "$f")"
      [ -e "$dst" ] || continue
      python3 - "$f" "$dst" <<'PY' || true
import json, sys
src, dst = sys.argv[1], sys.argv[2]
try:
    new = json.load(open(src, encoding="utf-8"))
    cur = json.load(open(dst, encoding="utf-8"))
except Exception:
    sys.exit(0)
# Per-install values the operator set in the dashboard survive the refresh.
keep = {}
for k in ("redirect_url", "phish_domain"):
    v = cur.get(k)
    if isinstance(v, str) and v.strip():
        keep[k] = v
if new == cur:
    sys.exit(0)
for k, v in keep.items():
    new[k] = v
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(new, fh, indent=2)
    fh.write("\n")
print("refreshed " + dst.split("/")[-1])
PY
    done
    chown "$SERVICE:$SERVICE" "$PREFIX"/phishlets/*.json 2>/dev/null || true
  fi

  # Refresh the certificate helper and its sudoers rule too, so a box updated
  # from an older build gets the dashboard "Fix cert" button working.
  install_cert_helper
  # The wizard writes Cloudflare tokens into /root/.secrets; the installer runs
  # as root so the files must stay root-only (the helper reads them as root).
  chmod 700 /root/.secrets 2>/dev/null || true
  # Make sure the helpers can write /run/sudo under ProtectSystem=strict.
  if grep -q '^ReadWritePaths=' "/etc/systemd/system/$SERVICE.service" 2>/dev/null && ! grep -q '/run/sudo' "/etc/systemd/system/$SERVICE.service"; then
    sed -i 's|^ReadWritePaths=\(.*\)|ReadWritePaths=\1 /run/sudo|' "/etc/systemd/system/$SERVICE.service"
    systemctl daemon-reload
  fi
  # sudo is blocked when the unit sets NoNewPrivileges=true, so clear it on
  # boxes installed before the helper existed.
  if grep -q '^NoNewPrivileges=true' "/etc/systemd/system/$SERVICE.service" 2>/dev/null; then
    sed -i 's/^NoNewPrivileges=true/NoNewPrivileges=false/' "/etc/systemd/system/$SERVICE.service"
    systemctl daemon-reload
  fi
  # A bounding set of only CAP_NET_BIND_SERVICE leaves sudo unable to setuid,
  # so the cert helper could never start. Drop the restriction; the ambient
  # capability is enough to bind 443.
  if grep -q '^CapabilityBoundingSet=' "/etc/systemd/system/$SERVICE.service" 2>/dev/null; then
    sed -i '/^CapabilityBoundingSet=/d' "/etc/systemd/system/$SERVICE.service"
    systemctl daemon-reload
  fi

  schedule_daily_report

  # --update used to exit here without rewriting ExecStart, so a box whose
  # first install failed the certificate (TLS_OK=0 -> no -cert flags) stayed
  # HTTP-only even after the certs existed. Rebuild the TLS flags from what is
  # on disk now: one pair per lineage in $PREFIX/certs, -dash-* for the one
  # that covers the dashboard host, -http-redirect when there is at least one.
  update_unit_tls() {
    UNIT=/etc/systemd/system/$SERVICE.service
    [ -f "$UNIT" ] || return 0
    PAIRS=""
    DASH=""
    DASH_DOMAIN=$(sed -n 's/.*"dashboard_domain": *"\([^"]*\)".*/\1/p' "$PREFIX/settings.json" 2>/dev/null | head -1 || true)
    for c in "$PREFIX"/certs/*.fullchain.pem; do
      [ -f "$c" ] || continue
      k="${c%.fullchain.pem}.privkey.pem"
      [ -f "$k" ] || continue
      PAIRS="$PAIRS -cert $c -key $k"
      if [ -n "$DASH_DOMAIN" ] && openssl x509 -in "$c" -noout -ext subjectAltName 2>/dev/null | grep -q "$DASH_DOMAIN"; then
        DASH="-dash-cert $c -dash-key $k"
      fi
    done
    [ -n "$PAIRS" ] || return 0
    NEWARGS="-proxy-addr :443 -dash-addr $DASH_ADDR $PAIRS $DASH -http-redirect=true -log-file $LOG_DIR/ravager.log"
    if grep -q '^ExecStart=' "$UNIT"; then
      sed -i "s|^ExecStart=.*|ExecStart=$BIN $NEWARGS|" "$UNIT"
    fi
    systemctl daemon-reload
    ok "systemd unit updated with the TLS certificate(s)"
  }
  update_unit_tls

  step "Restarting the service"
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

  DOMAIN=$(sed -n 's/.*"domain": *"\([^"]*\)".*/\1/p' "$PREFIX/data/campaigns.json" 2>/dev/null | head -1 || true)
  ADMIN_USER=$(sed -n 's/.*"admin_user": *"\([^"]*\)".*/\1/p' "$PREFIX/settings.json" 2>/dev/null | head -1 || true)
  DASH_DOMAIN=$(sed -n 's/.*"dashboard_domain": *"\([^"]*\)".*/\1/p' "$PREFIX/settings.json" 2>/dev/null | head -1 || true)
  PANEL_HOST="${DASH_DOMAIN:-${DOMAIN:-localhost}}"
  say "RAVAGER updated and restarted"
  info "Dashboard   https://$PANEL_HOST"
  info "Proxy       https://${DOMAIN:-unknown}"
  info "Username    ${ADMIN_USER:-admin}"
  info "Logs        tail -f $LOG_DIR/ravager.log"
  info "Status      systemctl status $SERVICE"
  exit 0
fi

# ── 1. base packages ─────────────────────────────────────────
step "Installing system packages"
export DEBIAN_FRONTEND=noninteractive

if have apt-get; then
  spin "apt-get update" apt-get update -qq
  spin "installing packages" apt-get install -y -qq \
    ca-certificates curl openssl tar gzip git \
    psmisc iproute2 lsof \
    certbot python3-certbot-dns-cloudflare ufw
elif have dnf || have yum; then
  PM=$(have dnf && echo dnf || echo yum)
  spin "installing packages" $PM install -y -q \
    ca-certificates curl openssl tar gzip git \
    psmisc iproute lsof \
    certbot python3-certbot-dns-cloudflare firewalld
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
  ( cd "$PREFIX" && as_service env HOME="$PREFIX" RAVAGER_NO_BANNER=1 "$BIN" -setup \
      -phishlet "$FIRST_PHISHLET" -dash-addr "$DASH_ADDR" -dash-url "https://<domain>" \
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

# The panel may live on its own hostname (already pointed at this box) while
# the phish domain is what victims see. Blank means they are the same.
DASH_DOMAIN=$(sed -n 's/.*"dashboard_domain": *"\([^"]*\)".*/\1/p' "$PREFIX/settings.json" 2>/dev/null | head -1 || true)

# ── 7. domain and host list ─────────────────────────────────
DOMAIN=$(sed -n 's/.*"domain": *"\([^"]*\)".*/\1/p' "$PREFIX/data/campaigns.json" 2>/dev/null | head -1 || true)
if [ "$MODE" = "local" ] && [ -z "$DOMAIN" ]; then
  DOMAIN="test.local"
fi
[ -n "$DOMAIN" ] || die "no campaign domain found in $PREFIX/data/campaigns.json"

PHISHLET=$(ls "$PREFIX"/phishlets/*.json 2>/dev/null | head -1)
# The certificate covers the apex and one wildcard for the whole phish domain:
# a single SAN block instead of the ~19 phish_sub names. Every phish host is
# <phish_sub>.<domain>, so *.domain covers them all; a new phishlet or sub
# needs no re-issue.
HOSTS="-d $DOMAIN -d *.$DOMAIN"
if [ -n "$DASH_DOMAIN" ] && [ "$DASH_DOMAIN" != "$DOMAIN" ]; then
  HOSTS="$HOSTS -d $DASH_DOMAIN"
fi
# The list is only for the DNS printout below; the certificate itself is wildcard.
SUBS=""
if [ -n "$PHISHLET" ]; then
  SUBS=$(grep -o '"phish_sub": *"[^"]*"' "$PHISHLET" | sed 's/.*"\([^"]*\)"$/\1/' | tr -d '\r' | grep -v '^$' | sort -u || true)
fi
CERT_GROUPS=""
CERT_UNGROUPED=""
for _h in $HOSTS; do
  [ "$_h" = "-d" ] && continue
  _f=$(creds_for_host "$_h" 2>/dev/null || true)
  if [ -z "$_f" ]; then CERT_UNGROUPED="$CERT_UNGROUPED -d $_h"; continue; fi
  if printf '%s\n' "$CERT_GROUPS" | grep -q "^$_f|"; then
    CERT_GROUPS=$(printf '%s\n' "$CERT_GROUPS" | awk -F'|' -v k="$_f" -v v=" -d $_h" '$1==k{$2=$2 v} {print}' OFS='|')
  else
    CERT_GROUPS=$(printf '%s\n' "$CERT_GROUPS"; echo "$_f| -d $_h")
  fi
done
step "Phishing domain: $DOMAIN"
ok "certificate will cover: $DOMAIN and *.$DOMAIN (wildcard)"
if [ -n "$DASH_DOMAIN" ] && [ "$DASH_DOMAIN" != "$DOMAIN" ]; then
  ok "dashboard host: $DASH_DOMAIN"
fi

# Localhost mode: point the phish hosts at loopback in /etc/hosts.
if [ "$MODE" = "local" ]; then
  HOST_LIST="$DOMAIN"
  for s in $SUBS; do HOST_LIST="$HOST_LIST $s.$DOMAIN"; done
  # shellcheck disable=SC2086
  add_hosts_block $HOST_LIST
  ok "hosts file updated ($(echo $HOST_LIST | wc -w) names -> 127.0.0.1)"
fi

# creds_for_host prints the Cloudflare token file owning host's zone, probing
# every /root/.secrets/cf-*.ini against the Cloudflare API. Two zones on two
# Cloudflare accounts therefore get their own DNS-01 token each.
cf_api() { printf 'https://api.cloudflare.com/client/v4'; }
creds_for_host() {
  _h="$1"
  for _f in /root/.secrets/cf-*.ini /root/.secrets/cloudflare*.ini; do
    [ -f "$_f" ] || continue
    _tok=$(sed -n 's/^[[:space:]]*dns_cloudflare_api_token[[:space:]]*=[[:space:]]*//p' "$_f" | head -1 | tr -d '\r')
    [ -n "$_tok" ] || continue
    _z="$_h"
    while :; do
      if command -v curl >/dev/null 2>&1; then
        _code=$(curl -s -o /tmp/cf_z.json -w '%{http_code}' -H "Authorization: Bearer $_tok" "$(cf_api)/zones?name=$_z&per_page=1")
        if [ "$_code" = "200" ] && grep -q '"success":true' /tmp/cf_z.json && grep -q "\"$_z\"" /tmp/cf_z.json; then
          echo "$_f"; return
        fi
      fi
      case "$_z" in
        *.*) _z="${_z#*.}" ;;
        *) break ;;
      esac
    done
  done
}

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
    install -d -o "$SERVICE" -g "$SERVICE" -m 0755 "$PREFIX/certs"
    install -o "$SERVICE" -g "$SERVICE" -m 0644 "$CERT" "$PREFIX/certs/fullchain.pem"
    install -o "$SERVICE" -g "$SERVICE" -m 0600 "$KEY"  "$PREFIX/certs/privkey.pem"
    CERT="$PREFIX/certs/fullchain.pem"
    KEY="$PREFIX/certs/privkey.pem"
  else
  EMAIL=${RAVAGER_EMAIL:-}
  if [ -z "$EMAIL" ]; then
    read -r -p "    email for Let's Encrypt expiry notices: " EMAIL
  fi
  if [ -n "$EMAIL" ]; then
    install -d -m 0755 "$PREFIX"
    printf '%s\n' "$EMAIL" > "$PREFIX/.cert-email"
    chmod 0600 "$PREFIX/.cert-email"
    say "Ports 80/443 must be free and DNS must already point here"
    if have systemctl; then
      systemctl stop nginx >/dev/null 2>&1 || true
    fi
    stop_port 80
    install -d -o "$SERVICE" -g "$SERVICE" -m 0755 "$PREFIX/certs"
    # One certbot run per credential group (one DNS-01 token per Cloudflare
    # zone/account). The campaign domain is the primary lineage; a group in
    # another zone gets its own lineage named after its apex. The dashboard
    # host follows its own zone's token. No matching token -> --standalone
    # (HTTP-01, apex only: a wildcard needs DNS-01).
    TLS_OK=1
    PRIMARY_TLS=0
    _saw=false
    while IFS='|' read -r cf chosts; do
      [ -n "$cf" ] || continue
      cname="$DOMAIN"
      if [ "$_saw" = true ]; then
        apx=$(printf '%s' "$chosts" | tr ' ' '\n' | grep -v '^-' | grep -v '^$' | grep -v '^\*' | head -1)
        [ -n "$apx" ] && cname="$apx"
      else
        # the first group is the campaign's own zone only if it contains the
        # campaign apex; else it is a panel-only zone -> its apex is the name
        if printf '%s' "$chosts" | grep -q " $DOMAIN"; then cname="$DOMAIN"; else
          apx=$(printf '%s' "$chosts" | tr ' ' '\n' | grep -v '^-' | grep -v '^$' | grep -v '^\*' | head -1)
          [ -n "$apx" ] && cname="$apx"
        fi
      fi
      _saw=true
      # shellcheck disable=SC2086
      certbot certonly --dns-cloudflare --dns-cloudflare-credentials "$cf" \
        --agree-tos --no-eff-email --non-interactive -m "$EMAIL" \
        --cert-name "$cname" --expand $chosts -q || { warn "certificate $cname failed"; TLS_OK=0; }
      if [ -f "$CERT_DIR/$cname/fullchain.pem" ]; then
        install -o "$SERVICE" -g "$SERVICE" -m 0644 "$CERT_DIR/$cname/fullchain.pem" "$PREFIX/certs/$cname.fullchain.pem"
        install -o "$SERVICE" -g "$SERVICE" -m 0600 "$CERT_DIR/$cname/privkey.pem"  "$PREFIX/certs/$cname.privkey.pem"
        [ "$cname" = "$DOMAIN" ] && PRIMARY_TLS=1
      fi
    done <<GROUPS
$CERT_GROUPS
GROUPS
    if [ -n "$CERT_UNGROUPED" ]; then
      # shellcheck disable=SC2086
      certbot certonly --standalone --agree-tos --no-eff-email \
        --pre-hook "systemctl stop nginx >/dev/null 2>&1 || true; systemctl stop $SERVICE >/dev/null 2>&1 || true" \
        --post-hook "systemctl start $SERVICE >/dev/null 2>&1 || true" \
        -m "$EMAIL" --non-interactive --cert-name "$DOMAIN" --expand $CERT_UNGROUPED -q || { warn "certificate $DOMAIN failed"; TLS_OK=0; }
      if [ -f "$CERT_DIR/$DOMAIN/fullchain.pem" ]; then
        install -o "$SERVICE" -g "$SERVICE" -m 0644 "$CERT_DIR/$DOMAIN/fullchain.pem" "$PREFIX/certs/$DOMAIN.fullchain.pem"
        install -o "$SERVICE" -g "$SERVICE" -m 0600 "$CERT_DIR/$DOMAIN/privkey.pem"  "$PREFIX/certs/$DOMAIN.privkey.pem"
        PRIMARY_TLS=1
      fi
    fi
    if [ "$PRIMARY_TLS" -eq 1 ]; then
      ok "issued certificate(s) for $DOMAIN"
      CERT="$PREFIX/certs/$DOMAIN.fullchain.pem"
      KEY="$PREFIX/certs/$DOMAIN.privkey.pem"
    else
      TLS_OK=0
      warn "certificate issuance failed for $DOMAIN"
      warn "a wildcard needs DNS-01: put the zone's Cloudflare token in /root/.secrets/cf-<name>.ini,"
      warn "then re-run ./install.sh or use Domains -> Fix certificate."
      warn "until then the proxy runs HTTP-only and secure cookies will not capture"
    fi
  else
    warn "no email given, skipping Let's Encrypt"
  fi
  fi
fi

# ── 9. firewall ─────────────────────────────────────────────
step "Opening the firewall"
# Never lock the operator out of SSH. ufw enables with a default-deny inbound
# policy, so 22 (or whatever sshd listens on) has to be allowed BEFORE enable.
SSH_PORT=$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}' || true)
[ -n "$SSH_PORT" ] || SSH_PORT=22
if have ufw; then
  ufw allow 80/tcp  >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
  ufw allow 8443/tcp >/dev/null 2>&1 || true
  ufw allow "$SSH_PORT"/tcp >/dev/null 2>&1 || true
  ufw allow 22/tcp >/dev/null 2>&1 || true
  ufw --force enable >/dev/null 2>&1 || true
  ok "ufw: 22, 80, 443, 8443 open"
elif have firewall-cmd; then
  firewall-cmd --permanent --add-service=http  >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-service=https >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-service=ssh   >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-port=8443/tcp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
  ok "firewalld: ssh, 80, 443, 8443 open"
fi

# ── 10. systemd unit ────────────────────────────────────────
step "Writing the systemd unit"
# Every certificate lineage copied into $PREFIX/certs gets its own -cert/-key
# pair (SNI picks by host). The dashboard host is served by the lineage that
# contains it (its own zone's cert when the panel is on a different Cloudflare
# account). Fall back to the campaign pair when there is only one.
CERT_PAIRS=""
DASH_CERT=""; DASH_KEY=""
if [ "$TLS_OK" -eq 1 ] && [ -f "$CERT" ] && [ -f "$KEY" ]; then
  for _c in "$PREFIX"/certs/*.fullchain.pem; do
    [ -f "$_c" ] || continue
    _base=$(basename "$_c" .fullchain.pem)
    _k="$PREFIX/certs/$_base.privkey.pem"
    [ -f "$_k" ] || continue
    CERT_PAIRS="$CERT_PAIRS -cert $_c -key $_k"
    if [ -n "$DASH_DOMAIN" ] && openssl x509 -in "$_c" -noout -ext subjectAltName 2>/dev/null | grep -q "$DASH_DOMAIN"; then
      DASH_CERT="$_c"; DASH_KEY="$_k"
    fi
  done
  if [ -z "$DASH_CERT" ]; then
    # panel on the phish domain's wildcard
    DASH_CERT="$CERT"; DASH_KEY="$KEY"
  fi
fi
DASH_TLS=""
if [ -n "$DASH_CERT" ]; then
  DASH_TLS="-dash-cert $DASH_CERT -dash-key $DASH_KEY"
fi

if [ "$TLS_OK" -eq 1 ]; then
  EXEC_ARGS="-proxy-addr :443 -dash-addr $DASH_ADDR $CERT_PAIRS $DASH_TLS -http-redirect=true -log-file $LOG_DIR/ravager.log"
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
NoNewPrivileges=false
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
# /run/sudo/ts is where sudo keeps its timestamp: without it every sudo call
# from the dashboard (cert helper, panel helper) fails with "a password is
# required" and "Read-only file system".
ReadWritePaths=$PREFIX $LOG_DIR /run/sudo
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT

# certbot renews on its own timer; the service has to pick the new certificate up.
if [ "$TLS_OK" -eq 1 ]; then
  install_cert_helper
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

schedule_daily_report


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

# Tell the operator on Telegram that the box is live, with the panel address
# and whether TLS and the service actually came up.
IP=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
[ -n "$IP" ] || IP="$(curl -fsS -m 5 https://api.ipify.org 2>/dev/null || true)"
[ -n "$IP" ] || IP="server-ip"
TG_TOKEN=$(sed -n 's/.*"telegram_token": *"\([^"]*\)".*/\1/p' "$PREFIX/settings.json" 2>/dev/null | head -1 || true)
TG_CHAT=$(sed -n 's/.*"telegram_chat": *"\([^"]*\)".*/\1/p' "$PREFIX/settings.json" 2>/dev/null | head -1 || true)
if [ -n "$TG_TOKEN" ] && [ -n "$TG_CHAT" ] && have curl; then
  PANEL_HOST="${DASH_DOMAIN:-$DOMAIN}"
  if [ "$TLS_OK" -eq 1 ]; then
    DASH_LINE="https://$PANEL_HOST   (your domain)"
    IP_LINE="https://$IP:8443   (cert warning - works too)"
    TLS_LINE="active"
  else
    DASH_LINE="http://$PANEL_HOST:8443   (no TLS yet)"
    IP_LINE="http://$IP:8443   (works too)"
    TLS_LINE="pending"
  fi
  if systemctl is-active --quiet "$SERVICE"; then
    SVC_LINE="running"
  else
    SVC_LINE="failed (check journalctl -u $SERVICE)"
  fi
  MSG=$(printf '<b>RAVAGER — LIVE</b>\n\n<b>Dashboard</b>  %s\n<b>By IP</b>  %s\n<b>Proxy</b>  https://%s\n<b>Phish domain</b>  %s\n<b>TLS</b>  %s\n<b>Service</b>  %s' \
    "$DASH_LINE" "$IP_LINE" "$DOMAIN" "$DOMAIN" "$TLS_LINE" "$SVC_LINE")
  curl -fsS -m 8 "https://api.telegram.org/bot$TG_TOKEN/sendMessage" \
    -d "chat_id=$TG_CHAT" -d "parse_mode=HTML" --data-urlencode "text=$MSG" >/dev/null 2>&1 || true
fi

# ── 11. summary ─────────────────────────────────────────────
if [ "$TTY" -eq 1 ]; then
  printf '\n%s╔══════════════════════════════════════════════════════════╗%s\n' "$C_GREEN$C_BOLD" "$C_RESET"
  printf '%s║  RAVAGER IS UP                                           ║%s\n' "$C_GREEN$C_BOLD" "$C_RESET"
  printf '%s╚══════════════════════════════════════════════════════════╝%s\n\n' "$C_GREEN$C_BOLD" "$C_RESET"
  kv() { printf '  %s%-11s%s %s%s%s\n' "$C_GRAY" "$1" "$C_RESET" "$C_WHITE" "$2" "$C_RESET"; sleep 0.09; }
  PANEL_HOST="${DASH_DOMAIN:-$DOMAIN}"
  if [ "$TLS_OK" -eq 1 ]; then
  kv "Dashboard" "https://$PANEL_HOST   (your domain)"
  kv "Fallback"  "https://$PANEL_HOST:8443"
  kv "By IP"     "https://$IP:8443   (cert warning - works too)"
  else
  kv "Dashboard" "http://$PANEL_HOST:8443   (no TLS yet)"
  kv "By IP"     "http://$IP:8443   (works too)"
  fi
  kv "Proxy"     "https://$DOMAIN"
  kv "Phish DNS" "$DOMAIN + *.$DOMAIN -> A $IP (Cloudflare grey)"
  if [ -n "$DASH_DOMAIN" ] && [ "$DASH_DOMAIN" != "$DOMAIN" ]; then
    kv "Panel DNS" "$DASH_DOMAIN -> A $IP (Cloudflare grey)"
  fi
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
    printf '\n  %s%sDNS records you actually need (all -> %s, Cloudflare DNS-only / grey)%s\n' "$C_CYAN$C_BOLD" "" "$IP" "$C_RESET"
    printf '    %s%-40s A    %s%s\n' "$C_WHITE" "$DOMAIN" "$IP" "$C_RESET"
    printf '    %s%-40s A    %s%s\n' "$C_WHITE" "*.$DOMAIN" "$IP" "$C_RESET"
    if [ -n "$DASH_DOMAIN" ] && [ "$DASH_DOMAIN" != "$DOMAIN" ]; then
      printf '    %s%-40s A    %s%s\n' "$C_WHITE" "$DASH_DOMAIN" "$IP" "$C_RESET"
    fi
    printf '    %s(apex + wildcard cover every phish sub; the per-sub list is not needed)%s\n' "$C_GRAY" "$C_RESET"
  fi
  printf '\n  %s%sNotes%s\n' "$C_CYAN$C_BOLD" "" "$C_RESET"
  printf '    %sCredentials were printed by the wizard above. They are not stored in clear text.%s\n' "$C_GRAY" "$C_RESET"
  printf '    %sChange the password in Settings > Account if you missed them.%s\n' "$C_GRAY" "$C_RESET"
  printf '    %sRe-run this script with --force to redo the wizard and re-issue the certificate.%s\n\n' "$C_GRAY" "$C_RESET"
else
  say "RAVAGER is up"
  PANEL_HOST="${DASH_DOMAIN:-$DOMAIN}"
  if [ "$TLS_OK" -eq 1 ]; then
  info "Dashboard   https://$PANEL_HOST   (your domain)"
  info "Fallback    https://$PANEL_HOST:8443"
  info "By IP       https://$IP:8443   (cert warning - works too)"
  else
  info "Dashboard   http://$PANEL_HOST:8443   (no TLS yet)"
  info "By IP       http://$IP:8443   (works too)"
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
    say "DNS records you actually need (all -> $IP, Cloudflare DNS-only / grey)"
    info "$DOMAIN    A    $IP"
    info "*.$DOMAIN    A    $IP"
    if [ -n "$DASH_DOMAIN" ] && [ "$DASH_DOMAIN" != "$DOMAIN" ]; then
      info "$DASH_DOMAIN    A    $IP"
    fi
    info "(apex + wildcard cover every phish sub; the per-sub list is not needed)"
  fi
  say "Notes"
  info "Credentials were printed by the wizard above. They are not stored in clear text."
  info "Change the password in Settings > Account if you missed them."
  info "Re-run this script with --force to redo the wizard and re-issue the certificate."
fi
