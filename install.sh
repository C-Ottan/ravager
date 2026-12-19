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
HOSTS=""
for h in "$@"; do HOSTS="$HOSTS -d $h"; done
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
if [ -n "$EMAIL" ]; then
  certbot certonly --standalone --expand --cert-name "$CERT_NAME" \
    --agree-tos --no-eff-email -m "$EMAIL" --non-interactive $HOSTS >"$RES" 2>&1 || echo "FAILED" >> "$RES"
else
  certbot certonly --standalone --expand --cert-name "$CERT_NAME" \
    --agree-tos --register-unsafely-without-email --non-interactive $HOSTS >"$RES" 2>&1 || echo "FAILED" >> "$RES"
fi
  if ! grep -q '^FAILED$' "$RES"; then
    LIVE="/etc/letsencrypt/live/$CERT_NAME"
    install -o ravager -g ravager -m 0644 "$LIVE/fullchain.pem" /opt/ravager/certs/fullchain.pem
    install -o ravager -g ravager -m 0600 "$LIVE/privkey.pem" /opt/ravager/certs/privkey.pem
  fi
HELPER
  chown root:root /usr/local/bin/ravager-cert
  chmod 0755 /usr/local/bin/ravager-cert
  echo 'ravager ALL=(root) NOPASSWD: /usr/local/bin/ravager-cert' > /etc/sudoers.d/ravager-cert
  chmod 0440 /etc/sudoers.d/ravager-cert
  ok "certificate helper installed"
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

  # A phishlet the operator already has must not be overwritten (it may carry
  # their own edits), but new proxy_hosts entries and new rewrite rules the
  # repo added have to reach it: a host the file does not name falls back to
  # the landing host and 404s, and a rewrite script the repo added never runs.
  # Merge only what is missing, leaving every existing entry and script alone.
  if [ -d "$SRC_DIR/phishlets" ] && have python3; then
    for f in "$SRC_DIR"/phishlets/*.json; do
      [ -e "$f" ] || continue
      dst="$PREFIX/phishlets/$(basename "$f")"
      [ -e "$dst" ] || continue
      python3 - "$f" "$dst" <<'PY' || true
import json, re, sys
src, dst = sys.argv[1], sys.argv[2]
try:
    new = json.load(open(src, encoding="utf-8"))
    cur = json.load(open(dst, encoding="utf-8"))
except Exception:
    sys.exit(0)
changed = []
have = {h.get("phish_sub", "") for h in cur.get("proxy_hosts", []) if isinstance(h, dict)}
add = [h for h in new.get("proxy_hosts", []) if isinstance(h, dict) and h.get("phish_sub", "") not in have]
if add:
    cur.setdefault("proxy_hosts", []).extend(add)
    changed.append("hosts:" + ",".join(h["phish_sub"] for h in add))
# A rewrite rule the repo added (or a script it appended to a rule the
# operator already has) must reach the installed phishlet too: the operator's
# copy is never overwritten, so only missing rules and missing scripts are
# merged in, keyed by host + path + search and by the window.__ev* guard.
def key(r):
    t = r.get("trigger") or {}
    return (t.get("hostname", ""), t.get("path", ""), r.get("search", ""))
rules = cur.setdefault("rewrite", {}).setdefault("rules", [])
bykey = {key(r): r for r in rules if isinstance(r, dict)}
for r in new.get("rewrite", {}).get("rules", []) or []:
    if not isinstance(r, dict):
        continue
    k = key(r)
    if k not in bykey:
        rules.append(r)
        bykey[k] = r
        changed.append("rule:" + k[0])
        continue
    opts = bykey[k].setdefault("options", {})
    have_scripts = opts.get("inject_html", "") or ""
    for s in re.findall(r"<script>[\s\S]*?</script>", (r.get("options") or {}).get("inject_html", "") or ""):
        marker = re.search(r"window\.(__[A-Za-z0-9]+)", s)
        if (marker and marker.group(1) in have_scripts) or s in have_scripts:
            continue
        have_scripts += s
        opts["inject_html"] = have_scripts
        changed.append("script:" + k[0] + (":" + marker.group(1) if marker else ""))
if not changed:
    sys.exit(0)
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(cur, fh, indent=2)
    fh.write("\n")
print("merged " + "; ".join(changed))
PY
    done
    chown "$SERVICE:$SERVICE" "$PREFIX"/phishlets/*.json 2>/dev/null || true
  fi

  # Refresh the certificate helper and its sudoers rule too, so a box updated
  # from an older build gets the dashboard "Fix cert" button working.
  install_cert_helper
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
SUBS=""
if [ -n "$PHISHLET" ]; then
  SUBS=$(grep -o '"phish_sub": *"[^"]*"' "$PHISHLET" | sed 's/.*"\([^"]*\)"$/\1/' | tr -d '\r' | grep -v '^$' | sort -u || true)
fi

HOSTS="-d $DOMAIN"
COUNT=0
if [ -n "$DASH_DOMAIN" ] && [ "$DASH_DOMAIN" != "$DOMAIN" ]; then
  HOSTS="$HOSTS -d $DASH_DOMAIN"
fi
for s in $SUBS; do
  # Keep the certificate request under certbot's 100-name limit.
  COUNT=$((COUNT + 1))
  [ "$COUNT" -gt 90 ] && break
  HOSTS="$HOSTS -d $s.$DOMAIN"
done
step "Phishing domain: $DOMAIN"
ok "certificate will cover: $DOMAIN plus $(echo "$SUBS" | wc -w) subdomain(s)"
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
    # shellcheck disable=SC2086
    if certbot certonly --standalone --agree-tos --no-eff-email \
        -m "$EMAIL" --non-interactive $HOSTS -q; then
      TLS_OK=1
      ok "issued $CERT"
      # /etc/letsencrypt/live is root-only (0700), so the service user cannot
      # read the key. Copy the pair into the service's own tree.
      install -d -o "$SERVICE" -g "$SERVICE" -m 0755 "$PREFIX/certs"
      install -o "$SERVICE" -g "$SERVICE" -m 0644 "$CERT" "$PREFIX/certs/fullchain.pem"
      install -o "$SERVICE" -g "$SERVICE" -m 0600 "$KEY"  "$PREFIX/certs/privkey.pem"
      CERT="$PREFIX/certs/fullchain.pem"
      KEY="$PREFIX/certs/privkey.pem"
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
NoNewPrivileges=false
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

# A daily status report goes to Telegram: counters, health, and any error lines
# from the last 24 hours as an attached file. The binary does the formatting;
# cron only has to run it once a day.
if have crontab; then
  CRON_LINE="17 8 * * * cd $PREFIX && $BIN -daily-report -log-file $LOG_DIR/ravager.log >/dev/null 2>&1"
  ( crontab -l 2>/dev/null | grep -v 'ravager -daily-report' || true; echo "$CRON_LINE" ) | crontab -
  ok "daily report scheduled (08:17 UTC)"
fi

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
