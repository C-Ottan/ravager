#!/bin/sh
# RAVAGER gate VPS setup -- nginx + Let's Encrypt for the hosted gate pages.
#
#   sudo sh setup-gate.sh meridian-check.live
#
# Idempotent: safe to re-run. It installs nginx + certbot, copies the gate
# pages to /var/www/gate, writes the nginx site, issues the certificate,
# enables nginx + the certbot renewal timer, opens the firewall and runs the
# checks. No prompt, no manual step.
set -e

DOMAIN="${1:-meridian-check.live}"
EMAIL="${RAVAGER_EMAIL:-htcanary@proton.me}"
WEBROOT="/var/www/gate"
CONF="/etc/nginx/sites-available/$DOMAIN"

say()  { printf '\n==> %s\n' "$1"; }
ok()   { printf '    [ok] %s\n' "$1"; }
warn() { printf '    [!!] %s\n' "$1"; }

say "1/8  packages"
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq nginx certbot python3-certbot-nginx curl >/dev/null
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q nginx certbot python3-certbot-nginx curl >/dev/null
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q nginx certbot python3-certbot-nginx curl >/dev/null
fi
ok "nginx + certbot installed"

# Anything already holding :80 (a leftover ravager, apache) breaks certbot.
if command -v systemctl >/dev/null 2>&1; then
  systemctl stop ravager >/dev/null 2>&1 || true
fi

say "2/8  gate pages"
SRC=""
for d in /root/gate /root/gates /var/www/gate /opt/gate /home/*/gate; do
  if [ -d "$d" ] && { [ -f "$d/g1/index.html" ] || [ -f "$d/index.html" ]; }; then
    SRC="$d"; break
  fi
done
if [ -z "$SRC" ]; then
  SRC=$(find / -maxdepth 6 -type f \( -name index.html -o -name rfq.html \) \
        -path '*g[0-9]*' 2>/dev/null | head -1 | xargs -r dirname | xargs -r dirname)
fi
if [ -z "$SRC" ] || [ ! -d "$SRC" ]; then
  echo "could not find the gate folder -- upload it to /var/www/gate and rerun" >&2
  exit 1
fi
echo "    source: $SRC"
if [ "$(cd "$SRC" && pwd)" != "$WEBROOT" ]; then
  mkdir -p "$WEBROOT"
  cp -r "$SRC"/. "$WEBROOT"/
fi
chown -R www-data:www-data "$WEBROOT" 2>/dev/null || chown -R nginx:nginx "$WEBROOT"
find "$WEBROOT" -type d -exec chmod 0755 {} +
find "$WEBROOT" -type f -exec chmod 0644 {} +
ok "pages in $WEBROOT: $(ls -1 "$WEBROOT" | tr '\n' ' ')"

say "3/8  nginx site"
mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
cat > "$CONF" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN www.$DOMAIN;

    root $WEBROOT;
    index index.html rfq.html;

    add_header X-Robots-Tag "noindex, nofollow" always;
    add_header Cache-Control "no-store" always;

    location / {
        try_files \$uri \$uri/ =404;
    }
}
NGINX
ln -sf "$CONF" "/etc/nginx/sites-enabled/$DOMAIN"
rm -f /etc/nginx/sites-enabled/default
nginx -t >/dev/null
systemctl enable nginx >/dev/null 2>&1 || true
systemctl reload nginx 2>/dev/null || systemctl restart nginx
ok "site enabled, nginx reloaded"

say "4/8  firewall"
if command -v ufw >/dev/null 2>&1; then
  ufw allow 80/tcp  >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
  ok "ufw: 80/443 allowed"
else
  warn "no ufw -- make sure the provider firewall allows 80/443"
fi

say "5/8  certificate"
if certbot certificates 2>/dev/null | grep -q "Certificate Name: $DOMAIN"; then
  ok "certificate already issued for $DOMAIN"
else
  certbot --nginx -d "$DOMAIN" -d "www.$DOMAIN" \
    --agree-tos --no-eff-email --non-interactive --redirect -m "$EMAIL" \
    || warn "certbot failed -- check DNS points here, then rerun this script"
fi

say "6/8  renewal timer"
systemctl enable --now certbot.timer >/dev/null 2>&1 \
  || systemctl enable --now snap.certbot.renew.timer >/dev/null 2>&1 \
  || warn "no certbot timer found -- check 'systemctl list-timers | grep -i certbot'"
if systemctl list-timers --all 2>/dev/null | grep -qi certbot; then
  ok "certbot renewal timer active"
else
  warn "renewal timer not listed"
fi

say "7/8  checks"
[ "$(systemctl is-enabled nginx 2>/dev/null)" = "enabled" ] \
  && ok "nginx enabled on boot" || warn "nginx not enabled on boot"
[ "$(systemctl is-active nginx 2>/dev/null)" = "active" ] \
  && ok "nginx running" || warn "nginx not running"
for h in "$DOMAIN" "www.$DOMAIN"; do
  ip=$(getent hosts "$h" 2>/dev/null | awk '{print $1}' | head -1 || true)
  [ -n "$ip" ] && ok "$h -> $ip" || warn "$h does not resolve yet"
done
certbot renew --dry-run >/dev/null 2>&1 \
  && ok "renewal dry-run passed" || warn "renewal dry-run failed (DNS/port 80?)"

say "8/8  verify over HTTPS"
for p in / /g1/ /g2/; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -L "https://$DOMAIN$p" || echo 000)
  [ "$code" = "200" ] && ok "https://$DOMAIN$p -> $code" \
                      || warn "https://$DOMAIN$p -> $code"
done

cat <<DONE

gate ready. paste these into the panel's Gate URL field:
  https://$DOMAIN/g1/
  https://$DOMAIN/g2/

add another page later:
  sudo mkdir -p $WEBROOT/g3   # upload index.html + its image there
  # no nginx reload, no certbot -- https://$DOMAIN/g3/ works at once

re-run the checks any time:
  sudo sh check-gate.sh $DOMAIN
DONE

