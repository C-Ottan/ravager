#!/bin/sh
# RAVAGER gate VPS setup -- nginx + Let's Encrypt for the hosted gate pages.
# Run as root on the gate VPS:  sh setup-gate.sh meridian-check.live
set -e

DOMAIN="${1:-meridian-check.live}"
WEBROOT="/var/www/gate"

say() { printf '\n==> %s\n' "$1"; }

say "installing nginx + certbot"
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq nginx certbot python3-certbot-nginx
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q nginx certbot python3-certbot-nginx
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q nginx certbot python3-certbot-nginx
fi

# Anything already holding :80 (a leftover ravager, apache) breaks certbot.
if command -v systemctl >/dev/null 2>&1; then
  systemctl stop ravager >/dev/null 2>&1 || true
fi

say "locating the uploaded gate pages"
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
  echo "could not find the gate folder -- put it at /var/www/gate and rerun" >&2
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
echo "    pages:"
ls -1 "$WEBROOT"

say "writing the nginx site"
CONF="/etc/nginx/sites-available/$DOMAIN"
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
nginx -t
systemctl enable nginx >/dev/null 2>&1 || true
systemctl reload nginx || systemctl restart nginx

say "issuing the certificate"
certbot --nginx -d "$DOMAIN" -d "www.$DOMAIN" \
  --agree-tos --no-eff-email --non-interactive --redirect \
  -m "${RAVAGER_EMAIL:-htcanary@proton.me}" || {
    echo "certbot failed -- check DNS points at this box, then rerun:" >&2
    echo "  certbot --nginx -d $DOMAIN -d www.$DOMAIN" >&2
  }

say "verifying"
for p in / /g1/ /g2/; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -L "https://$DOMAIN$p" || echo 000)
  echo "    https://$DOMAIN$p -> $code"
done
echo
echo "gate ready. paste these into the panel's Gate URL field:"
echo "  https://$DOMAIN/g1/"
echo "  https://$DOMAIN/g2/"

