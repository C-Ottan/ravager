#!/bin/sh
# RAVAGER gate VPS health check -- read-only, changes nothing.
#
#   sudo sh check-gate.sh meridian-check.live
#
# Prints one line per check and exits non-zero if anything is wrong.
set -e

DOMAIN="${1:-meridian-check.live}"
WEBROOT="/var/www/gate"
FAIL=0

ok()   { printf '  [ok] %s\n' "$1"; }
bad()  { printf '  [!!] %s\n' "$1"; FAIL=1; }

printf '\n== gate check: %s ==\n\n' "$DOMAIN"

# 1. nginx present, enabled, running
if command -v nginx >/dev/null 2>&1; then ok "nginx installed"; else bad "nginx not installed"; fi
[ "$(systemctl is-enabled nginx 2>/dev/null)" = "enabled" ] \
  && ok "nginx enabled on boot" || bad "nginx not enabled on boot"
[ "$(systemctl is-active nginx 2>/dev/null)" = "active" ] \
  && ok "nginx running" || bad "nginx not running"

# 2. the site file and its root
CONF="/etc/nginx/sites-available/$DOMAIN"
if [ -f "$CONF" ]; then ok "site config $CONF"; else bad "site config missing: $CONF"; fi
if [ -L "/etc/nginx/sites-enabled/$DOMAIN" ]; then ok "site enabled"; else bad "site not enabled"; fi
if nginx -t >/dev/null 2>&1; then ok "nginx config valid"; else bad "nginx config invalid"; fi

# 3. pages on disk
if [ -d "$WEBROOT" ]; then
  ok "webroot $WEBROOT: $(ls -1 "$WEBROOT" | tr '\n' ' ')"
  for d in "$WEBROOT"/g*/; do
    [ -d "$d" ] || continue
    if [ -f "$d/index.html" ] || [ -f "$d/rfq.html" ]; then
      ok "page $(basename "$d") has an entry file"
    else
      bad "page $(basename "$d") has no index.html / rfq.html"
    fi
  done
else
  bad "webroot missing: $WEBROOT"
fi

# 4. DNS
for h in "$DOMAIN" "www.$DOMAIN"; do
  ip=$(getent hosts "$h" 2>/dev/null | awk '{print $1}' | head -1 || true)
  [ -n "$ip" ] && ok "$h -> $ip" || bad "$h does not resolve"
done

# 5. certificate + expiry
if certbot certificates 2>/dev/null | grep -q "Certificate Name: $DOMAIN"; then
  ok "certificate issued"
  end=$(certbot certificates 2>/dev/null | awk -v d="$DOMAIN" \
        '$0 ~ "Certificate Name: "d {f=1} f && /Expiry Date:/ {print; exit}')
  [ -n "$end" ] && ok "  $end"
else
  bad "no certificate for $DOMAIN"
fi

# 6. renewal timer
if systemctl list-timers --all 2>/dev/null | grep -qi certbot; then
  ok "certbot renewal timer active"
else
  bad "no certbot renewal timer"
fi

# 7. HTTPS answers
for p in /gate/ /gate/g1/ /gate/g2/; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -L "https://$DOMAIN$p" || echo 000)
  [ "$code" = "200" ] && ok "https://$DOMAIN$p -> $code" \
                      || bad "https://$DOMAIN$p -> $code"
done

# 8. headers
hdr=$(curl -sI -L "https://$DOMAIN/gate/g1/" 2>/dev/null || true)
echo "$hdr" | grep -qi 'x-robots-tag' \
  && ok "X-Robots-Tag present" || bad "X-Robots-Tag missing"

printf '\n'
if [ "$FAIL" = "0" ]; then
  echo "all checks passed"
else
  echo "some checks failed -- see [!!] above"
  exit 1
fi

