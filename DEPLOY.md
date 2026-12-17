# Deploying RAVAGER on a Linux VPS

Two paths: the installer, or by hand. The installer is one command and does
everything below in the right order.

```bash
git clone <repo> ravager && cd ravager
sudo ./install.sh
```

---

## 1. What `install.sh` does

| Step | Detail |
|---|---|
| Packages | `ca-certificates curl openssl tar gzip certbot`, plus `ufw` or `firewalld` |
| Account | system user `ravager`, no shell, home `/opt/ravager` |
| Layout | `/opt/ravager` (state + phishlets), `/var/log/ravager` |
| Binary | `/usr/local/bin/ravager`, built from source if Go is present |
| Wizard | four questions: domain, landing page, Telegram, two-factor |
| Campaign | retargets the phishlet, registers it, creates three lures, mints an admin password |
| TLS | one Let's Encrypt certificate covering the apex and every phish host |
| Firewall | `80`, `443`, `8443` |
| Service | systemd unit, `Restart=always`, `TimeoutStopSec=25`, certbot deploy hook |
| Output | dashboard URL, username, password, DNS records, lure links |

Re-running is safe. The wizard is skipped once `settings.json` says
`"setup_complete": true`; pass `--force` to run it again and re-issue the
certificate.

## 2. Doing it by hand

Build for the target architecture:

```bash
make linux          # -> ravager-linux-amd64
make arm64          # -> ravager-linux-arm64 (Hetzner ARM, Ampere, Graviton)
```

`CGO_ENABLED=0`, which the Makefile sets, is what makes the binary static. The
result runs on any glibc or musl distro with nothing installed.

```bash
install -d -o ravager -g ravager /opt/ravager/data /var/log/ravager
install -m 0755 ravager-linux-amd64 /usr/local/bin/ravager
install -o ravager -g ravager -m 0644 phishlets/o365-unified.json /opt/ravager/phishlets/
install -o ravager -g ravager -m 0600 settings.example.json /opt/ravager/settings.json
```

Everything the binary reads and writes is relative to its working directory, so
`data/` must sit beside it.

## 3. The wizard

```bash
cd /opt/ravager
sudo -u ravager /usr/local/bin/ravager -setup -phishlet /opt/ravager/phishlets/o365-unified.json
```

It asks for the phishing domain, the landing page, a Telegram bot token and chat
id, and whether to arm two-factor. It then writes the campaign, three lures, an
admin password (bcrypt only, printed once) and a session signing key, exits, and
prints the DNS records to create.

## 4. Certificates

The installer requests one certificate covering the apex and every `phish_sub`
in the phishlet — seventeen names for `o365-unified`. To do it yourself:

```bash
certbot certonly --standalone \
  -d yourdomain.com -d login.yourdomain.com -d outlook.yourdomain.com ...
```

That leaves:

```
/etc/letsencrypt/live/yourdomain.com/fullchain.pem
/etc/letsencrypt/live/yourdomain.com/privkey.pem
```

The proxy re-reads those files when they change, so a renewal needs no restart.
The installer still adds a deploy hook that restarts the service, because the
dashboard certificate is read once at startup.

Ports `80` and `443` must be free and DNS must already resolve to the box, or
issuance fails. HTTP-01 cannot validate a name that does not point here yet.

## 5. Running it

```bash
/usr/local/bin/ravager \
  -proxy-addr :443 \
  -dash-addr :8443 \
  -cert /etc/letsencrypt/live/yourdomain.com/fullchain.pem \
  -key  /etc/letsencrypt/live/yourdomain.com/privkey.pem \
  -dash-cert /etc/letsencrypt/live/yourdomain.com/fullchain.pem \
  -dash-key  /etc/letsencrypt/live/yourdomain.com/privkey.pem \
  -http-redirect \
  -log-file /var/log/ravager/ravager.log
```

The dashboard terminates TLS itself. There is no reverse proxy, no nginx, no
extra process. `-dash-cert` and `-dash-key` must be given together; one without
the other is a startup error.

`https://yourdomain.com:8443` is the dashboard. It answers `303` to `/login`
until a session cookie exists, so the port is safe to expose.

If you would rather not expose it at all, bind loopback and tunnel:

```bash
-dash-addr 127.0.0.1:8081
ssh -L 8081:127.0.0.1:8081 root@your-server
```

## 6. systemd

`/etc/systemd/system/ravager.service`:

```ini
[Unit]
Description=RAVAGER
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ravager
Group=ravager
WorkingDirectory=/opt/ravager
ExecStart=/usr/local/bin/ravager \
  -proxy-addr :443 -dash-addr :8443 \
  -cert /etc/letsencrypt/live/yourdomain.com/fullchain.pem \
  -key  /etc/letsencrypt/live/yourdomain.com/privkey.pem \
  -dash-cert /etc/letsencrypt/live/yourdomain.com/fullchain.pem \
  -dash-key  /etc/letsencrypt/live/yourdomain.com/privkey.pem \
  -http-redirect -log-file /var/log/ravager/ravager.log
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
ReadWritePaths=/opt/ravager /var/log/ravager
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload
systemctl enable --now ravager
systemctl status ravager
tail -f /var/log/ravager/ravager.log
```

`TimeoutStopSec=25` matters: SIGTERM starts a twenty second drain so a restart
mid-capture does not lose the login in flight.

## 7. Firewall

```bash
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 8443/tcp
ufw enable
```

Drop `8443` if the dashboard is bound to loopback and reached through a tunnel.

## 8. DNS

Every name in the certificate needs an `A` record pointing at the VPS. The
wizard prints the exact list. Wildcards are simpler:

```
*.yourdomain.com.   A   YOUR_VPS_IP
yourdomain.com.     A   YOUR_VPS_IP
```

`-dns-addr` (built-in resolver) and `-mdns` only matter for LAN lab work. On a
VPS with public DNS you need neither.

## 9. Signing in

The dashboard is never open. First boot mints an admin password, prints it once,
and stores only a bcrypt hash in `settings.json`. Lost it? Delete
`admin_pass_hash` and restart — a new one is generated and printed again.

With two-factor on, the password step sends a six-digit code to the configured
Telegram chat and no session is issued until it comes back. The session is an
HMAC-signed `HttpOnly` cookie, twelve hours, `Secure` whenever TLS is in play.

## Flag reference

| Flag | Default | What it does |
|---|---|---|
| `-proxy-addr` | `:8080` | Reverse proxy listener |
| `-dash-addr` | `:8081` | Dashboard listener |
| `-cert` / `-key` | — | Proxy TLS pair, repeatable, matched by SNI |
| `-dash-cert` / `-dash-key` | — | Dashboard TLS pair; both or neither |
| `-http-redirect` | `true` | Run `:80` and redirect to HTTPS |
| `-phishlet` | first file in `phishlets/` | Seed phishlet |
| `-domain` | — | Retarget the seed phishlet |
| `-setup` | off | Run the first-run wizard and exit |
| `-log-file` | — | Also write the log to a file, rotating at 64 MiB |
| `-dns-addr` | — | Built-in resolver, empty disables |
| `-dns-ip` | — | Address phish domains resolve to |
| `-mdns` | `true` | Answer mDNS for `.local` domains |
| `-ca` | — | CA cert served at `/ca.crt` |

## Updating

```bash
cd ravager && git pull
make linux
scp ravager-linux-amd64 root@your-server:/usr/local/bin/ravager.new
ssh root@your-server 'chmod +x /usr/local/bin/ravager.new && mv /usr/local/bin/ravager.new /usr/local/bin/ravager && systemctl restart ravager'
```

`data/` and `settings.json` survive. Never overwrite them.
