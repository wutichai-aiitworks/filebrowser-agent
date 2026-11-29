#!/bin/sh
# Runs inside a container booted with systemd as PID 1 (see
# scripts/linux-check.sh). Installs both binaries with the shipped, hardened
# units (only IPAddressAllow is pointed at loopback), enrolls an agent with
# landlock = "required", and drives a read and a write through fbhub. Proves
# the units' syscall filter and sandbox don't break the real services.
set -eu
B=/target/debug
install -m 0755 "$B/fbhub" "$B/filebrowser-agent" /usr/local/bin/
groupadd --system fbhub-ctl
useradd --system -g fbhub-ctl -s /usr/sbin/nologin fbhub
useradd --system -s /usr/sbin/nologin fbagent

install -d -m 0700 -o fbhub /var/lib/fbhub
install -d -m 0755 /etc/fbhub /etc/filebrowser-agent
runuser -u fbhub -- fbhub keygen --key /var/lib/fbhub/hub.key >/dev/null
cat > /etc/fbhub/hub.toml <<TOML
key = "/var/lib/fbhub/hub.key"
listen = "127.0.0.1:8443"
allow = ["127.0.0.0/8"]
state = "/var/lib/fbhub/state.json"
heartbeat_secs = 2
[control]
socket = "/run/fbhub/control.sock"
allow_uids = [0]
TOML
chmod 0644 /etc/fbhub/hub.toml
for u in fbhub filebrowser-agent; do
  sed 's/^IPAddressAllow=.*/IPAddressAllow=localhost/' "/src/deploy/$u.service" > "/etc/systemd/system/$u.service"
done
systemctl daemon-reload
systemctl start fbhub
S="--socket /run/fbhub/control.sock"
for i in $(seq 1 50); do [ -S /run/fbhub/control.sock ] && break; sleep 0.2; done

T=$(fbhub token web-1 $S | awk '/^enrollment:/{print $2}')
install -d -m 0700 /var/lib/filebrowser-agent
filebrowser-agent enroll "$T" --key /var/lib/filebrowser-agent/agent.key \
  --config /etc/filebrowser-agent/agent.toml > /tmp/enroll.txt
ID=$(awk '/^agent id:/{print $3}' /tmp/enroll.txt)
FP=$(awk '/^fingerprint:/{print $2}' /tmp/enroll.txt)
chown -R fbagent: /var/lib/filebrowser-agent

install -d -m 0755 /srv/data
install -d -m 0755 -o fbagent /srv/www
echo hello > /srv/data/a.txt
cat >> /etc/filebrowser-agent/agent.toml <<TOML

[[roots]]
name = "data"
path = "/srv/data"

[[roots]]
name = "www"
path = "/srv/www"
mode = "rw"

[sandbox]
landlock = "required"
TOML
install -d /etc/systemd/system/filebrowser-agent.service.d
printf '[Service]\nReadWritePaths=/srv/www\n' > /etc/systemd/system/filebrowser-agent.service.d/rw.conf
fbhub approve "$ID" "$FP" $S >/dev/null
systemctl daemon-reload
systemctl start filebrowser-agent

for i in $(seq 1 100); do fbhub agents $S | grep -q "$ID" && break; sleep 0.2; done
fbhub agents $S | grep -q "$ID" || { journalctl -u filebrowser-agent --no-pager | tail -20; exit 1; }
journalctl -u filebrowser-agent --no-pager | grep -q 'landlock (abi [0-9]*, full)' \
  || { echo "agent not fully sandboxed"; journalctl -u filebrowser-agent --no-pager | tail -5; exit 1; }
fbhub ls "$ID" /data $S | grep -q ' a.txt$'
fbhub mkdir "$ID" /www/made-by-hub $S >/dev/null
test -d /srv/www/made-by-hub
[ "$(stat -c %U /srv/www/made-by-hub)" = fbagent ]
if fbhub mkdir "$ID" /data/nope $S 2>/dev/null; then echo "ro root accepted a write"; exit 1; fi
for u in fbhub filebrowser-agent; do
  [ "$(systemctl is-active $u)" = active ] || { echo "$u not active"; exit 1; }
  [ "$(systemctl show -p NRestarts --value $u)" = 0 ] || { echo "$u restarted"; exit 1; }
done
echo "units: $(systemctl show -p ProtectSystem --value filebrowser-agent) ProtectSystem, $(systemctl show -p SystemCallFilter --value filebrowser-agent | wc -w) syscall filter entries"
echo SMOKE-OK
