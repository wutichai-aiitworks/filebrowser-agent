#!/bin/sh
# Installs this (already verified: deploy/verify-release.sh) release. Root.
#
#   ./install.sh            the agent (filebrowser-agent, user fbagent)
#   ./install.sh --hub      fbhub (user fbhub, group fbhub-ctl)
#   ./install.sh --agent --hub
#
# Installs binaries (root:root 0755), units and example configs. Never
# overwrites an existing unit or config (writes <file>.new and says so),
# never starts anything. Next steps are printed at the end.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
agent=0 hub=0
[ $# -eq 0 ] && agent=1
for a in "$@"; do
  case "$a" in
    --agent) agent=1 ;;
    --hub) hub=1 ;;
    *) echo "usage: $0 [--agent] [--hub]" >&2; exit 2 ;;
  esac
done
# The manifest catches a partial or altered extraction.
sha256sum -c --quiet SHA256SUMS

put() { # put SRC DEST MODE: install, or <DEST>.new if DEST differs
  if [ -e "$2" ] && ! cmp -s "$1" "$2"; then
    install -m "$3" -o root -g root "$1" "$2.new"
    echo "kept existing $2 (new version: $2.new)"
  else
    install -m "$3" -o root -g root "$1" "$2"
  fi
}
nologin=$(command -v nologin || echo /usr/sbin/nologin)

if [ $agent -eq 1 ]; then
  id fbagent >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --no-create-home --shell "$nologin" fbagent
  install -m 0755 -o root -g root bin/filebrowser-agent /usr/local/bin/filebrowser-agent
  install -d -m 0755 -o root -g root /etc/filebrowser-agent
  put deploy/agent.toml.example /etc/filebrowser-agent/agent.toml.example 0644
  put deploy/verify-release.sh /usr/local/sbin/filebrowser-agent-verify-release 0755
  put deploy/filebrowser-agent.service /etc/systemd/system/filebrowser-agent.service 0644
fi
if [ $hub -eq 1 ]; then
  getent group fbhub-ctl >/dev/null || groupadd --system fbhub-ctl
  id fbhub >/dev/null 2>&1 || useradd --system -g fbhub-ctl --home-dir /nonexistent --no-create-home --shell "$nologin" fbhub
  install -m 0755 -o root -g root bin/fbhub /usr/local/bin/fbhub
  install -d -m 0755 -o root -g root /etc/fbhub
  install -d -m 0700 -o fbhub /var/lib/fbhub
  put deploy/hub.toml.example /etc/fbhub/hub.toml.example 0644
  put deploy/fbhub.service /etc/systemd/system/fbhub.service 0644
fi
command -v systemctl >/dev/null && systemctl daemon-reload 2>/dev/null || true

echo "installed $(cat VERSION)"
if [ $agent -eq 1 ]; then cat <<MSG
agent next steps:
  1. filebrowser-agent enroll 'fbe1.…'   (token from filebrowser: Settings > Agents)
  2. add [[roots]] (and [sandbox] landlock = "required") to /etc/filebrowser-agent/agent.toml;
     list rw roots in a ReadWritePaths= drop-in; set IPAddressAllow= to the hub address
  3. approve in filebrowser, then: systemctl enable --now filebrowser-agent
MSG
fi
if [ $hub -eq 1 ]; then cat <<MSG
hub next steps:
  1. runuser -u fbhub -- fbhub keygen
  2. write /etc/fbhub/hub.toml (from hub.toml.example); set IPAddressAllow= in the unit
  3. usermod -aG fbhub-ctl <filebrowser user>; systemctl enable --now fbhub
MSG
fi
