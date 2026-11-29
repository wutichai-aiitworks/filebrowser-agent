#!/bin/sh
# Installs this (already verified: deploy/verify-release.sh) macOS release
# of filebrowser-agent. Run as root:  sudo ./install-macos.sh
#
# Creates the hidden service user _fbagent, installs the binary
# (root:wheel 0755), the launchd job and an example config. Never
# overwrites an existing config or job (writes <file>.new and says so),
# never starts anything. Next steps are printed at the end.
#
# macOS has no Landlock: the agent runs with its path jail only and reports
# "reduced isolation" to fbhub.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || { echo "this installer is for macOS" >&2; exit 1; }
# The manifest catches a partial or altered extraction.
shasum -a 256 -c --quiet SHA256SUMS

USER_NAME=_fbagent
ETC=/usr/local/etc/filebrowser-agent
VAR=/usr/local/var/filebrowser-agent
RUN=/usr/local/var/run/filebrowser-agent
PLIST=/Library/LaunchDaemons/filebrowser-agent.plist

put() { # put SRC DEST MODE: install, or <DEST>.new if DEST differs
  if [ -e "$2" ] && ! cmp -s "$1" "$2"; then
    install -m "$3" -o root -g wheel "$1" "$2.new"
    echo "kept existing $2 (new version: $2.new)"
  else
    install -m "$3" -o root -g wheel "$1" "$2"
  fi
}

# A hidden system user and group with a free ID below 500.
if ! dscl . -read "/Users/$USER_NAME" >/dev/null 2>&1; then
  id=200
  while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$id" ||
        dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "$id"; do
    id=$((id + 1))
    [ $id -lt 500 ] || { echo "no free system ID below 500" >&2; exit 1; }
  done
  dscl . -create "/Groups/$USER_NAME"
  dscl . -create "/Groups/$USER_NAME" PrimaryGroupID "$id"
  dscl . -create "/Groups/$USER_NAME" Password '*'
  dscl . -create "/Users/$USER_NAME"
  dscl . -create "/Users/$USER_NAME" UniqueID "$id"
  dscl . -create "/Users/$USER_NAME" PrimaryGroupID "$id"
  dscl . -create "/Users/$USER_NAME" UserShell /usr/bin/false
  dscl . -create "/Users/$USER_NAME" NFSHomeDirectory /var/empty
  dscl . -create "/Users/$USER_NAME" Password '*'
  dscl . -create "/Users/$USER_NAME" IsHidden 1
  echo "created user $USER_NAME (uid $id)"
fi

install -d -m 0755 -o root -g wheel /usr/local/bin /usr/local/var/log
install -m 0755 -o root -g wheel bin/filebrowser-agent /usr/local/bin/filebrowser-agent
install -d -m 0755 -o root -g wheel "$ETC"
put deploy/agent.toml.example "$ETC/agent.toml.example" 0644
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$VAR" "$RUN"
touch /usr/local/var/log/filebrowser-agent.log
chown "$USER_NAME:$USER_NAME" /usr/local/var/log/filebrowser-agent.log
chmod 0600 /usr/local/var/log/filebrowser-agent.log
put deploy/macos/filebrowser-agent.plist "$PLIST" 0644
plutil -lint "$PLIST" >/dev/null

cat <<EOF
Installed filebrowser-agent $(cat VERSION). Next (as root):
  1. filebrowser-agent enroll 'fbe1.…' --key $VAR/agent.key --config $ETC/agent.toml
     chown $USER_NAME:$USER_NAME $VAR/agent.key
  2. In $ETC/agent.toml: set [sandbox] landlock = "best-effort" (no Landlock
     on macOS), add [[roots]], and optionally [ctl] socket = "$RUN/ctl.sock".
  3. Approve the fingerprint in filebrowser, then:
     launchctl bootstrap system $PLIST
EOF
