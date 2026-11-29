#!/bin/sh
# Runs inside the CI image with /dist (a fresh release) and /keys mounted:
# verification must accept only the genuine, untampered tarball, and
# install.sh must install cleanly, idempotently, without clobbering edits.
set -eu
T=$(ls /dist/filebrowser-agent-*-linux-*.tar.gz | head -1)
V=/src/deploy/verify-release.sh
w=$(mktemp -d)
sh $V "$T" /keys/signers >/dev/null 2>&1 || { echo "genuine release refused"; exit 1; }
cp "$T" "$w/t.tar.gz"; cp "$T.sig" "$w/t.tar.gz.sig"; printf x >> "$w/t.tar.gz"
if sh $V "$w/t.tar.gz" /keys/signers >/dev/null 2>&1; then echo "tampered tarball accepted"; exit 1; fi
if sh $V "$T" /keys/other-signers >/dev/null 2>&1; then echo "wrong signer accepted"; exit 1; fi
cp "$T" "$w/u.tar.gz"; cp /keys/other.sig "$w/u.tar.gz.sig"
if sh $V "$w/u.tar.gz" /keys/signers >/dev/null 2>&1; then echo "foreign signature accepted"; exit 1; fi
echo "verify: genuine accepted; tampered, wrong signer, foreign signature refused"

tar -xzf "$T" -C "$w"
d=$(ls -d "$w"/filebrowser-agent-*/)
"$d/install.sh" --agent --hub >/dev/null
[ "$(filebrowser-agent version)" = "$(cat "$d/VERSION")" ]
fbhub version >/dev/null
id fbagent >/dev/null && id fbhub >/dev/null && getent group fbhub-ctl >/dev/null
[ "$(stat -c '%U:%G %a' /usr/local/bin/filebrowser-agent)" = "root:root 755" ]
[ "$(stat -c '%U %a' /var/lib/fbhub)" = "fbhub 700" ]
systemd-analyze verify /etc/systemd/system/filebrowser-agent.service /etc/systemd/system/fbhub.service
"$d/install.sh" --agent --hub >/dev/null
ls /etc/systemd/system/*.new /etc/filebrowser-agent/*.new 2>/dev/null && { echo "re-run created .new files"; exit 1; }
echo "# local edit" >> /etc/systemd/system/filebrowser-agent.service
"$d/install.sh" --agent >/dev/null
[ -f /etc/systemd/system/filebrowser-agent.service.new ] && grep -q 'local edit' /etc/systemd/system/filebrowser-agent.service
# A partial or altered extraction fails the internal manifest.
echo x >> "$d/deploy/fbhub.service"
if "$d/install.sh" --hub >/dev/null 2>&1; then echo "altered extraction installed"; exit 1; fi
echo "install: binaries, users, units ok; idempotent; edits kept (.new); manifest enforced"
# P5: an SBOM per binary, covered by the manifest (and so the signature).
for b in filebrowser-agent fbhub; do
  s="$d/sbom/$b.cdx.json"
  grep -q '"bomFormat": *"CycloneDX"' "$s" || { echo "$b: no CycloneDX SBOM"; exit 1; }
  grep -q '"name": *"rustls"' "$s" || { echo "$b: SBOM lacks dependencies"; exit 1; }
  grep -q "sbom/$b.cdx.json" "$d/SHA256SUMS" || { echo "$b: SBOM not in the manifest"; exit 1; }
done
echo "sbom: CycloneDX 1.5 for both binaries, in the signed manifest"
echo PACKAGE-OK
