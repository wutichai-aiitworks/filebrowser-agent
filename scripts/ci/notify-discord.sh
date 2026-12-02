#!/bin/sh
# Discord embed used by Woodpecker. Step outcome comes from .ci-status/<step>:
#   missing file -> skipped, "success" -> pass, anything else (including "running") -> fail.
# NOTIFY_SCOPE selects which lines this workflow reports: test, sonar, build, deploy, pipeline.
set -e

: "${DISCORD_WEBHOOK:?DISCORD_WEBHOOK is required}"
: "${IMAGE_NAME:?IMAGE_NAME is required}"
: "${VERSION:?VERSION is required}"
: "${TAGS_MD:?TAGS_MD is required}"
: "${PLATFORMS_MD:?PLATFORMS_MD is required}"

HEADING_NAME="${HEADING_NAME:-filebrowser-agent}"
NOTIFY_SCOPE="${NOTIFY_SCOPE:-build}"
SCOPE_LABEL="${NOTIFY_SCOPE}"
case "$NOTIFY_SCOPE" in
  pipeline|main-ci|full)
    SCOPE_LABEL="pipeline"
    ;;
esac
SHORT_SHA="$(echo "${CI_COMMIT_SHA}" | cut -c1-7)"
BUILD_NO="${CI_PIPELINE_NUMBER:-n/a}"
RUN_URL="${CI_PIPELINE_URL:-${CI_BUILD_LINK}}"
COMMIT_URL="${CI_COMMIT_LINK:-${CI_REPO_LINK}/commit/${CI_COMMIT_SHA}}"
TS="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
WORKFLOW="${CI_WORKFLOW_NAME:-pipeline}"
# Several images: IMAGES_MD lists them (markdown); default is IMAGE_NAME.
[ -n "${IMAGES_MD:-}" ] || IMAGES_MD="\`${IMAGE_NAME}\`"

line_for() {
  label="$1"
  key="$2"
  file=".ci-status/${key}"
  if [ ! -f "$file" ]; then
    icon="⏭️ skipped"
  else
    state="$(tr -d '[:space:]' < "$file")"
    if [ "$state" = "success" ]; then
      icon="✅"
    else
      icon="❌"
    fi
  fi
  printf '%-10s %s' "$label" "$icon"
}

add_line() {
  if [ -z "${FLOW:-}" ]; then
    FLOW="$1"
  else
    FLOW="${FLOW}\n$1"
  fi
}

add_line "$(printf '%-10s %s' checkout '✅')"
case "$NOTIFY_SCOPE" in
  test)
    add_line "$(line_for test test)"
    ;;
  sonar)
    add_line "$(line_for sonar sonar)"
    ;;
  deploy)
    add_line "$(line_for deploy deploy)"
    ;;
  pipeline|main-ci|full)
    add_line "$(line_for test test)"
    add_line "$(line_for lint lint)"
    add_line "$(line_for deny deny)"
    add_line "$(line_for gitleaks gitleaks)"
    add_line "$(line_for units units)"
    add_line "$(line_for sonar sonar)"
    add_line "$(line_for trivy trivy)"
    add_line "$(line_for build build)"
    add_line "$(line_for publish publish)"
    if [ -f .ci-status/deploy ]; then
      add_line "$(line_for deploy deploy)"
    fi
    ;;
  *)
    add_line "$(line_for build build)"
    add_line "$(line_for publish publish)"
    ;;
esac

COLOR=5763719
HEADING="${HEADING_NAME} ${SCOPE_LABEL} succeeded"
case "$FLOW" in
  *"❌"*)
    COLOR=15548997
    HEADING="${HEADING_NAME} ${SCOPE_LABEL} failed"
    ;;
esac

# curl image runs as a non-root user. .ci-status is created by an earlier
# root step, so the payload goes to /tmp, which this user can write.
cat > /tmp/discord-payload.json <<EOF
{
  "embeds": [
    {
      "title": "${HEADING}",
      "description": "\`\`\`\n${FLOW}\n\`\`\`",
      "color": ${COLOR},
      "fields": [
        { "name": "Project", "value": "${CI_REPO_NAME}", "inline": true },
        { "name": "Branch", "value": "${CI_COMMIT_BRANCH:-unknown}", "inline": true },
        { "name": "Triggered by", "value": "${CI_COMMIT_AUTHOR}", "inline": true },
        { "name": "Image", "value": "${IMAGES_MD}", "inline": false },
        { "name": "Tags", "value": "${TAGS_MD}", "inline": true },
        { "name": "Platforms", "value": "${PLATFORMS_MD}", "inline": true },
        { "name": "Commit", "value": "[\`${SHORT_SHA}\`](${COMMIT_URL})", "inline": true },
        { "name": "Pipeline", "value": "[#${BUILD_NO}](${RUN_URL}) · \`${WORKFLOW}\`", "inline": true }
      ],
      "footer": { "text": "Woodpecker CI" },
      "timestamp": "${TS}"
    }
  ]
}
EOF

curl -fsS -X POST "${DISCORD_WEBHOOK}" \
  -H "Content-Type: application/json" \
  --data-binary @/tmp/discord-payload.json
