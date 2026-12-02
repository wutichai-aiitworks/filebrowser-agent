#!/bin/sh
# Prints the image tag main-ci.yml publishes for this commit
# (byte-for-byte the same rule as that step, so the tags always match): tag build -> the tag; main or detached -> sha-<short>;
# any other branch -> <branch-slug>-<short>.
set -e
SHORT_SHA="$(echo "${CI_COMMIT_SHA:?CI_COMMIT_SHA is required}" | cut -c1-7)"
BRANCH="${CI_COMMIT_BRANCH:-}"
BRANCH_SLUG="$(echo "${BRANCH}" | tr '[:upper:]' '[:lower:]' | sed 's#[^a-z0-9_.-]#-#g' | sed 's#-\\{2,\\}#-#g' | sed 's#^-##; s#-$##')"
if [ -n "${CI_COMMIT_TAG:-}" ]; then
  echo "${CI_COMMIT_TAG}"
elif [ "${BRANCH}" = "main" ] || [ -z "${BRANCH_SLUG}" ]; then
  echo "sha-${SHORT_SHA}"
else
  echo "${BRANCH_SLUG}-${SHORT_SHA}"
fi
