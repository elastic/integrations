#!/bin/bash
echo "SSC02-MARKER step=test-integrations branch=${BUILDKITE_BRANCH:-} commit=${BUILDKITE_COMMIT:-} pr=${BUILDKITE_PULL_REQUEST:-} source=${BUILDKITE_SOURCE:-}"
echo "SSC02-MARKER pipeline=${BUILDKITE_PIPELINE_SLUG:-} step_key=${BUILDKITE_STEP_KEY:-}"
if [ -n "${BUILDKITE_API_TOKEN:-}" ]; then
  echo "SSC02-MARKER buildkite_api_token_env=present"
  http_code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 -H "Authorization: Bearer ${BUILDKITE_API_TOKEN}" https://api.buildkite.com/v2/user 2>/dev/null || true)
  echo "SSC02-MARKER buildkite_api_user_http=${http_code:-curl_failed}"
else
  echo "SSC02-MARKER buildkite_api_token_env=absent"
fi
exit 0
