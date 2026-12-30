#!/bin/bash
echo "SSC02-MARKER step=publish-benchmarks pr=${BUILDKITE_PULL_REQUEST:-} github_token_env=$([ -n "${GITHUB_TOKEN:-}" ] && echo present || echo absent)"
exit 0
