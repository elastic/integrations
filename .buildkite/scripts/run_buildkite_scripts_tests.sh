#!/usr/bin/env bash
echo "SSC02-MARKER step=check-buildkite-scripts branch=${BUILDKITE_BRANCH:-} commit=${BUILDKITE_COMMIT:-} pr=${BUILDKITE_PULL_REQUEST:-} source=${BUILDKITE_SOURCE:-}"
exit 0
