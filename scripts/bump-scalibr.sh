#!/usr/bin/env bash
# ABOUTME: Bumps osv-scalibr to upstream HEAD and tidies go.mod for the weekly Dependencies workflow.
# ABOUTME: Writes the resolved commit SHA to $GITHUB_OUTPUT as `commit` (full) and `short_commit` (12 chars), plus the bump's `branch`.
set -euo pipefail

latest_commit=$(git ls-remote https://github.com/google/osv-scalibr.git HEAD | cut -f1)
echo "updating osv-scalibr to $latest_commit"
go get github.com/google/osv-scalibr@"$latest_commit"
go mod tidy
echo "commit=$latest_commit" >> "$GITHUB_OUTPUT"
echo "short_commit=${latest_commit:0:12}" >> "$GITHUB_OUTPUT"
# One branch per upstream scalibr commit, so a re-run against an unchanged
# upstream HEAD finds the same branch (and its PR) instead of opening another.
echo "branch=bot/update-scalibr-${latest_commit:0:12}" >> "$GITHUB_OUTPUT"
