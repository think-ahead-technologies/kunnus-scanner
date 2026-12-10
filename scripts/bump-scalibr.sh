#!/usr/bin/env bash
# ABOUTME: Bumps osv-scalibr to upstream HEAD and tidies go.mod for the weekly Dependencies workflow.
# ABOUTME: Writes `commit`, `short_commit` (12 chars), the bump's `branch`, and `changed` (whether go.mod/go.sum moved) to $GITHUB_OUTPUT.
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
# Main may already carry this commit (a merged bump, or a manual one). Then
# there is nothing to build or open, and the workflow skips the rest.
if git diff --quiet -- go.mod go.sum; then
	echo "changed=false" >> "$GITHUB_OUTPUT"
	echo "::notice::main already carries osv-scalibr ${latest_commit:0:12}; nothing to bump"
else
	echo "changed=true" >> "$GITHUB_OUTPUT"
fi
