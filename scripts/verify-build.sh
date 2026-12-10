#!/usr/bin/env bash
# ABOUTME: Builds and tests the module for the weekly Dependencies workflow, capturing the result honestly.
# ABOUTME: Writes `ok` (true/false) and the last 40 lines of output as `log` to $GITHUB_OUTPUT.
set -uo pipefail

# Capture the build+test result instead of swallowing it with `|| true`. The
# outcome drives the draft flag and the PR body in the workflow.
log=$( { go build ./... && go test ./...; } 2>&1 )
code=$?
echo "$log"

if [ "$code" -eq 0 ]; then
	echo "ok=true" >> "$GITHUB_OUTPUT"
else
	echo "ok=false" >> "$GITHUB_OUTPUT"
fi

# A random delimiter: the log is upstream-controlled output, so a fixed marker
# could be echoed by a test to end the value early and append its own outputs
# (an "ok=true" after it would open a broken bump as a green PR).
delim="VERIFY_EOF_$(openssl rand -hex 16)"
{
	echo "log<<$delim"
	echo "$log" | tail -40
	echo "$delim"
} >> "$GITHUB_OUTPUT"
