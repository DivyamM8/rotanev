#!/bin/sh
# Sign in as the scan account and print the session cookie value.
# Usage: login.sh BASE_URL PASSWORD USER_AGENT
set -eu
base=$1 password=$2 agent=$3
jar=$(mktemp)
token=$(curl -sf -A "$agent" -c "$jar" -b "$jar" "$base/login" \
  | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -n1)
curl -sf -o /dev/null -A "$agent" -c "$jar" -b "$jar" \
  --data-urlencode "csrf_token=$token" --data-urlencode "username=scanner" \
  --data-urlencode "password=$password" "$base/login"
awk '$6 == "rotanev_session" { print $7 }' "$jar"
rm -f "$jar"
