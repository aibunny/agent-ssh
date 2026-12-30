#!/usr/bin/env bash
# Rewrite the Homebrew formula's version, URLs and checksums from a release's SHA256SUMS.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <version> <SHA256SUMS file>" >&2
  exit 1
fi

version="$1"
sums="$2"
formula="$(dirname "$0")/../Formula/agent-ssh.rb"
base="https://github.com/aibunny/agent-ssh/releases/download/v#{version}"

pairs=""
for target in aarch64-apple-darwin x86_64-apple-darwin \
  aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu; do
  sha="$(awk -v f="agent-ssh-${target}.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$sums")"
  if ! [[ "$sha" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: no single SHA-256 for ${target} in ${sums}" >&2
    exit 1
  fi
  pairs="${pairs}${target}=${sha} "
done

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

awk -v version="$version" -v base="$base" -v pairs="$pairs" '
  BEGIN {
    n = split(pairs, list, " ")
    for (i = 1; i <= n; i++) { split(list[i], kv, "="); sha[kv[1]] = kv[2] }
  }
  /^  version "/ { sub(/".*"/, "\"" version "\""); versions++ }
  /^ +url ".*\/releases\/download\// {
    for (t in sha) if (index($0, "agent-ssh-" t ".tar.gz")) {
      sub(/".*"/, "\"" base "/agent-ssh-" t ".tar.gz\"")
      target = t
    }
  }
  /^ +sha256 "/ && target != "" { sub(/".*"/, "\"" sha[target] "\""); target = ""; done++ }
  { print }
  END { if (versions != 1 || done != n) exit 1 }
' "$formula" > "$tmp" || { echo "error: ${formula} does not have the expected layout" >&2; exit 1; }

cat "$tmp" > "$formula"
