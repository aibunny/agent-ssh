#!/usr/bin/env bash
# Test `agent-ssh setup` on a disposable Linux machine. It creates accounts and changes sudoers.
set -euo pipefail

[ "${CI:-}" = true ] || { echo "error: run this in CI only; it changes the system" >&2; exit 1; }

source_bin="$(realpath "$1")"
bin=/opt/agent-ssh/agent-ssh
agent=test-agent

as_agent() { sudo -u "$agent" "$@"; }
broker() { as_agent sudo -n -u agent-ssh "$bin" "$@"; }
refused() {
  if "$@" >/dev/null 2>&1; then
    echo "error: must be refused: $*" >&2
    exit 1
  fi
}

sudo useradd --create-home "$agent"
sudo "$source_bin" setup "$agent"

broker config validate | grep -q 'the broker has its own account'
broker hosts show example >/dev/null
sudo "$bin" audit --limit 5 | grep -q "${agent}/cli"

for command in "approval list" audit "init --output /tmp/x.toml" pause resume "setup ${agent}" "--config /tmp/x.toml hosts list"; do
  # shellcheck disable=SC2086
  refused broker $command
done
refused as_agent cat /etc/agent-ssh/agent-ssh.toml
refused as_agent ls /var/lib/agent-ssh
refused as_agent sudo -n -u agent-ssh /bin/sh -c id
refused as_agent sudo -n "$bin" approval list

# What root writes must stay readable for the broker's account.
sudo "$bin" pause --note maintenance
refusal="$(broker run --server example --cmd uptime 2>&1 || true)"
grep -q 'paused.*maintenance' <<<"$refusal"
sudo "$bin" resume
broker run --server example --cmd uptime | grep -q Permitted
echo "isolation works"
