#!/usr/bin/env bash
# Run the broker as its own OS account, so the agent cannot read its config, keys or audit log.
set -euo pipefail
umask 022

die() {
  echo "error: $*" >&2
  exit 1
}

account=agent-ssh
home=/var/lib/agent-ssh
bin_dir=/opt/agent-ssh
bin="${bin_dir}/agent-ssh"
etc=/etc/agent-ssh
config="${etc}/agent-ssh.toml"
sudoers=/etc/sudoers.d/agent-ssh

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || die "usage: $0 <agent-user> [path-to-agent-ssh-binary]"
[ "$(id -u)" -eq 0 ] || die "run this as root"

agent_user="$1"
source_bin="${2:-$(command -v agent-ssh || true)}"

# The name is written into sudoers, so keep it to characters that need no escaping.
[[ "$agent_user" =~ ^[A-Za-z_][A-Za-z0-9._-]*$ ]] && [ "$agent_user" != ALL ] ||
  die "unsupported user name: ${agent_user}"
id "$agent_user" >/dev/null 2>&1 || die "user ${agent_user} does not exist"
[ "$(id -u "$agent_user")" -ne 0 ] || die "the agent user must not be root"
[ "$agent_user" != "$account" ] || die "the agent user must not be ${account}"
if id -nG "$agent_user" | tr ' ' '\n' | grep -qx "$account"; then
  die "${agent_user} is in the ${account} group and could read the broker's config"
fi
[ -n "$source_bin" ] && [ -f "$source_bin" ] || die "agent-ssh binary not found; pass its path"
[ -d /etc/sudoers.d ] || die "install sudo first"
command -v visudo >/dev/null || die "install sudo first"

if ! id "$account" >/dev/null 2>&1; then
  [ "$(uname -s)" = Linux ] ||
    die "create a service account and group named ${account} (home ${home}, shell /usr/bin/false), then run this again"
  group_opt=--user-group
  if getent group "$account" >/dev/null; then
    group_opt="--gid=${account}"
  fi
  useradd --system "$group_opt" --home-dir "$home" --no-create-home \
    --shell /usr/sbin/nologin "$account"
fi
[ "$(id -gn "$account")" = "$account" ] || die "the primary group of ${account} must be ${account}"
[ "$(id -u "$agent_user")" -ne "$(id -u "$account")" ] || die "${agent_user} and ${account} share a uid"

# Never point sudo at the source: a Homebrew prefix is user-writable.
mkdir -p "$bin_dir" "$etc" "$home"
chown 0:0 "$bin_dir"
chmod 0755 "$bin_dir"
if ! [ "$source_bin" -ef "$bin" ]; then
  install -o 0 -g 0 -m 0755 "$source_bin" "$bin"
fi
chown 0:0 "$bin"
chmod 0755 "$bin"

chown "0:${account}" "$etc"
chmod 0750 "$etc"
chown "${account}:${account}" "$home"
chmod 0700 "$home"

config_tmp=""
sudoers_tmp=""
trap 'rm -f "$config_tmp" "$sudoers_tmp"' EXIT

if [ ! -e "$config" ]; then
  config_tmp="$(mktemp "${config}.XXXXXX")"
  cat >"$config_tmp" <<CONFIG
[broker]
audit_log_path = "${home}/audit.jsonl"

[commands.diagnose]
rules = ["df [-h]", "uptime"]

[servers.example]
host = "server.example.com"
user = "deploy"
environment = "staging"
auth_method = "key"
allow_commands = ["diagnose"]
CONFIG
  mv "$config_tmp" "$config"
fi
chown "0:${account}" "$config"
chmod 0640 "$config"

# Only root-owned directories: the broker runs ssh from this PATH.
secure_path=/usr/sbin:/usr/bin:/sbin:/bin
if [ "$(uname -s)" = Linux ]; then
  secure_path="/usr/local/sbin:/usr/local/bin:${secure_path}"
fi

# sudo skips files in sudoers.d whose name contains a dot, so the draft is inert.
sudoers_tmp="$(mktemp "${sudoers}.XXXXXX")"
cat >"$sudoers_tmp" <<SUDOERS
# Written by setup-isolation.sh
Defaults>${account} env_reset, always_set_home, !env_keep, secure_path="${secure_path}"
${agent_user} ALL=(${account}) NOPASSWD: NOSETENV: ${bin}
SUDOERS
chmod 0440 "$sudoers_tmp"
visudo -cf "$sudoers_tmp" >/dev/null || die "generated sudoers file is invalid"
mv "$sudoers_tmp" "$sudoers"

if sudo -l -U "$agent_user" |
  grep -Eq '^[[:space:]]*\((ALL|root)[^)]*\)[[:space:]]+([A-Z_]+:[[:space:]]*)*ALL[[:space:]]*$'; then
  echo "warning: ${agent_user} can use sudo for everything, so this isolation does not constrain it" >&2
fi

cat <<DONE
Installed ${bin} (copied from ${source_bin}).
Config: ${config} (edit as root). Broker SSH keys belong under the ${account} account.

The agent runs:
  sudo -n -u ${account} ${bin} <command>

MCP client config:
  {
    "mcpServers": {
      "agent-ssh": {
        "command": "sudo",
        "args": ["-n", "-u", "${account}", "${bin}", "mcp"]
      }
    }
  }
DONE
