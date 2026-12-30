# Use step-ca as the signer

With a `step-ca` signer, the broker asks your CA for a new SSH certificate for each connection. You need a `step-ca` with SSH certificates turned on, and a provisioner that uses a password. The `step` command must be installed on the broker's machine.

1. Print the public key that signs user certificates, and save it as `ssh-user-ca.pub`:

   ```sh
   step ssh config --roots > ssh-user-ca.pub
   ```

2. Copy `ssh-user-ca.pub` and [install-server-ca-trust.sh](../../scripts/install-server-ca-trust.sh) to each server. Run the script there as root:

   ```sh
   sudo ./install-server-ca-trust.sh ssh-user-ca.pub
   ```

   If `sshd_config` already has a `TrustedUserCAKeys` line or a `Match` block, edit it by hand instead.

3. Put the provisioner password in a file that the broker's account can read and the agent cannot.

4. Add the signer to the config:

   ```toml
   [broker]
   audit_log_path = "./data/audit.jsonl"
   default_signer = "ca"
   cert_ttl_seconds = 300

   [signers.ca]
   kind = "step-ca"
   ca_url = "https://ca.internal.example"
   provisioner = "agent-ssh"
   password_file = "/etc/agent-ssh/step-password"
   root = "/etc/agent-ssh/root_ca.crt"

   [commands.diagnose]
   rules = ["uptime", "df [-h]"]

   [servers.staging-api]
   host = "10.0.1.10"
   user = "deploy"
   environment = "staging"
   allow_commands = ["diagnose"]
   ```

`step-ca` refuses a certificate that is shorter than its minimum, which is 5 minutes by default. The broker's default is 2 minutes, so `cert_ttl_seconds = 300` is needed here.

The certificate names the server's `user` as its principal, so that user must exist on the server. The [configuration reference](../../docs/configuration.md#certificates) lists all signer fields.

On macOS, a broker with its own account cannot use this signer, because its `sudo` path has only system directories. Use `local-ca` there.
