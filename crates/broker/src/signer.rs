//! Short-lived SSH certificates, one per connection.

use std::{path::Path, process::Command, time::Duration};

use agent_ssh_common::SignerConfig;

use crate::{BrokerError, executor::run_captured};

const SIGNING_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) const KEY_FILE: &str = "id";

/// Create a key pair and certificate for `remote_user` in `dir`.
pub(crate) fn issue(
    name: &str,
    signer: &SignerConfig,
    server_alias: &str,
    remote_user: &str,
    ttl_seconds: u64,
    dir: &Path,
) -> Result<(), BrokerError> {
    let key = dir.join(KEY_FILE);
    let public_key = dir.join(format!("{KEY_FILE}.pub"));

    let mut keygen = Command::new("ssh-keygen");
    keygen
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "agent-ssh", "-f"])
        .arg(&key);
    run(name, keygen)?;

    let command = match signer {
        SignerConfig::LocalCa { ca_key } => {
            let mut command = Command::new("ssh-keygen");
            // `-O clear` drops forwarding and PTY rights; commands still run.
            command
                .args(["-q", "-O", "clear", "-n", remote_user, "-I"])
                .arg(format!("agent-ssh:{server_alias}"))
                .arg("-V")
                .arg(format!("-1m:+{ttl_seconds}s"))
                .arg("-s")
                .arg(ca_key)
                .arg(&public_key);
            command
        }
        SignerConfig::StepCa {
            ca_url,
            provisioner,
            password_file,
            root,
            subject,
        } => {
            let mut command = Command::new("step");
            command
                .args(["ssh", "certificate", subject])
                .arg(&public_key)
                .args(["--sign", "--force", "--no-agent"])
                .args(["--principal", remote_user])
                .arg("--not-after")
                .arg(format!("{ttl_seconds}s"))
                .args(["--ca-url", ca_url, "--provisioner", provisioner])
                .arg("--provisioner-password-file")
                .arg(password_file);
            if let Some(root) = root {
                command.arg("--root").arg(root);
            }
            command
        }
    };
    run(name, command)
}

fn run(name: &str, mut command: Command) -> Result<(), BrokerError> {
    let failed = |reason: String| BrokerError::SignerFailed {
        name: name.to_string(),
        reason,
    };
    let program = command.get_program().to_string_lossy().into_owned();
    let output = run_captured(&mut command, None, SIGNING_TIMEOUT)
        .map_err(|error| failed(format!("could not run {program}: {error}")))?;
    if output.exit_code != 0 {
        return Err(failed(format!("{program}: {}", output.stderr.trim())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ca_certificate_is_for_one_user_and_short_lived() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca_key = dir.path().join("ca");
        let mut keygen = Command::new("ssh-keygen");
        keygen
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&ca_key);
        run("ca", keygen).expect("CA key");
        let signer = SignerConfig::LocalCa { ca_key };
        issue("ca", &signer, "web", "deploy", 120, dir.path()).expect("certificate");

        let shown = Command::new("ssh-keygen")
            .env("TZ", "UTC")
            .arg("-L")
            .arg("-f")
            .arg(dir.path().join("id-cert.pub"))
            .output()
            .expect("ssh-keygen");
        let shown = String::from_utf8(shown.stdout).expect("utf-8");
        let words: Vec<_> = shown.split_whitespace().collect();
        let after = |word: &str| {
            let at = words.iter().position(|found| *found == word);
            words[at.unwrap_or_else(|| panic!("no {word}: {shown}")) + 1]
        };
        let seconds = |stamp: &str| {
            let format = &time::format_description::well_known::Rfc3339;
            time::OffsetDateTime::parse(&format!("{stamp}Z"), format)
                .expect("time")
                .unix_timestamp()
        };
        // One minute is for clocks that are behind.
        assert_eq!(seconds(after("to")) - seconds(after("from")), 180);
        assert_eq!(after("Principals:"), "deploy");
        assert_eq!(after("Extensions:"), "(none)");
    }
}
