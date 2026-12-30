//! Replacing one file on a server.

use sha2::{Digest, Sha256};

use crate::command::quote;

/// A caller sends the whole file in one call.
pub const MAX_CONTENT_BYTES: usize = 1_048_576;

/// `$1` is the path and `$2` the size. The content arrives on standard input.
///
/// The file is replaced by a rename, so that a lost connection cannot leave half
/// of it. An existing file keeps its owner and mode where the account allows it.
const SCRIPT: &str = r#"set -eu
fail() { echo "agent-ssh: $1" >&2; exit 1; }
dir=$(dirname -- "$1")
real=$(cd -P -- "$dir" && pwd -P) || fail "cannot open $dir"
[ "$real" = "$dir" ] || fail "$dir leads to $real through a symlink"
[ ! -L "$1" ] || fail "$1 is a symlink"
[ ! -e "$1" ] || [ -f "$1" ] || fail "$1 is not a regular file"
[ ! -e "$1" ] || [ -w "$1" ] || fail "$1 is read-only"
new=$(mktemp "$dir/.agent-ssh.XXXXXX")
trap 'rm -f -- "$new"' EXIT
if [ -e "$1" ]; then cp -p -- "$1" "$new"; else rm -f -- "$new"; : > "$new"; fi
cat > "$new"
[ "$(wc -c < "$new")" -eq "$2" ] || fail "the content did not arrive in full"
mv -f -- "$new" "$1"
"#;

#[derive(Debug, Clone)]
pub(crate) struct FileWrite {
    pub path: String,
    pub content: Vec<u8>,
}

impl FileWrite {
    /// What the operator and the log see.
    pub fn describe(&self) -> String {
        let hash = Sha256::digest(&self.content);
        let hash: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        format!(
            "write {} ({} bytes, sha256 {hash})",
            quote(&self.path),
            self.content.len()
        )
    }

    pub fn remote_command(&self) -> String {
        // The login shell may not be POSIX, so it only sees quoted words. A script
        // on one line avoids line breaks, which some shells treat differently.
        let script = SCRIPT.trim_end().replace('\n', "; ");
        format!(
            "sh -c {} agent-ssh {} {}",
            quote(&script),
            quote(&self.path),
            self.content.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt, os::unix::fs::symlink, process::Command};

    use super::*;
    use crate::executor::{CommandOutput, run_captured};

    fn write(path: &str, content: &str, sent: &str) -> CommandOutput {
        let write = FileWrite {
            path: path.to_string(),
            content: content.as_bytes().to_vec(),
        };
        let mut command = Command::new("sh");
        command.args(["-c", &write.remote_command()]);
        let timeout = std::time::Duration::from_secs(10);
        run_captured(&mut command, Some(sent.as_bytes()), timeout).expect("run")
    }

    #[test]
    fn replaces_files_whole_and_refuses_symlinks() {
        let temp = tempfile::tempdir().expect("tempdir");
        // On macOS the temporary directory is itself behind a symlink.
        let dir = temp.path().canonicalize().expect("path");
        let path = |name: &str| dir.join(name).to_str().expect("utf-8").to_string();
        let read = |name: &str| fs::read_to_string(dir.join(name)).expect("read");

        let new = path("it's $new");
        assert_eq!(write(&new, "one\n", "one\n").exit_code, 0);
        assert_eq!(read("it's $new"), "one\n");

        fs::write(dir.join("app.conf"), "old").expect("write");
        fs::set_permissions(dir.join("app.conf"), fs::Permissions::from_mode(0o640))
            .expect("chmod");
        let output = write(&path("app.conf"), "new", "new");
        assert_eq!(output.exit_code, 0, "{output:?}");
        assert_eq!(read("app.conf"), "new");
        let mode = fs::metadata(dir.join("app.conf"))
            .expect("stat")
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o640);

        assert_eq!(write(&path("app.conf"), "longer", "lon").exit_code, 1);
        assert_eq!(read("app.conf"), "new", "a cut-off write changes nothing");

        fs::create_dir(dir.join("real")).expect("mkdir");
        symlink(dir.join("real"), dir.join("linked")).expect("symlink");
        symlink(dir.join("app.conf"), dir.join("alias")).expect("symlink");
        assert_eq!(write(&path("linked/file"), "x", "x").exit_code, 1);
        assert_eq!(write(&path("alias"), "x", "x").exit_code, 1);
        assert_eq!(write(&path("real"), "x", "x").exit_code, 1);
        assert_eq!(read("app.conf"), "new");

        let pipe = path("pipe");
        assert!(
            Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .expect("mkfifo")
                .success()
        );
        let output = write(&pipe, "x", "x");
        assert!(output.stderr.contains("not a regular file"), "{output:?}");
        assert_eq!(fs::read_dir(&dir).expect("list").count(), 6, "no leftovers");
    }

    #[test]
    fn the_log_has_the_hash_and_not_the_content() {
        let write = FileWrite {
            path: "/srv/app.env".to_string(),
            content: b"abc".to_vec(),
        };
        assert_eq!(
            write.describe(),
            "write /srv/app.env (3 bytes, sha256 \
             ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad)"
        );
    }
}
