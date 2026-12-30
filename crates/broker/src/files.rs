//! Private files and directories for broker state.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, chown},
    path::Path,
};

use uuid::Uuid;

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    match_parent_owner(path)
}

/// Open with mode 0600 if the call creates the file.
pub fn open_private(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    let existed = path.exists();
    let file = options.mode(0o600).open(path)?;
    if !existed {
        match_parent_owner(path)?;
    }
    Ok(file)
}

/// Create a private file in one step, so that readers never see part of it.
pub fn write_private(path: &Path, body: &[u8]) -> io::Result<()> {
    let draft = path.with_extension("tmp");
    let mut file = open_private(&draft, OpenOptions::new().write(true).create_new(true))?;
    file.write_all(body)?;
    fs::rename(&draft, path)
}

/// Delete a file so that only one of several callers succeeds. The rest get `NotFound`.
///
/// `remove_file` alone is not enough: on macOS, simultaneous calls can all succeed.
pub fn claim(path: &Path) -> io::Result<()> {
    let claimed = path.with_extension(Uuid::new_v4().simple().to_string());
    fs::rename(path, &claimed)?;
    fs::remove_file(claimed)
}

/// The operator runs `approval grant` as root; the broker account must still own the result.
fn match_parent_owner(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    let (own, parent) = (fs::metadata(path)?, fs::metadata(parent)?);
    if own.uid() == 0 && parent.uid() != 0 {
        chown(path, Some(parent.uid()), Some(parent.gid()))?;
    }
    Ok(())
}
