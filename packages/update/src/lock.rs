//! One update at a time: an exclusive advisory lock on `<binary>.d/update/lock`, held for the whole
//! run. The holder writes its process id into the file, so that a second update can name it. And the
//! short lock of the record of the newest channel file accepted, on a file of its own.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::UpdateError;
use crate::error::At;

/// The held lock; it is released when dropped (or when the process ends).
#[derive(Debug)]
pub struct UpdateLock {
    _file: File,
}

/// Take the update lock in `update_dir` (created with mode 0700 if missing), or refuse with
/// [`UpdateError::Busy`] and the holder's process id when another update holds it.
pub fn acquire(update_dir: &Path) -> Result<UpdateLock, UpdateError> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(update_dir)
        .map_err(|error| UpdateError::io(update_dir, &error))?;
    let path = update_dir.join("lock");
    let io = |error: std::io::Error| UpdateError::io(&path, &error);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(io)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            let mut text = String::new();
            let _ = fs::File::open(&path).and_then(|held| held.take(32).read_to_string(&mut text));
            return Err(UpdateError::Busy(text.trim().parse().ok()));
        }
        Err(TryLockError::Error(error)) => return Err(io(error)),
    }
    file.set_len(0)
        .and_then(|()| file.seek(SeekFrom::Start(0)))
        .and_then(|_| writeln!(file, "{}", std::process::id()))
        .and_then(|()| file.sync_all())
        .map_err(io)?;
    Ok(UpdateLock { _file: file })
}

/// Take the lock of the record of the newest channel file accepted, `channel-seen.lock` in
/// `update_dir` (created if missing), trying for at most `wait` and once at least; `None` when
/// another run held it all the time. It is not the lock of [`acquire`], so that a run that only
/// writes the record keeps no update from starting. The lock ends with the file given or with the
/// process; the file left behind means nothing.
pub(crate) fn acquire_seen(update_dir: &Path, wait: Duration) -> Result<Option<File>, UpdateError> {
    let path = update_dir.join("channel-seen.lock");
    let mut open = OpenOptions::new();
    let open = open.append(true).create(true).mode(0o600);
    let file = open.open(&path).at(&path)?;
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(TryLockError::WouldBlock) if started.elapsed() >= wait => return Ok(None),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(20)),
            Err(TryLockError::Error(error)) => return Err(UpdateError::io(&path, &error)),
        }
    }
}
