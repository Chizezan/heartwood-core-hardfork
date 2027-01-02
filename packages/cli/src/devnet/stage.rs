//! The folder in which a new devnet, or the new chain of a late first start, is made beside the
//! one in use, and the exchange of the two once the new one is whole.
//!
//! While the files are made, nothing of the devnet in use is touched, so a command that fails or
//! is killed leaves it as it was. The exchange moves the old files into [`OLD`], renames that
//! folder [`GONE`], and moves the new files in, the manifest last. A step that fails is taken
//! back. A command killed in between leaves a folder that tells how far it came: [`recover`]
//! puts the old files back, or moves the rest of the new ones in.

use std::fs::{self, DirBuilder, File, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use crate::devnet::manifest::{io, remove};
use crate::devnet::{MANIFEST, Result, guard};

/// The folder, in the devnet's directory.
const STAGE: &str = ".init-new";
/// In [`STAGE`]: the new files, laid out as in the devnet's directory.
const NEW: &str = "new";
/// In [`STAGE`]: the old files while they are moved out.
const OLD: &str = "old";
/// In [`STAGE`]: the old files once all are out.
const GONE: &str = "gone";

/// The folder of one command, which holds the devnet's lock. Dropped, it is removed, unless it
/// holds old files that could not be put back.
pub(crate) struct Stage {
    root: PathBuf,
    _lock: File,
}

impl Stage {
    /// The empty folder of the devnet in `root`, after [`settle`]; refused while another command
    /// has it.
    pub(crate) fn open(root: &Path) -> Result<Stage> {
        fs::create_dir_all(root).map_err(io(root))?;
        let (new, held) = (Stage::new_files(root), lock(root)?);
        settle(root)?;
        let mut private = DirBuilder::new();
        let made = private.recursive(true).mode(0o700).create(&new);
        made.map_err(io(&new))?;
        Ok(Stage {
            root: root.to_path_buf(),
            _lock: held,
        })
    }

    /// Where the new files of the devnet in `root` are made.
    pub(crate) fn new_files(root: &Path) -> PathBuf {
        root.join(STAGE).join(NEW)
    }

    /// Put the new files `into` in the place of the old ones `out`, each a path below the devnet's
    /// directory, and delete the old ones. An old one that is not there is passed over.
    pub(crate) fn exchange(&self, out: &[PathBuf], into: &[PathBuf]) -> Result<()> {
        let (root, stage) = (&self.root, self.root.join(STAGE));
        let (new, old, gone) = (stage.join(NEW), stage.join(OLD), stage.join(GONE));
        fs::create_dir(&old).map_err(io(&old))?;
        let mut done = carry(out, false, root, &old);
        if done.is_ok() {
            done = fs::rename(&old, &gone).map_err(io(&old));
        }
        if done.is_ok() {
            done = carry(into, true, &new, root);
            if done.is_ok() {
                return remove(&stage);
            }
            carry(into, false, root, &new)?;
            fs::rename(&gone, &old).map_err(io(&gone))?;
        }
        pour(&old, root)?;
        done
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let stage = self.root.join(STAGE);
        if !there(&stage.join(OLD)) && !there(&stage.join(GONE)) {
            let _ = remove(&stage);
        }
    }
}

/// Make the devnet in `root` whole when a command was killed during its exchange: without a
/// manifest, and with the folder, it is not.
pub(crate) fn recover(root: &Path) -> Result<()> {
    if there(&root.join(MANIFEST)) || !there(&root.join(STAGE)) {
        return Ok(());
    }
    let _lock = lock(root)?;
    settle(root)
}

/// Finish or take back the exchange a killed command left, if it left one, and remove the folder.
/// The manifest leaves first and arrives last, so with one in place there is nothing to do.
fn settle(root: &Path) -> Result<()> {
    let stage = root.join(STAGE);
    if !there(&root.join(MANIFEST)) {
        if there(&stage.join(GONE)) {
            pour(&stage.join(NEW), root)?;
        } else if there(&stage.join(OLD)) {
            pour(&stage.join(OLD), root)?;
        }
    }
    remove(&stage)
}

/// The lock on the devnet's directory itself, so that no lock file is left in it.
fn lock(root: &Path) -> Result<File> {
    let file = File::open(root).map_err(io(root))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(guard(format!(
            "another command is making a devnet in {}: wait until it is done",
            root.display()
        ))),
        Err(TryLockError::Error(error)) => Err(io(root)(error)),
    }
}

/// The paths of the files below `dir`, seen from it.
pub(crate) fn files_below(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let path = entry.map_err(io(dir))?.path();
        let name = Path::new(path.file_name().unwrap_or_default());
        if path.is_dir() {
            files.extend(files_below(&path)?.iter().map(|file| name.join(file)));
        } else {
            files.push(name.to_path_buf());
        }
    }
    Ok(files)
}

/// Whether anything is at `path`, a link included.
pub(crate) fn there(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Move `paths` from below `from` to below `to`, the manifest first, or last when `last` is set;
/// one that is not there is passed over.
fn carry(paths: &[PathBuf], last: bool, from: &Path, to: &Path) -> Result<()> {
    let mut paths = paths.to_vec();
    paths.sort_by_key(|path| (path.as_path() == Path::new(MANIFEST)) == last);
    paths.retain(|path| there(&from.join(path)));
    for path in paths {
        let target = to.join(&path);
        let parent = target.parent().unwrap_or(to);
        fs::create_dir_all(parent).map_err(io(parent))?;
        shift(&from.join(path), &target)?;
    }
    Ok(())
}

/// Move all that is in the directory `from` into `to`, the manifest last, and remove `from`.
fn pour(from: &Path, to: &Path) -> Result<()> {
    let entries = fs::read_dir(from).map_err(io(from))?;
    let names = entries.map(|entry| entry.map(|entry| entry.file_name().into()));
    let names: Vec<PathBuf> = names.collect::<Result<_, _>>().map_err(io(from))?;
    carry(&names, true, from, to)?;
    fs::remove_dir(from).map_err(io(from))
}

/// Move `from` to `to`. A directory is moved entry by entry when `to` is one already, or when it
/// cannot be renamed: one of a container image's layers, or of another file system.
fn shift(from: &Path, to: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(from).map_err(io(from))?;
    let joined = meta.is_dir() && fs::symlink_metadata(to).is_ok_and(|to| to.is_dir());
    let renamed = match joined {
        true => Err(ErrorKind::CrossesDevices.into()),
        false => fs::rename(from, to),
    };
    let moved = match renamed {
        Err(error) if error.kind() != ErrorKind::CrossesDevices => Err(error),
        Err(_) if meta.is_dir() => {
            fs::create_dir_all(to).map_err(io(to))?;
            for entry in fs::read_dir(from).map_err(io(from))? {
                let entry = entry.map_err(io(from))?;
                shift(&entry.path(), &to.join(entry.file_name()))?;
            }
            if !joined {
                fs::set_permissions(to, meta.permissions()).map_err(io(to))?;
            }
            fs::remove_dir(from)
        }
        Err(_) if meta.is_file() => fs::copy(from, to)
            .and_then(|_| fs::remove_file(from))
            .inspect_err(|_| drop(fs::remove_file(to))),
        other => other,
    };
    moved.map_err(io(from))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A new directory below `base`, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn below(base: &Path) -> Scratch {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let (pid, next) = (std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            let dir = base.join(format!("heartwood-stage-{pid}-{next}"));
            fs::create_dir(&dir).unwrap();
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Write `files` below `dir`, each holding `text`, with a mode of its own on every `config`.
    fn fill(dir: &Path, files: &[&str], text: &str) {
        for file in files {
            let path = dir.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, format!("{text} {file}")).unwrap();
        }
        for config in ["node1/config", "node2/config"].map(|name| dir.join(name)) {
            if config.is_dir() {
                fs::set_permissions(&config, fs::Permissions::from_mode(0o750)).unwrap();
            }
        }
    }

    /// Every entry below `dir` but the folder of an exchange: its path, mode and text.
    fn tree(dir: &Path) -> Vec<String> {
        fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = fs::symlink_metadata(&path).unwrap();
                let (mode, below) = (meta.permissions().mode(), path.strip_prefix(root).unwrap());
                if below == Path::new(STAGE) {
                    continue;
                }
                if meta.is_dir() {
                    out.push(format!("{} {mode:o}", below.display()));
                    walk(&path, root, out);
                } else {
                    let text = fs::read_to_string(&path).unwrap();
                    out.push(format!("{} {mode:o} {text}", below.display()));
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, dir, &mut out);
        out.sort();
        out
    }

    /// The old devnet, with a file that is none of its own beside it.
    const OLD_FILES: [&str; 7] = [
        "devnet.json",
        "genesis/crypto/network.json",
        "genesis/wallets.json",
        "node1/config/crypto/network.json",
        "node1/config/.env",
        "node1/data/forger/record",
        "node2/config/crypto/network.json",
    ];

    /// An exchange as `init --force` makes it, of whole folders, and one as a late first start
    /// does, of single files and the signing record: the new files, what goes, what comes.
    fn exchanges() -> [(Vec<&'static str>, Vec<PathBuf>, Vec<PathBuf>); 2] {
        let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
        let fewer = vec![
            "devnet.json",
            "genesis/crypto/network.json",
            "node1/config/crypto/network.json",
            "node1/config/new",
        ];
        let files = vec![
            "devnet.json",
            "genesis/crypto/network.json",
            "node1/config/crypto/network.json",
            "node2/config/crypto/network.json",
        ];
        let mut out = paths(&files);
        out.extend(paths(&["node1/data/forger", "node2/data/forger"]));
        [
            (
                fewer,
                paths(&["devnet.json", "genesis", "node1", "node2"]),
                paths(&["devnet.json", "genesis", "node1"]),
            ),
            (files.clone(), out, paths(&files)),
        ]
    }

    /// A root with the old devnet, its new files made; and the tree before.
    fn staged(new: &[&str]) -> (Scratch, Stage, Vec<String>) {
        let root = Scratch::below(&std::env::temp_dir());
        fill(&root.0, &OLD_FILES, "old");
        fs::write(root.0.join("notes.txt"), "keep").unwrap();
        let before = tree(&root.0);
        let stage = Stage::open(&root.0).unwrap();
        fill(&Stage::new_files(&root.0), new, "new");
        (root, stage, before)
    }

    /// The tree after the exchange number `which`, which succeeds.
    fn after(which: usize) -> Vec<String> {
        let (new, out, into) = &exchanges()[which];
        let (root, stage, before) = staged(new);
        stage.exchange(out, into).unwrap();
        drop(stage);
        assert!(!there(&root.0.join(STAGE)));
        let made = tree(&root.0);
        assert_ne!(made, before);
        assert!(made.iter().any(|line| line.ends_with("keep")));
        assert!(!there(&root.0.join("node1/data/forger")));
        assert_eq!(there(&root.0.join("node2")), which == 1);
        // What a late first start does not make again stays.
        let kept = fs::read_to_string(root.0.join("genesis/wallets.json"));
        assert_eq!(kept.is_ok(), which == 1);
        made
    }

    #[test]
    fn a_step_of_the_exchange_that_fails_is_taken_back() {
        for (which, (new, out, into)) in exchanges().iter().enumerate() {
            let made = after(which);
            // An entry that cannot be moved: a directory its owner may not write.
            let fix = |path: &Path| {
                remove(path).unwrap();
                fs::create_dir_all(path).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o500)).unwrap();
            };
            for name in out {
                let (root, stage, _) = staged(new);
                fix(&root.0.join(name));
                let before = tree(&root.0);
                let refused = stage.exchange(out, into).unwrap_err().to_string();
                assert!(refused.contains(name.to_str().unwrap()), "{refused}");
                drop(stage);
                assert_eq!(tree(&root.0), before, "{which}: out {}", name.display());
                assert!(!there(&root.0.join(STAGE)));
            }
            for name in into {
                let (root, stage, before) = staged(new);
                fix(&Stage::new_files(&root.0).join(name));
                let refused = stage.exchange(out, into).unwrap_err().to_string();
                assert!(refused.contains(name.to_str().unwrap()), "{refused}");
                drop(stage);
                assert_eq!(tree(&root.0), before, "{which}: into {}", name.display());
                assert!(!there(&root.0.join(STAGE)));
                // The next command is not blocked.
                let stage = Stage::open(&root.0).unwrap();
                fill(&Stage::new_files(&root.0), new, "new");
                stage.exchange(out, into).unwrap();
                assert_eq!(tree(&root.0), made);
            }
        }
    }

    #[test]
    fn a_devnet_is_whole_again_wherever_the_exchange_was_killed() {
        for (which, (new, out, into)) in exchanges().iter().enumerate() {
            let made = after(which);
            // The order of the exchange: the manifest leaves first and arrives last.
            let mut arrive = into.clone();
            arrive.rotate_left(1);
            let killed = |moved_out: usize, moved_in: Option<usize>| {
                let (root, stage, before) = staged(new);
                let folder = root.0.join(STAGE);
                // A killed process lets go of its lock and cleans nothing up.
                stage._lock.unlock().unwrap();
                std::mem::forget(stage);
                fs::create_dir(folder.join(OLD)).unwrap();
                carry(&out[..moved_out], false, &root.0, &folder.join(OLD)).unwrap();
                if let Some(moved_in) = moved_in {
                    fs::rename(folder.join(OLD), folder.join(GONE)).unwrap();
                    for path in &arrive[..moved_in] {
                        carry(std::slice::from_ref(path), true, &folder.join(NEW), &root.0)
                            .unwrap();
                    }
                }
                (root, before)
            };
            for moved in 0..=out.len() {
                let (root, before) = killed(moved, None);
                recover(&root.0).unwrap();
                assert_eq!(tree(&root.0), before, "{which}: {moved} moved out");
            }
            for moved in 0..=arrive.len() {
                let (root, _) = killed(out.len(), Some(moved));
                recover(&root.0).unwrap();
                assert_eq!(tree(&root.0), made, "{which}: {moved} moved in");
                // The next command finds nothing in its way.
                drop(Stage::open(&root.0).unwrap());
                assert!(!there(&root.0.join(STAGE)));
                assert_eq!(tree(&root.0), made);
            }
        }
    }

    #[test]
    fn one_command_at_a_time_has_the_folder() {
        let (root, stage, before) = staged(&["devnet.json"]);
        let refused = Stage::open(&root.0).err().unwrap().to_string();
        assert!(refused.contains("another command"), "{refused}");
        // A devnet that is whole is no matter of this lock.
        recover(&root.0).unwrap();
        drop(stage);
        assert_eq!(tree(&root.0), before);
        drop(Stage::open(&root.0).unwrap());
    }

    /// A directory of a container image's layer cannot be renamed; nor can one be renamed into
    /// another file system, which this machine has at `/dev/shm`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_that_cannot_be_renamed_is_moved_entry_by_entry() {
        let here = Scratch::below(&std::env::temp_dir());
        let there = Scratch::below(Path::new("/dev/shm"));
        fill(&here.0.join("node"), &OLD_FILES, "old");
        fs::create_dir(here.0.join("node/empty")).unwrap();
        let before = tree(&here.0);
        let refused = fs::rename(here.0.join("node"), there.0.join("node")).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::CrossesDevices);
        shift(&here.0.join("node"), &there.0.join("node")).unwrap();
        assert_eq!(tree(&there.0), before);
        assert_eq!(tree(&here.0), Vec::<String>::new());
        // Back, onto a part that is still there.
        let part = "node/node1/config";
        fs::create_dir_all(here.0.join(part)).unwrap();
        let mode = fs::Permissions::from_mode(0o750);
        fs::set_permissions(here.0.join(part), mode).unwrap();
        fs::rename(there.0.join(part).join(".env"), there.0.join("env")).unwrap();
        shift(&there.0.join("env"), &here.0.join(part).join(".env")).unwrap();
        shift(&there.0.join("node"), &here.0.join("node")).unwrap();
        assert_eq!(tree(&here.0), before);
    }
}
