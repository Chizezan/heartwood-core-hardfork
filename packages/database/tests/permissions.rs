//! A store whose files or directory this user may read and not write: the writer's open refuses it
//! and names the files, before a block would. SQLite opens such a file for reading and says
//! nothing until the first write. These tests need a user that file modes bind (not root).

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{Scratch, fill};
use heartwood_database::{ChainRead, Database, DatabaseError, Reader};

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The store's file and the two beside it.
fn files(scratch: &Scratch) -> [PathBuf; 3] {
    let path = scratch.settings().path;
    ["", "-wal", "-shm"].map(|suffix| {
        let mut name = path.clone().into_os_string();
        name.push(suffix);
        PathBuf::from(name)
    })
}

/// A store of three blocks in `name`: closed, or copied with its log while its writer is open.
fn store(name: &str, with_log: bool) -> Scratch {
    let (source, scratch) = (Scratch::new(&format!("{name}-source")), Scratch::new(name));
    let mut database = source.open();
    fill(&mut database, 3);
    let mut open = Some(database);
    if !with_log {
        open.take();
    }
    std::fs::create_dir_all(scratch.dir.join("database")).unwrap();
    for (from, to) in files(&source).iter().zip(files(&scratch)) {
        if from.exists() {
            std::fs::copy(from, to).unwrap();
        }
    }
    assert_eq!(files(&scratch)[2].exists(), with_log);
    scratch
}

/// The text names the store's file, the two beside it and what to look at.
fn names_the_files(error: &DatabaseError, scratch: &Scratch) {
    let text = error.to_string();
    for file in files(scratch) {
        assert!(text.contains(&file.display().to_string()), "{text}");
    }
    assert!(text.contains("the owner and the permissions"), "{text}");
}

#[test]
fn a_store_that_cannot_be_written_is_refused_at_the_open_and_names_its_files() {
    // Which of the file, its log and its shared memory are read-only.
    let cases: [(&str, &[usize]); 5] = [
        ("read-only-file", &[0]),
        ("read-only-log", &[1]),
        ("read-only-memory", &[2]),
        ("read-only-beside", &[1, 2]),
        ("read-only-all", &[0, 1, 2]),
    ];
    for (name, read_only) in cases {
        let scratch = store(name, true);
        let files = files(&scratch);
        for &at in read_only {
            mode(&files[at], 0o444);
        }
        let refused = Database::open(&scratch.settings()).expect_err(name);
        names_the_files(&refused, &scratch);
        for &at in read_only {
            mode(&files[at], 0o600);
        }
        assert_eq!(scratch.open().tip_height().unwrap(), Some(3), "{name}");
    }
}

#[test]
fn a_closed_store_without_write_permission_is_refused_and_a_reader_still_reads_it() {
    let scratch = store("read-only-closed", false);
    let path = scratch.settings().path;
    mode(&path, 0o444);
    let refused = Database::open(&scratch.settings()).expect_err("read-only");
    names_the_files(&refused, &scratch);
    // A read-only reader asks for no write permission.
    assert!(Reader::store_version(&scratch.settings()).is_ok());
    let reader = Reader::open(&scratch.settings()).unwrap();
    assert_eq!(reader.tip_height().unwrap(), Some(3));
    drop(reader);
    // The directory without its write permission: SQLite cannot make the files beside the store.
    mode(&path, 0o600);
    for file in &files(&scratch)[1..] {
        let _ = std::fs::remove_file(file);
    }
    let directory = scratch.dir.join("database");
    mode(&directory, 0o555);
    let refused = Database::open(&scratch.settings());
    mode(&directory, 0o755);
    names_the_files(&refused.expect_err("a read-only directory"), &scratch);
    assert_eq!(scratch.open().tip_height().unwrap(), Some(3));
}

#[test]
fn the_version_check_before_the_open_names_the_files_it_may_not_use() {
    // A file that cannot be read at all.
    let scratch = store("unreadable", false);
    let path = scratch.settings().path;
    mode(&path, 0o000);
    let refused = Reader::store_version(&scratch.settings());
    mode(&path, 0o600);
    names_the_files(&refused.expect_err("an unreadable file"), &scratch);
    assert!(Reader::store_version(&scratch.settings()).is_ok());
}
