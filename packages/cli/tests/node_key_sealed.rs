//! The relay's node key sealed in an encrypted key file, at the library level: the node key file
//! that names the key file (`name_key_file`) and the opening of that key file (`open_sealed`) with
//! the checks each makes on its own, whatever the callers above them check as well.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use heartwood_cli::node_key::{FILE_NAME, generate, name_key_file, open_sealed};
use heartwood_keystore::{KdfParams, KeyKind, Keystore, Passphrase};
use heartwood_primitives::keyid::KeyId;
use heartwood_primitives::mldsa::MlDsaSeed;
use zeroize::Zeroizing;

const PASSPHRASE: &str = "a passphrase for the tests";

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "heartwood-cli-node-key-sealed-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Seal `secret` of `kind` as `name` in `dir`, mode 0600.
fn seal(dir: &Path, name: &str, kind: KeyKind, secret: u8) {
    let pass = Passphrase::from_text(PASSPHRASE);
    let store = Keystore::seal(kind, &[secret; 32], &pass, KdfParams::MIN).unwrap();
    let path = dir.join(name);
    fs::write(&path, store.encode()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn id_of(secret: u8) -> KeyId {
    MlDsaSeed::from_bytes(Zeroizing::new([secret; 32]))
        .public_key()
        .key_id()
}

/// The names in `dir`, sorted.
fn names(dir: &Path) -> Vec<std::ffi::OsString> {
    let entries = fs::read_dir(dir).unwrap();
    let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
    names.sort();
    names
}

fn refusal<T>(result: Result<T, impl ToString>) -> String {
    match result {
        Ok(_) => panic!("accepted"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn the_node_key_file_names_the_key_file_and_the_id_its_header_states() {
    let dir = dir("name");
    seal(&dir, "node.key", KeyKind::MlDsa65, 5);
    let id = name_key_file(&dir, "node.key", false).unwrap();
    assert_eq!(id, id_of(5));
    let written = fs::read_to_string(dir.join(FILE_NAME)).unwrap();
    assert!(
        written.contains("\"node.key\"") && !written.contains("seed"),
        "{written}"
    );
    let mode = fs::metadata(dir.join(FILE_NAME))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // Replaced only with force.
    assert!(name_key_file(&dir, "node.key", false).is_err());
    assert!(name_key_file(&dir, "node.key", true).is_ok());
    // A name that leaves the directory is refused.
    for name in ["../node.key", "/node.key", "a/b", ".node.key", ".."] {
        let said = refusal(name_key_file(&dir, name, true));
        assert!(said.contains("not a plain file name"), "{name}: {said}");
    }
    let _ = fs::remove_dir_all(&dir);
}

/// The key file is named where a file stands that the commands write themselves: by that file's name,
/// by another spelling of it, by a link to it, and by a second name of one file. Each is refused,
/// with and without force, before anything is written.
#[test]
fn a_key_file_in_the_place_of_a_configuration_file_is_refused_and_left_as_it_is() {
    let written = [
        FILE_NAME,
        "validators.json",
        "app.json",
        "peers.json",
        "config.json",
    ];
    for (case, at) in written.iter().enumerate() {
        for (how, name) in [
            ("name", *at),
            ("case", &*at.to_uppercase()),
            ("link", "my.key"),
            ("hard", "my.key"),
        ] {
            let dir = dir(&format!("own-{how}-{case}"));
            let held = if how == "case" { name } else { at };
            seal(&dir, held, KeyKind::MlDsa65, 5);
            match how {
                "link" => std::os::unix::fs::symlink(at, dir.join(name)).unwrap(),
                "hard" => fs::hard_link(dir.join(at), dir.join(name)).unwrap(),
                _ => {}
            }
            let (before, files) = (fs::read(dir.join(held)).unwrap(), names(&dir));
            for force in [true, false] {
                let result = name_key_file(&dir, name, force);
                assert!(
                    fs::read(dir.join(held)).unwrap() == before,
                    "{how} {at}, force {force}: the key file was overwritten"
                );
                let said = refusal(result);
                assert!(
                    said.contains(at) && said.contains("Rename") && !said.contains("--force"),
                    "{how} {at}, force {force}: {said}"
                );
                assert_eq!(names(&dir), files, "{how} {at}, force {force}");
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }
    // A name of its own stays good beside every one of these files.
    let dir = dir("own-none");
    seal(&dir, "node.key", KeyKind::MlDsa65, 5);
    for at in written {
        fs::write(dir.join(at), "{}").unwrap();
    }
    assert_eq!(name_key_file(&dir, "node.key", true).unwrap(), id_of(5));
    let _ = fs::remove_dir_all(&dir);
}

/// The node key file is itself an encrypted key file, and the command names another key or makes a
/// new one: it may be the only copy of its key, so it stays, with and without force, also when
/// others can read it and when the name is a link. Anything else there is replaced as before.
#[test]
fn an_encrypted_key_file_under_the_node_key_files_name_is_never_replaced() {
    for how in ["private", "open", "link", "hard"] {
        let dir = dir(&format!("kept-{how}"));
        let held = if how == "link" { "kept.key" } else { FILE_NAME };
        seal(&dir, held, KeyKind::MlDsa65, 5);
        seal(&dir, "other.key", KeyKind::MlDsa65, 6);
        match how {
            "open" => fs::set_permissions(dir.join(held), fs::Permissions::from_mode(0o644)),
            "link" => std::os::unix::fs::symlink(held, dir.join(FILE_NAME)),
            "hard" => fs::hard_link(dir.join(held), dir.join("kept.key")),
            _ => Ok(()),
        }
        .unwrap();
        let (before, files) = (fs::read(dir.join(FILE_NAME)).unwrap(), names(&dir));
        for force in [true, false] {
            let named = name_key_file(&dir, "other.key", force).map(|_| ());
            let made = generate(&dir, force).map(|_| ());
            assert!(
                fs::read(dir.join(FILE_NAME)).unwrap() == before,
                "{how}, force {force}: the encrypted key file was replaced"
            );
            for result in [named, made] {
                let said = refusal(result);
                assert!(
                    said.contains(FILE_NAME)
                        && said.contains("only copy")
                        && said.contains("Move it away")
                        && !said.contains("--force"),
                    "{how}, force {force}: {said}"
                );
            }
            assert_eq!(names(&dir), files, "{how}, force {force}");
        }
        // The way the message names.
        fs::rename(dir.join(FILE_NAME), dir.join("moved.key")).unwrap();
        assert_eq!(name_key_file(&dir, "other.key", false).unwrap(), id_of(6));
        // The small file that names a key, a plain key and a text that is neither.
        assert!(name_key_file(&dir, "other.key", true).is_ok());
        assert!(generate(&dir, true).is_ok());
        assert!(name_key_file(&dir, "other.key", true).is_ok());
        fs::write(dir.join(FILE_NAME), "not a key").unwrap();
        assert!(name_key_file(&dir, "other.key", true).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_sealed_node_key_opens_to_its_seed_with_the_passphrase_only() {
    let dir = dir("open");
    seal(&dir, "node.key", KeyKind::MlDsa65, 5);
    let right = Passphrase::from_text(PASSPHRASE);
    let seed = open_sealed(&dir, "node.key", &id_of(5), &right).unwrap();
    assert_eq!(*seed, [5u8; 32]);
    let wrong = Passphrase::from_text("another passphrase");
    let said = refusal(open_sealed(&dir, "node.key", &id_of(5), &wrong));
    assert!(said.contains("passphrase is wrong"), "{said}");
    assert!(!said.contains("another passphrase") && !said.contains(PASSPHRASE));
    // A key file that holds another key than the id the node key file names.
    let said = refusal(open_sealed(&dir, "node.key", &id_of(6), &right));
    assert!(said.contains("node-key.json expects"), "{said}");
    for id in [id_of(5), id_of(6)] {
        assert!(
            said.contains(&heartwood_primitives::hex::encode(&id.0)),
            "{said}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn opening_checks_the_kind_and_the_name_itself() {
    let dir = dir("checks");
    let right = Passphrase::from_text(PASSPHRASE);
    // A name that leaves the directory is refused before anything is read, even where a key file
    // of that name exists.
    seal(&dir, "node.key", KeyKind::MlDsa65, 5);
    let inner = dir.join("inner");
    fs::create_dir_all(&inner).unwrap();
    fs::copy(dir.join("node.key"), inner.join("node.key")).unwrap();
    fs::set_permissions(inner.join("node.key"), fs::Permissions::from_mode(0o600)).unwrap();
    for name in ["inner/node.key", "../node.key", ".node.key"] {
        let said = refusal(open_sealed(&dir, name, &id_of(5), &right));
        assert!(said.contains("not a plain file name"), "{name}: {said}");
    }
    let _ = fs::remove_dir_all(&dir);
}
