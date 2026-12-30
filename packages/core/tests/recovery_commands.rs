//! `pool clear`, `state clear` and `snapshot rollback` through the `heartwood` binary, in a
//! scratch home: each clear command writes its marker into the instance's temp directory and
//! nothing else, asks first unless it is forced, and `snapshot rollback` refuses an instance that
//! has no store. Ordinary invocations only.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A fresh home for one test, under the target's temporary directory.
fn scratch(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("core-recovery")
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A `heartwood` command with `home` as its home and every directory of the instance under it.
fn heartwood(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_heartwood"));
    command.args(args).current_dir(home).env("HOME", home);
    for (name, dir) in [
        ("XDG_DATA_HOME", "data"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_STATE_HOME", "state"),
    ] {
        command.env(name, home.join(dir));
    }
    for kind in ["CONFIG", "DATA", "CACHE", "LOG"] {
        command.env_remove(format!("HEARTWOOD_PATH_{kind}"));
    }
    command.env("HEARTWOOD_PATH_TEMP", home.join("temp"));
    command
}

fn run(home: &Path, args: &[&str]) -> Output {
    heartwood(home, args).output().unwrap()
}

const FLAGS: [&str; 4] = ["--token", "node1", "--network", "devnet"];

fn with_flags<'a>(words: &[&'a str]) -> Vec<&'a str> {
    words.iter().chain(&FLAGS).copied().collect()
}

#[test]
fn a_clear_for_an_instance_that_does_not_exist_is_refused_and_makes_nothing() {
    let home = scratch("unknown");
    fs::create_dir_all(home.join("config/node1/devnet")).unwrap();
    fs::create_dir_all(home.join("data/node1/devnet")).unwrap();
    for group in ["pool", "state"] {
        for (token, network) in [("node1", "devnett"), ("nod1", "devnet")] {
            for force in [true, false] {
                let mut args = vec![group, "clear", "--token", token, "--network", network];
                args.extend(force.then_some("--yes"));
                let out = heartwood(&home, &args)
                    .stdin(Stdio::null())
                    .output()
                    .unwrap();
                let said = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(1), "{args:?}: {said}");
                assert!(said.contains(&format!("{token}-{network}")), "{said}");
                assert!(out.stdout.is_empty(), "{args:?}: nothing is asked or done");
                assert!(!home.join("temp").exists(), "{args:?}");
                for dir in ["config", "data", "cache", "state"] {
                    assert!(!home.join(dir).join(token).join(network).exists(), "{dir}");
                }
            }
        }
    }
}

#[test]
fn a_forced_clear_writes_only_its_marker_in_the_temp_directory() {
    for (words, marker, other, kind) in [
        (
            ["pool", "clear", "--force"],
            "clear-pool.lock",
            "clear-saved-states.lock",
            "config",
        ),
        (
            ["state", "clear", "--force"],
            "clear-saved-states.lock",
            "clear-pool.lock",
            "data",
        ),
    ] {
        let home = scratch(marker);
        // One of the two directories is enough for the instance to exist.
        fs::create_dir_all(home.join(kind).join("node1/devnet")).unwrap();
        let out = run(&home, &with_flags(&words));
        assert!(
            out.status.success(),
            "{words:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let temp = home.join("temp");
        assert!(temp.join(marker).is_file(), "{words:?}");
        assert!(!temp.join(other).exists(), "{words:?}");
        assert_eq!(fs::metadata(temp.join(marker)).unwrap().len(), 0);
    }
}

/// Every file and folder under `dir`, by its path; a file with its text, its number and the part
/// of a second it was written at, so that one replaced by the same text differs too.
fn tree(dir: &Path) -> BTreeMap<String, Option<(Vec<u8>, u64, i64)>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir).into_iter().flatten() {
        let path = entry.unwrap().path();
        let name = path.display().to_string();
        if path.is_dir() {
            found.extend(tree(&path));
            found.insert(name, None);
        } else {
            let (text, meta) = (fs::read(&path).unwrap(), fs::metadata(&path).unwrap());
            found.insert(name, Some((text, meta.ino(), meta.mtime_nsec())));
        }
    }
    found
}

/// Several instances side by side, and a `config.json` that names the token for the user: each
/// command that deletes or replaces something says which instance it acts on and touches no file of
/// another, whether the token comes from the flag, from the network's own `config.json` or from
/// the user's.
#[test]
fn a_command_that_deletes_or_replaces_reaches_the_instance_it_names_and_no_other() {
    let home = scratch("named-instance");
    let with_temp = |args: &[&str]| {
        let mut command = heartwood(&home, args);
        command.env_remove("HEARTWOOD_PATH_TEMP");
        command.env("TMPDIR", home.join("tmp"));
        command.output().unwrap()
    };
    let units = home.join("units");
    let out_dir = units.to_str().unwrap();
    fs::create_dir_all(home.join("tmp")).unwrap();
    let instances = [
        ("heartwood", "devnet"),
        ("second", "devnet"),
        ("other", "devnet"),
        ("heartwood", "devnet-two"),
        ("other", "devnet-two"),
        ("second", "devnet-two"),
    ];
    let install = |(token, network): (&str, &str)| {
        let words = ["service", "install", "--role", "relay", "--out", out_dir];
        let made = with_temp(&[&words[..], &["--token", token, "--network", network]].concat());
        assert!(made.status.success(), "{made:?}");
    };
    for (token, network) in instances {
        let flags = ["--token", token, "--network", network];
        for words in [["config", "publish"], ["config", "node-key"]] {
            let made = with_temp(&[&words[..], &flags].concat());
            assert!(made.status.success(), "{made:?}");
        }
        let data = home.join("data").join(token).join(network);
        let settings = heartwood_database::Settings::in_data_dir(&data);
        fs::create_dir_all(settings.path.parent().unwrap()).unwrap();
        fs::write(&settings.path, "").unwrap();
        install((token, network));
    }
    let own = home.join("config/heartwood");
    fs::write(own.join("config.json"), r#"{"token": "second"}"#).unwrap();
    fs::remove_file(own.join("devnet/config.json")).unwrap();
    fs::write(own.join("devnet-two/config.json"), r#"{"token": "other"}"#).unwrap();

    let cases: [(&[&str], &str, &str); 4] = [
        (&["--network", "devnet"], "second", "devnet"),
        (&["--network", "devnet-two"], "other", "devnet-two"),
        (
            &["--token", "heartwood", "--network", "devnet"],
            "heartwood",
            "devnet",
        ),
        (
            &["--token", "other", "--network", "devnet"],
            "other",
            "devnet",
        ),
    ];
    for (flags, token, network) in cases {
        let config = home.join("config").join(token).join(network);
        let name = format!("{token}-{network}");
        let instance = format!("instance: {name}");
        let removed = format!("Removed {name}-relay.service");
        let published = format!("Published the configuration to {}", config.display());
        let key = format!(
            "Wrote the node key to {}",
            config.join("node-key.json").display()
        );
        let rollback = ["snapshot", "rollback", "--height", "5"];
        let uninstall = ["service", "uninstall", "--role", "relay", "--out", out_dir];
        let commands: [(&[&str], &String, bool); 6] = [
            (&["pool", "clear", "--yes"], &instance, true),
            (&["state", "clear", "--yes"], &instance, true),
            // The empty store is refused once the instance is named.
            (&rollback, &instance, false),
            (&["config", "publish", "--force"], &published, true),
            (&["config", "node-key", "--force"], &key, true),
            (&uninstall, &removed, true),
        ];
        for (words, line, done) in commands {
            let before = tree(&home);
            let args = [words, flags].concat();
            let out = with_temp(&args);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let said = format!("{args:?}: {stdout}{}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(out.status.success(), done, "{said}");
            assert!(
                stdout.lines().any(|l| l.starts_with(line.as_str())),
                "{said}"
            );
            let after = tree(&home);
            let paths = before.keys().chain(after.keys());
            let changed: Vec<_> = paths.filter(|p| before.get(*p) != after.get(*p)).collect();
            assert!(!changed.is_empty() || !done, "{said}");
            let of_it = |path: &str| {
                let folder = format!("/{token}/{network}");
                // A folder of the token is made on the way to the instance's own.
                let up = path.ends_with(&format!("/tmp/named-instance/{token}"))
                    || path.ends_with("/tmp/named-instance");
                up || path.ends_with(&folder)
                    || path.contains(&format!("{folder}/"))
                    || path.ends_with(&format!("/{name}-relay.service"))
            };
            assert!(
                changed.iter().all(|path| of_it(path)),
                "{args:?}: {changed:?}"
            );
        }
        install((token, network));
    }
}

#[test]
fn an_unforced_clear_writes_its_marker_only_after_a_yes() {
    let home = scratch("confirm");
    fs::create_dir_all(home.join("config/node1/devnet")).unwrap();
    let marker = home.join("temp").join("clear-pool.lock");
    for (answer, written) in [("n\n", false), ("\n", false), ("y\n", true)] {
        let _ = fs::remove_dir_all(home.join("temp"));
        let mut child = heartwood(&home, &with_flags(&["pool", "clear"]))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(answer.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let asked = String::from_utf8_lossy(&out.stdout);
        assert!(
            asked.contains("Clear all unconfirmed transactions"),
            "{asked}"
        );
        assert_eq!(marker.exists(), written, "answer {answer:?}");
        assert_eq!(out.status.success(), written, "answer {answer:?}");
    }
}

#[test]
fn snapshot_rollback_refuses_an_instance_that_has_no_store() {
    let home = scratch("rollback");
    let out = run(
        &home,
        &with_flags(&["snapshot", "rollback", "--height", "5"]),
    );
    assert_eq!(out.status.code(), Some(1));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("there is no store in"), "{said}");
}

/// While an indexer of the token runs it holds the relay's lock: `snapshot rollback` names the
/// indexer, not a relay that does not run, as `relay start` does.
#[test]
fn snapshot_rollback_names_the_indexer_that_holds_the_relays_lock() {
    use heartwood_cli::instance::{InstanceFlags, resolve};
    use heartwood_cli::supervisor::{run_dir, signals::take_lock};
    let home = scratch("rollback-held");
    let env = |name: &str| {
        let dir = match name {
            "HOME" => "",
            "XDG_DATA_HOME" => "data",
            "XDG_CONFIG_HOME" => "config",
            "XDG_CACHE_HOME" => "cache",
            "XDG_STATE_HOME" => "state",
            "HEARTWOOD_PATH_TEMP" => "temp",
            _ => return None,
        };
        Some(home.join(dir).display().to_string())
    };
    let flags = InstanceFlags {
        token: Some("node1".into()),
        network: Some("devnet".into()),
    };
    let indexer = resolve(heartwood_cli::Role::Indexer, &flags, &env, &home, &home).unwrap();
    run_dir(&indexer).unwrap();
    let _held = take_lock(&indexer.lock_path()).unwrap().unwrap();
    let out = run(
        &home,
        &with_flags(&["snapshot", "rollback", "--height", "5"]),
    );
    assert_eq!(out.status.code(), Some(1));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("node1-devnet-indexer"), "{said}");
}
