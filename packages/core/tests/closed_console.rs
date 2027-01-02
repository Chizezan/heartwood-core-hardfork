//! A development devnet whose commands and roles have no console: a pipe whose reader is gone, or an
//! output that takes nothing (`/dev/full`). The `devnet` commands end as their work or their answer
//! says, and a relay and a forger, run by hand without a supervisor, go on forging and end with their
//! own exit status. On the address prefix of the worktree's loopback block in
//! `HEARTWOOD_DEVNET_PREFIX`.

#![cfg(feature = "devnet")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The devnet's directory for `name`, not made yet, in a new scratch directory.
fn root(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("closed-console")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("home")).unwrap();
    dir.join("devnet")
}

/// The console of a command: gone, or `full`.
fn console(full: bool) -> Stdio {
    if full {
        let full = std::fs::File::options().write(true).open("/dev/full");
        return full.unwrap().into();
    }
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer.into()
}

/// `heartwood devnet <args> --dir <root>` with the output `stdout`.
fn devnet(root: &Path, args: &[&str], stdout: Stdio) -> Output {
    Command::new(env!("CARGO_BIN_EXE_heartwood"))
        .arg("devnet")
        .args(args)
        .arg("--dir")
        .arg(root)
        .stdout(stdout)
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

/// What `devnet <args>` prints; it must succeed.
fn printed(root: &Path, args: &[&str]) -> String {
    let out = devnet(root, args, Stdio::piped());
    assert!(out.status.success(), "devnet {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// `devnet init` of one validator node.
const INIT: [&str; 6] = [
    "init",
    "--validators",
    "1",
    "--epoch-delay",
    "5",
    "--address-prefix",
];

fn prefix() -> String {
    std::env::var("HEARTWOOD_DEVNET_PREFIX").unwrap_or_else(|_| "127.10.8".into())
}

/// The environment `devnet env` gives node 1.
fn node_env(root: &Path) -> Vec<(String, String)> {
    let text = printed(root, &["env", "1"]);
    let pairs = text.lines().filter_map(|line| line.split_once('='));
    pairs.map(|(k, v)| (k.to_owned(), v.to_owned())).collect()
}

#[test]
fn the_devnet_commands_end_as_their_work_or_their_answer_says() {
    let prefix = prefix();
    let root = root("commands");
    let init = [&INIT[..], &[&prefix]].concat();
    for full in [false, true] {
        let made = devnet(&root, &[&init[..], &["--force"]].concat(), console(full));
        assert_eq!(made.status.code(), Some(0), "full {full}: {made:?}");
        let env = node_env(&root);
        let logs = env.iter().find(|(name, _)| name == "HEARTWOOD_PATH_LOG");
        let logs = Path::new(&logs.unwrap().1);
        std::fs::create_dir_all(logs).unwrap();
        std::fs::write(logs.join("node1-devnet-relay-current.log"), "a line\n").unwrap();
        assert_eq!(printed(&root, &["logs"]), "node1/relay: a line\n");
        for args in [
            &["status"][..],
            &["status", "--json"],
            &["env", "1"],
            &["logs"],
            &["logs", "--follow"],
        ] {
            let out = devnet(&root, args, console(full));
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(i32::from(full)), "{args:?}: {said}");
            let named = "the output cannot be written: No space left on device (os error 28)\n";
            assert_eq!(said, if full { named } else { "" }, "{args:?}");
        }
    }
}

/// `heartwood <role> run` of node 1 with no console at all, as a manager starts it whose log
/// collector ended.
fn role(root: &Path, role: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_heartwood"));
    command
        .args([role, "run", "--token", "node1", "--network", "devnet"])
        .envs(node_env(root))
        .env("HOME", root.with_file_name("home"))
        .stdin(Stdio::null())
        .stdout(console(false))
        .stderr(console(false));
    command
}

/// Kills what the test started when it fails on the way.
struct Killed(std::process::Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "devnet"]
fn a_relay_and_a_forger_without_a_console_forge_and_end_with_their_own_status() {
    let prefix = prefix();
    let root = root("roles");
    printed(&root, &[&INIT[..], &[&prefix]].concat());
    // The chain's epoch is set anew by the first start.
    printed(&root, &["start"]);
    printed(&root, &["wait", "--height", "2", "--timeout", "120"]);
    printed(&root, &["stop"]);

    let mut relay = Killed(role(&root, "relay").spawn().unwrap());
    let mut forger = Killed(role(&root, "forger").spawn().unwrap());
    printed(&root, &["wait", "--height", "6", "--timeout", "180"]);
    // A second one of each finds the lock held: its error has nowhere to go, its status stays.
    for name in ["relay", "forger"] {
        let refused = role(&root, name).status().unwrap();
        assert_eq!(refused.code(), Some(1), "{name}: {refused}");
    }
    for (name, node) in [("forger", &mut forger), ("relay", &mut relay)] {
        assert!(node.0.try_wait().unwrap().is_none(), "the {name} ended");
        let pid = node.0.id().to_string();
        let sent = Command::new("kill").args(["-TERM", &pid]).status();
        assert!(sent.unwrap().success());
        let ended = node.0.wait().unwrap();
        assert_eq!(ended.code(), Some(0), "{name}: {ended}");
    }
}
