//! Where the temporary files of SQLite lie in a node that `heartwood supervise` started, and what is
//! left of them after a crash. The node is this test program again: it sorts more rows than SQLite
//! keeps in memory and stops in the middle, its file open.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use heartwood_cli::process;
use heartwood_cli::seams::{Instance, Role};
use heartwood_cli::supervisor::SuperviseArgs;
use heartwood_cli::supervisor::state::SupervisorState;
use heartwood_kernel::paths::Paths;
use rusqlite::Connection;

/// Set for the supervisor and so for its node: this program is the node, not the test.
const NODE: &str = "HW_TEMPORARY_FILES_NODE";
const TEST: &str =
    "a_supervised_nodes_temporary_files_lie_with_its_data_and_none_is_left_by_a_crash";

/// The node: a sort in the middle, then wait to be killed.
fn node() -> ! {
    let data = PathBuf::from(std::env::var_os("HEARTWOOD_PATH_DATA").unwrap());
    let store = Connection::open(data.join("store.db")).unwrap();
    let rows = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60000)
         SELECT randomblob(200) AS x FROM n ORDER BY x";
    let mut sort = store.prepare(rows).unwrap();
    let mut sorted = sort.query([]).unwrap();
    assert!(sorted.next().unwrap().is_some());
    fs::write(data.join("sorting"), "").unwrap();
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

/// A supervisor and its node, killed when the test ends early.
struct Started<'a>(&'a Instance, Child);

impl Drop for Started<'_> {
    fn drop(&mut self) {
        let _ = process::kill(self.0);
        let _ = self.1.wait();
    }
}

/// Start the node and wait until it sorts.
fn start(instance: &Instance) -> Started<'_> {
    let _ = fs::remove_file(instance.paths.data.join("sorting"));
    let this = std::env::current_exe().unwrap().into_os_string();
    let argv = [this, TEST.into(), "--exact".into(), "--nocapture".into()];
    let supervisor = Command::new(env!("CARGO_BIN_EXE_heartwood"))
        .args(SuperviseArgs::command_line(instance, &argv, false))
        .env_remove("SQLITE_TMPDIR")
        .env_remove("TMPDIR")
        .envs(process::path_env(instance))
        .env("HOME", &instance.paths.config)
        .env("XDG_DATA_HOME", instance.paths.config.join("index"))
        .env(NODE, "1")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let started = Started(instance, supervisor);
    for _ in 0..1500 {
        if instance.paths.data.join("sorting").exists() {
            return started;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("the node does not sort");
}

/// The folders of the files without a name that the process `pid` holds open.
fn folders(pid: u32) -> Vec<PathBuf> {
    let open = fs::read_dir(format!("/proc/{pid}/fd")).unwrap().flatten();
    let to = open.filter_map(|entry| fs::read_link(entry.path()).ok());
    let gone = to.filter(|to| to.to_string_lossy().ends_with(" (deleted)"));
    gone.filter_map(|to| Some(to.parent()?.to_path_buf()))
        .collect()
}

/// The names in the directory `dir`, sorted.
fn names(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = (fs::read_dir(dir).unwrap())
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

#[test]
fn a_supervised_nodes_temporary_files_lie_with_its_data_and_none_is_left_by_a_crash() {
    if std::env::var_os(NODE).is_some() {
        node();
    }
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("core-temporary-files-{}", std::process::id()));
    fs::create_dir_all(root.join("data")).unwrap();
    fs::create_dir_all(root.join("config")).unwrap();
    let root = fs::canonicalize(&root).unwrap();
    let at = |name: &str| root.join(name);
    let instance = Instance {
        token: "t".into(),
        network: "devnet".into(),
        role: Role::Relay,
        paths: Paths {
            config: at("config"),
            data: at("data"),
            cache: at("cache"),
            log: at("log"),
            temp: at("temp"),
        },
    };
    // The start, a crash of the supervisor and its node in the middle of the sort, the next start.
    for _ in 0..2 {
        let started = start(&instance);
        let state = SupervisorState::read(&instance.state_path()).unwrap();
        assert_eq!(folders(state.unwrap().pid.unwrap()), [at("data")]);
        drop(started);
        assert_eq!(names(&at("data")), ["run", "sorting", "store.db"]);
    }
    fs::remove_dir_all(&root).unwrap();
}
