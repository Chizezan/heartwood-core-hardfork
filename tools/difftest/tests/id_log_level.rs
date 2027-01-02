//! The level an identity run logs at, and what its log check can see at that level.
//!
//! The node writes a ban and a protocol violation at the level debug. Here a caller that sends
//! bodies no codec reads brings about both in the node's own code: the plugin chain of the
//! peer-to-peer server refuses the bodies, records the violation in the peers' repository, scores
//! the refusals and bans the caller, and the node's logger, at the level its options give for a
//! devnet node's variables, writes the log. The judge of the run (`difftest live-id judge`) then
//! reads that log. No line of the log is written here.
//!
//! The chain, the handlers and the known peers of that server are the stand-ins of
//! `heartwood_p2p::testing::server`; no socket is opened and no node process is started. The
//! logger is installed once for a process, so each node is this test run again as a process of
//! its own.

use std::fs::{self, File};
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;

use heartwood_core::options;
use heartwood_crypto::{Milestones, Network};
use heartwood_difftest::live_id::checks::ChainView;
use heartwood_difftest::live_id::cmd;
use heartwood_difftest::live_id::driver::{Process, Tools};
use heartwood_difftest::live_id::exec::Outcome;
use heartwood_difftest::live_id::record;
use heartwood_difftest::live_id::run::{RunDir, RunId, RunSpec};
use heartwood_difftest::live_id::setup::Setup;
use heartwood_kernel::config::Env;
use heartwood_kernel::{Clock, SystemClock};
use heartwood_p2p::PeerRepository;
use heartwood_p2p::monitor::CleanseOptions;
use heartwood_p2p::node_services::PeerSide;
use heartwood_p2p::peer::Peer;
use heartwood_p2p::scoring::{self, Violation};
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::ban_hammer::BanHammer;
use heartwood_p2p::server::plugins::{PluginParts, Plugins};
use heartwood_p2p::server::seams::{SessionId, SocketClosed};
use heartwood_p2p::testing::server::{FakeChain, FakeNode, FakePeers, StubHandlers};
use heartwood_p2p_wire::RouteId;
use heartwood_primitives::Address;
use serde_json::json;

/// The caller, an address no run of a devnet uses.
const CALLER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(127, 97, 15, 9));
/// Names the log directory to the process that is the node.
const LOG_DIR: &str = "ID_LOG_LEVEL_TEST_DIR";
/// The name of a relay's log files (`<token>-<network>-<role>`).
const STEM: &str = "node1-devnet-relay";

/// The peers of the server: a violation of an address that is no peer goes where the relay puts it
/// (`heartwood_core::app::services::MonitorSide`), into the peers' repository through the scoring;
/// the rest is the stand-in's.
#[derive(Default)]
struct Peers {
    repository: PeerRepository,
    others: FakePeers,
}

impl PeerSide for Peers {
    fn accept(&self, ip: IpAddr, port: u16) {
        self.others.accept(ip, port);
    }
    fn is_peer(&self, ip: IpAddr) -> bool {
        self.repository.has(ip)
    }
    fn record_version(&self, ip: IpAddr, version: &str) {
        self.others.record_version(ip, version);
    }
    fn mark_stale(&self, ip: IpAddr) {
        self.others.mark_stale(ip);
    }
    fn record_violation(&self, ip: IpAddr, violation: Violation) {
        let now = SystemClock.monotonic_ms();
        scoring::record_address(&self.repository, ip, violation, now);
    }
    fn peers(&self) -> Vec<Peer> {
        Vec::new()
    }
    fn remove_validators(&self, validators: &[Address]) {
        self.others.remove_validators(validators);
    }
    fn is_cold_start(&self) -> bool {
        false
    }
    fn complete_cold_start(&self) {}
    fn cleanse(&self, options: CleanseOptions) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.others.cleanse(options)
    }
}

/// The node: its logger with the variables of this process, and a caller that sends unreadable
/// bodies until it is banned.
fn be_the_node(logs: &Path) {
    let env = Env::from_vars(std::env::vars());
    let logger = options::logger(&json!({}), &env).expect("the logger's options");
    let _written = heartwood_logger::init(&logger, logs, STEM).expect("the logger");
    heartwood_kernel::info!("a relay of node1 on devnet");

    let network = json!({
        "name": "devnet", "chainId": 27_668, "hrp": "tice",
        "genesisHash": "ab".repeat(32), "epoch": "2026-01-01T00:00:00Z",
    });
    let network = Network::load(&network.to_string()).expect("a network");
    let milestones =
        json!({"milestones": [{ "height": 1, "activeValidators": 53, "blockTime": 8 }]});
    let milestones = Milestones::load(&milestones.to_string(), network.hrp).expect("milestones");
    let chain = FakeChain::at(10, milestones, network).expect("a chain");
    let p2p = options::p2p(&json!({}), &env).expect("the peer-to-peer options");
    let server = ServerOptions::from_p2p(&p2p);
    let bans = Arc::new(BanHammer::new(server.ban_seconds, Vec::new()));
    let peers = Arc::new(Peers::default());
    let plugins = Plugins::new(PluginParts {
        options: Arc::new(server),
        node: Arc::new(FakeNode::new(chain)),
        peers: peers.clone(),
        handlers: Arc::new(StubHandlers::default()),
        ban_hammer: bans.clone(),
        clock: Arc::new(SystemClock),
    });
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    for _ in 0..5 {
        let body = vec![0xff; 16];
        let (route, session) = (Some(RouteId::GetStatus), SessionId(1));
        let asked = plugins.handle(route, body, CALLER, session, SocketClosed::never());
        let refusal = runtime.block_on(asked).result.expect_err("no such body");
        assert!(refusal.message.starts_with("Payload deserialising failed"));
    }
    // Both happened, whatever the level of the log.
    let now = SystemClock.monotonic_ms();
    assert!(bans.is_banned(CALLER, now));
    assert!(peers.repository.has_violation(CALLER, now));
}

/// The variables a devnet node of a run started with `level` has in its `.env`.
fn level_variables(level: &str) -> [(&'static str, &str); 2] {
    ["HEARTWOOD_LOG_LEVEL", "HEARTWOOD_LOG_LEVEL_FILE"].map(|name| (name, level))
}

/// The run directory of an identity run at `level` with the one node of [`be_the_node`], as a run
/// leaves it for its judge.
fn run_at(level: &str, test: &str) -> (PathBuf, RunDir) {
    let results =
        std::env::temp_dir().join(format!("id-log-{}-{level}-{test}", std::process::id()));
    let dir = RunDir::of(&results, RunId::IdA);
    fs::create_dir_all(dir.logs(1)).expect("the log directory");
    let manifest = json!({ "logLevel": level }).to_string();
    fs::write(dir.devnet().join("devnet.json"), manifest).expect("the manifest");
    let spec = RunSpec::standard(RunId::IdA);
    let scenarios: Vec<String> = spec.scenarios.iter().map(|s| s.label()).collect();
    let run = json!({
        "run": "id-a", "nodes": spec.nodes, "validators": spec.validators, "rounds": spec.rounds,
        "scenarios": scenarios, "epochMs": 0,
    });
    fs::write(dir.run_json(), run.to_string()).expect("the run's description");
    let chain = ChainView {
        node: 1,
        blocks: Default::default(),
    };
    record::write_artifacts(&dir.0, &Outcome::default(), &[chain], &Default::default())
        .expect("the run's artifacts");
    // The supervisor of a node keeps what it prints beside its own log.
    let printed = File::create(dir.logs(1).join(format!("{STEM}-out.log"))).expect("the capture");
    let node = Command::new(std::env::current_exe().expect("this test"))
        .args(["--exact", test, "--nocapture"])
        .env(LOG_DIR, dir.logs(1))
        .envs(level_variables(level))
        .stdout(Stdio::from(printed))
        .status()
        .expect("the node's process");
    assert!(node.success(), "the node ended with {node}");
    (results, dir)
}

/// The lines the judge gives on the log check of the run in `results`: the verdict and what it
/// names.
fn log_check(results: &Path) -> Vec<String> {
    let judged = Command::new(env!("CARGO_BIN_EXE_difftest"))
        .args(["live-id", "judge", "--run", "id-a", "--results"])
        .arg(results)
        .output()
        .expect("the judge");
    // The run fails for its scenarios, which did not run: its lines are on the standard error.
    let text = String::from_utf8(judged.stderr).expect("the record");
    let mut lines = text
        .lines()
        .skip_while(|l| !l.starts_with("check log-faults:"));
    let verdict = lines
        .next()
        .unwrap_or_else(|| panic!("no log check: {text}"));
    let named = lines.take_while(|l| l.starts_with("  "));
    std::iter::once(verdict)
        .chain(named)
        .map(str::to_owned)
        .collect()
}

/// The level the identity runs start their devnet with.
fn level_of_a_run() -> String {
    let tools = Tools {
        heartwood: "/bin/heartwood".into(),
        txgen: "/bin/txgen".into(),
    };
    let args = Setup::of(tools, "/r".into(), RunSpec::standard(RunId::IdA)).init_args();
    let at = args.iter().position(|a| a == "--log-level");
    args[at.expect("a level is named") + 1].clone()
}

#[test]
fn a_ban_and_a_violation_in_an_identity_run_fail_its_log_check() {
    if let Some(logs) = std::env::var_os(LOG_DIR) {
        return be_the_node(Path::new(&logs));
    }
    let level = level_of_a_run();
    let test = "a_ban_and_a_violation_in_an_identity_run_fail_its_log_check";
    let (results, dir) = run_at(&level, test);
    let lines = log_check(&results);
    assert!(
        lines[0].starts_with("check log-faults: fail"),
        "at {level} the node banned a caller for a violation, and the check says: {lines:?}"
    );
    for fault in [
        "node 1: Banning 127.97.15.9 for",
        "node 1: Protocol violation by peer 127.97.15.9: RequestDecode",
    ] {
        assert!(
            lines.iter().any(|l| l.contains(fault)),
            "{fault}: {lines:?}"
        );
    }

    // Packed, which waits for the record, the logs give the same answer.
    let pack = || cmd::pack_logs(&mut Process, &dir).expect("the logs are packed");
    assert_eq!(pack(), 0, "no record is written yet");
    fs::write(dir.record(), "run id-a: fail\n").expect("the record");
    assert_eq!(pack(), 2);
    let mut left: Vec<String> = fs::read_dir(dir.logs(1))
        .expect("the log directory")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    left.sort();
    assert_eq!(
        left,
        [
            format!("{STEM}-current.log.gz"),
            format!("{STEM}-out.log.gz")
        ]
    );
    assert_eq!(log_check(&results), lines);
    assert_eq!(pack(), 0, "all are packed");

    // A log of the same name is not written over the packed one, and is still there.
    let current = dir.logs(1).join(format!("{STEM}-current.log"));
    let packed = fs::read(current.with_extension("log.gz")).expect("the packed log");
    fs::write(&current, "another log").expect("a log");
    let error = cmd::pack_logs(&mut Process, &dir).expect_err("the name is taken");
    assert!(error.contains("FileExistsError"), "{error}");
    assert_eq!(fs::read(&current).expect("the log"), b"another log");
    let after = fs::read(current.with_extension("log.gz")).expect("the packed log");
    assert_eq!(after, packed);
    fs::remove_dir_all(results).expect("the test's own directory");
}

#[test]
fn a_run_at_info_does_not_speak_of_the_ban_and_the_violation_it_cannot_see() {
    if let Some(logs) = std::env::var_os(LOG_DIR) {
        return be_the_node(Path::new(&logs));
    }
    let test = "a_run_at_info_does_not_speak_of_the_ban_and_the_violation_it_cannot_see";
    let (results, dir) = run_at("info", test);
    // The node logged, and neither line is among what it wrote.
    let log = fs::read_to_string(dir.logs(1).join(format!("{STEM}-current.log"))).expect("a log");
    assert!(
        log.contains("INFO: a relay of node1") && !log.contains("DEBUG"),
        "{log}"
    );
    let lines = log_check(&results);
    assert!(lines[0].starts_with("check log-faults: pass"), "{lines:?}");
    assert!(lines[0].contains("the nodes logged at info"), "{lines:?}");
    assert!(
        lines[0].contains("nothing is said about a ban or a violation"),
        "{lines:?}"
    );
    fs::remove_dir_all(results).expect("the test's own directory");
}
