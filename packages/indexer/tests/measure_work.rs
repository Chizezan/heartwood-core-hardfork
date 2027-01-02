//! The measurement routes keep what is over: the answer at a new block reads and measures only what
//! came after the answer before it, however many closed intervals lie behind it. The work is
//! counted ([`heartwood_indexer::measure::work`]: rows read, runs of snapshots, stretches of
//! weight and payments gone through), not timed.
//!
//! Two chains of the same daily pattern, one of five days and one of fourteen, are replayed into
//! an index. The routes answer at the block before the last; the last block ends an interval, and
//! the work of the answers at it must not grow by as much as one unit per closed interval.

mod measure_chain;

use std::path::{Path, PathBuf};

use heartwood_blockchain::CommitObserver;
use heartwood_indexer::measure;
use heartwood_indexer::reader::Reader;
use measure_chain::{Node, Run, Script, World};
use serde_json::{Value, json};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

const DAY: i64 = 86_400;

/// The corpus's `daily-basic` with a payment of the payout address to each voter every day, for
/// `days` days.
fn script(days: i64) -> Script {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/measure/daily-basic.jsonl"),
    )
    .expect("the corpus file");
    let line = text.lines().nth(1).expect("the script line");
    let mut value: Value = serde_json::from_str(line).expect("JSON");
    let script = &mut value["script"];
    let mut events: Vec<Value> = script["events"]
        .as_array()
        .expect("events")
        .iter()
        .filter(|event| event["kind"] != "transfer")
        .cloned()
        .collect();
    for day in 3..days {
        let pay = |to: &str| json!([to, "100000000000000000"]);
        events.push(json!({
            "at": day * DAY + 7_200, "from": "p0", "kind": "transfer", "memo": "",
            "outputs": [pay("a"), pay("b"), pay("c")],
        }));
    }
    script["events"] = Value::Array(events);
    script["end"] = json!(days * DAY);
    script["name"] = json!(format!("work-{days}"));
    Script::read(script)
}

/// The answers whose work is counted.
fn ask(node: &Node, world: &World) -> Vec<Value> {
    let validator = json!({ "name": world.name_of("v0") });
    vec![
        node.ask(
            "/validator/sharing",
            json!({ "validator_identifier": validator, "limit": 100 }),
        ),
        node.ask("/validator/snapshot", json!({})),
    ]
}

/// The same answers at the block `height`.
fn ask_at(node: &Node, world: &World, height: u32) -> Vec<Value> {
    let validator = json!({ "name": world.name_of("v0") });
    let block = json!({ "index": height });
    vec![
        node.ask(
            "/validator/sharing",
            json!({ "validator_identifier": validator, "limit": 100, "block_identifier": block }),
        ),
        node.ask("/validator/snapshot", json!({ "block_identifier": block })),
    ]
}

/// The work of the answers at the last block of a chain of `days` days, after answers at the block
/// before it, and the number of closed intervals the sharing answer shows.
fn work_at_the_last_block(days: i64) -> (u64, usize) {
    let mut world = World::new(script(days), &vectors());
    let mut node = Node::new(&world, "work");
    let mut run = Run::new(&world);
    node.observer.restarted(&run.state);
    while let Some(made) = run.step(&mut world) {
        if made.time == days * DAY {
            ask(&node, &world);
            node.saved(&run.state, &made.bytes, &made.processed);
            let before = measure::work();
            let answers = ask(&node, &world);
            let work = measure::work().saturating_sub(before);
            let intervals = answers[0]["intervals"].as_array().expect("intervals");
            let closed = intervals
                .iter()
                .filter(|item| item["state"] == "closed")
                .count();
            return (work, closed);
        }
        node.saved(&run.state, &made.bytes, &made.processed);
    }
    panic!("the chain has no block at its end");
}

/// The work of the answers at each block of `below` under the last one of a chain of `days` days,
/// after answers at the last block alone, and the number of closed intervals. The answers are those
/// of a reader that was asked nothing before.
fn work_below_the_last_block(days: i64, below: &[u32]) -> (Vec<u64>, usize) {
    let mut world = World::new(script(days), &vectors());
    let mut node = Node::new(&world, "below");
    let mut run = Run::new(&world);
    node.observer.restarted(&run.state);
    while let Some(made) = run.step(&mut world) {
        node.saved(&run.state, &made.bytes, &made.processed);
        if made.time == days * DAY {
            break;
        }
    }
    let last = run.state.height();
    let answers = ask(&node, &world);
    let intervals = answers[0]["intervals"].as_array().expect("intervals");
    let closed = intervals
        .iter()
        .filter(|item| item["state"] == "closed")
        .count();
    let mut works = Vec::new();
    let mut warm = Vec::new();
    for by in below {
        let before = measure::work();
        warm.push(ask_at(&node, &world, last - by));
        works.push(measure::work().saturating_sub(before));
    }
    for (by, warm) in below.iter().zip(warm) {
        let path = node.context.reader.path().to_path_buf();
        node.context.reader = Reader::open(&path, 2).expect("a reader");
        assert_eq!(warm, ask_at(&node, &world, last - by), "{by} below");
    }
    assert_eq!(ask(&node, &world), answers);
    (works, closed)
}

#[test]
fn the_work_of_an_answer_just_below_the_newest_block_does_not_grow_with_the_closed_intervals() {
    let below = [1, 7, 50];
    // ten days at least: the last blocks of a shorter chain are among its first intervals, which
    // hold less
    let (short, closed_short) = work_below_the_last_block(10, &below);
    let (long, closed_long) = work_below_the_last_block(19, &below);
    assert!(
        closed_long >= closed_short + 9,
        "{closed_short} {closed_long}"
    );
    let more = u64::try_from(closed_long - closed_short).expect("a count");
    assert!(short[0] > 0);
    for (at, (short, long)) in short.iter().zip(&long).enumerate() {
        assert!(
            *long < short + more,
            "work {short} and {long} at {closed_short} and {closed_long} closed intervals, {} below",
            below[at]
        );
    }
}

#[test]
fn the_work_of_an_answer_at_a_new_block_does_not_grow_with_the_closed_intervals() {
    let (short, closed_short) = work_at_the_last_block(5);
    let (long, closed_long) = work_at_the_last_block(14);
    assert!(
        closed_long >= closed_short + 9,
        "{closed_short} {closed_long}"
    );
    assert!(short > 0);
    // the days differ by a row here and there; a measurement of every closed interval again would
    // add the work of a whole interval for each
    let more = u64::try_from(closed_long - closed_short).expect("a count");
    assert!(
        long < short + more,
        "work {short} and {long} at {closed_short} and {closed_long} closed intervals"
    );
}
