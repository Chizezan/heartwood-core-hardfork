//! The measurement corpus against the real pipeline (`tests/measure/README.md`).
//!
//! Each file of the corpus is a scripted chain of valid operations with the figures that
//! `idref.measure` gives for it at each as-of block. Here the script is replayed over production
//! keys: the builders make every transaction, the producers sign every block, the block processor
//! judges them, and the indexer's observer (the code the indexer process runs on its node thread)
//! saves each applied block into a real index file. At each as-of block the routes of the
//! measurements are asked and every figure is compared with the reference's, to the base unit. The
//! chain itself is checked against the corpus first: the digest of its blocks (height, time,
//! producer and forger payout) must be the one the reference computed.
//!
//! The blocks and transactions are the ones the rules make; nothing here changes a byte.

mod measure_chain;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use heartwood_blockchain::CommitObserver;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Address, hex};
use measure_chain::{EPOCH, HRP, Node, Script, World};
use serde_json::{Value, json};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

fn corpus_file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/measure")
        .join(format!("{name}.jsonl"))
}

/// The differences found, with where.
#[derive(Default)]
struct Differences(Vec<String>);

impl Differences {
    fn same(&mut self, what: &str, got: &Value, want: &Value) {
        if got != want {
            self.0.push(format!(
                "{what}\n   got:  {}\n   want: {}",
                short(&got.to_string()),
                short(&want.to_string())
            ));
        }
    }
}

fn short(text: &str) -> String {
    if text.len() > 900 {
        format!("{}...", text.chars().take(900).collect::<String>())
    } else {
        text.to_owned()
    }
}

/// An object without the keys named and without the null members.
fn trimmed(value: &Value, drop: &[&str]) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, member)| !drop.contains(&key.as_str()) && !member.is_null())
                .map(|(key, member)| (key.clone(), trimmed(member, drop)))
                .collect(),
        ),
        Value::Array(list) => Value::Array(list.iter().map(|m| trimmed(m, drop)).collect()),
        other => other.clone(),
    }
}

struct Names {
    labels: BTreeMap<String, String>,
}

impl Names {
    fn of(world: &World) -> Names {
        Names {
            labels: world
                .labels
                .iter()
                .map(|(address, label)| (Address::from_bytes(*address).to_text(HRP), label.clone()))
                .collect(),
        }
    }

    fn label(&self, address: &str) -> Value {
        Value::from(
            self.labels
                .get(address)
                .cloned()
                .unwrap_or_else(|| address.to_owned()),
        )
    }
}

/// All the intervals of the validator, oldest first, as the reference writes them (without the
/// voters' lines), and for each voter label its lines.
fn intervals_of(node: &Node, name: &str, extra: Value) -> Vec<Value> {
    let mut all: Vec<Value> = Vec::new();
    let mut offset = 0_u64;
    loop {
        let mut request =
            json!({ "validator_identifier": { "name": name }, "offset": offset, "limit": 100 });
        request
            .as_object_mut()
            .expect("an object")
            .extend(extra.as_object().expect("an object").clone());
        let answer = node.ask("/validator/sharing", request);
        let page = answer["intervals"].as_array().expect("intervals").clone();
        for interval in page {
            all.push(interval);
        }
        match answer["next_offset"].as_u64() {
            Some(next) => offset = next,
            None => break,
        }
    }
    all.reverse();
    all
}

/// The answers of `/validator/sharing/voters` for one interval of the validator, page after page
/// of `limit` voters, with the options `extra`.
fn voter_pages(node: &Node, name: &str, start: &Value, limit: u32, extra: &Value) -> Vec<Value> {
    let mut pages: Vec<Value> = Vec::new();
    let mut request = json!({
        "validator_identifier": { "name": name }, "start_seconds": start, "limit": limit,
    });
    request
        .as_object_mut()
        .expect("an object")
        .extend(extra.as_object().expect("an object").clone());
    loop {
        let answer = node.ask("/validator/sharing/voters", request.clone());
        let next = answer.get("next_after").cloned();
        pages.push(answer);
        match next {
            Some(address) => request["after"] = address,
            None => return pages,
        }
    }
}

/// The rows of `pages` by the label of their voter; every page but the last holds `limit` rows, and
/// the addresses ascend.
fn rows_of(names: &Names, pages: &[Value], limit: usize) -> Value {
    let mut rows = serde_json::Map::new();
    let mut before: Option<Address> = None;
    for (at, page) in pages.iter().enumerate() {
        let list = page["voters"].as_array().expect("voters");
        assert!(list.len() == limit || at + 1 == pages.len(), "{page}");
        for row in list {
            let address = row["address"].as_str().expect("an address");
            let parsed = Address::parse(address, HRP).expect("an address");
            assert!(before.is_none_or(|before| before < parsed), "{page}");
            before = Some(parsed);
            let line = trimmed(row, &["address"]);
            let label = names.label(address).as_str().expect("a label").to_owned();
            assert!(rows.insert(label, line).is_none(), "a voter twice");
        }
    }
    Value::Object(rows)
}

/// Every interval's voters as `/validator/sharing/voters` lists them, two on a page, against the
/// reference's lines and the interval `/validator/sharing` answers.
fn compare_voters(
    (node, names): (&Node, &Names),
    label: &str,
    name: &str,
    wanted: &[Value],
    diffs: &mut Differences,
    place: &Place<'_>,
) {
    let shown = intervals_of(node, name, at_block(json!({}), place.block));
    for (at_index, (interval, want)) in shown.iter().zip(wanted).enumerate() {
        let extra = at_block(json!({}), place.block);
        let pages = voter_pages(node, name, &interval["start_seconds"], 2, &extra);
        let what = format!("{} {label} interval {at_index} voter list", place.text);
        diffs.same(&what, &rows_of(names, &pages, 2), &want["voters"]);
        let count = Value::from(want["voters"].as_object().expect("voters").len());
        for page in &pages {
            diffs.same(&what, &page["interval"], interval);
            diffs.same(&what, &page["voter_count"], &count);
            diffs.same(&what, &page["total_count"], &count);
            diffs.same(&what, &json!(page.get("below_min")), &Value::Null);
        }
    }
}

/// Where a comparison reads: the words that describe it, and the block it names (none: the tip).
struct Place<'a> {
    text: &'a str,
    block: Option<u32>,
}

/// A request that names the block it is read at, when one is given.
fn at_block(mut request: Value, block: Option<u32>) -> Value {
    if let Some(height) = block {
        request["block_identifier"] = json!({ "index": height });
    }
    request
}

fn with_label(names: &Names, interval: &Value) -> Value {
    let mut shown = trimmed(interval, &["start_ms", "end_ms", "voter"]);
    let address = shown["terms"]["payout_address"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    shown["terms"]["payout_address"] = names.label(&address);
    shown
}

fn zero_line() -> Value {
    json!({ "credited": "0", "expected": "0", "shortfall": "0" })
}

/// What a comparison reads from: the replayed index, its world and the names of its accounts.
struct Cx<'a> {
    node: &'a Node,
    world: &'a World,
    names: &'a Names,
}

fn compare_sharing(
    cx: &Cx<'_>,
    label: &str,
    name: &str,
    want: &Value,
    diffs: &mut Differences,
    at: &str,
) {
    let (node, world, names) = (cx.node, cx.world, cx.names);

    let got = intervals_of(node, name, json!({}));
    let wanted = want["intervals"].as_array().expect("intervals");
    let shown: Vec<Value> = got.iter().map(|i| with_label(names, i)).collect();
    let wanted_plain: Vec<Value> = wanted.iter().map(|i| trimmed(i, &["voters"])).collect();
    diffs.same(
        &format!("{at} {label} intervals"),
        &Value::Array(shown),
        &Value::Array(wanted_plain),
    );
    // the summary
    let answer = node.ask(
        "/validator/sharing",
        json!({ "validator_identifier": { "name": name }, "limit": 1 }),
    );
    diffs.same(
        &format!("{at} {label} summary"),
        &trimmed(&answer["summary"], &[]),
        &want["summary"],
    );
    for days in [30_u64, 90, 365] {
        let answer = node.ask(
            "/validator/sharing",
            json!({ "validator_identifier": { "name": name }, "window_days": days, "limit": 1 }),
        );
        diffs.same(
            &format!("{at} {label} window {days}"),
            &trimmed(&answer["summary"], &[]),
            &want["windows"][days.to_string()],
        );
    }
    // each voter's lines
    for voter in world.actors.keys() {
        let is_validator = voter.len() > 1
            && voter.starts_with('v')
            && voter[1..].bytes().all(|b| b.is_ascii_digit());
        if is_validator || voter == "sink" {
            continue;
        }
        let address = Address::from_bytes(*world.actors[voter].address.as_bytes()).to_text(HRP);
        let lines = intervals_of(node, name, json!({ "voter": address }));
        let mut expected_sum = (0_u128, 0_u128);
        for (at_index, interval) in lines.iter().enumerate() {
            let want_line = wanted[at_index]["voters"]
                .get(voter)
                .cloned()
                .unwrap_or_else(zero_line);
            diffs.same(
                &format!("{at} {label} interval {at_index} voter {voter}"),
                &interval["voter"],
                &want_line,
            );
            if want["intervals"][at_index]["state"] == "closed" {
                expected_sum.0 += want_line["expected"]
                    .as_str()
                    .unwrap_or("0")
                    .parse::<u128>()
                    .unwrap_or(0);
                expected_sum.1 += want_line["credited"]
                    .as_str()
                    .unwrap_or("0")
                    .parse::<u128>()
                    .unwrap_or(0);
            }
        }
        let answer = node.ask(
            "/validator/sharing",
            json!({ "validator_identifier": { "name": name }, "voter": address, "limit": 1 }),
        );
        diffs.same(
            &format!("{at} {label} summary of voter {voter}"),
            &answer["summary"]["voter"],
            &json!({
                "expected": expected_sum.0.to_string(),
                "credited": expected_sum.1.to_string(),
                "shortfall": (expected_sum.0 - expected_sum.1).to_string(),
            }),
        );
    }
}

/// The intervals, the summary and the windows read with the block named: the answers of the chain
/// as it stood at that block, whatever the index holds beyond it.
fn compare_sharing_at(
    cx: &Cx<'_>,
    label: &str,
    name: &str,
    want: &Value,
    diffs: &mut Differences,
    at: &str,
    height: u32,
) {
    let (node, names) = (cx.node, cx.names);
    let got = intervals_of(node, name, at_block(json!({}), Some(height)));
    let shown: Vec<Value> = got.iter().map(|i| with_label(names, i)).collect();
    let wanted: Vec<Value> = want["intervals"]
        .as_array()
        .expect("intervals")
        .iter()
        .map(|i| trimmed(i, &["voters"]))
        .collect();
    diffs.same(
        &format!("{at} {label} intervals"),
        &Value::Array(shown),
        &Value::Array(wanted),
    );
    let answer = node.ask(
        "/validator/sharing",
        at_block(
            json!({ "validator_identifier": { "name": name }, "limit": 1 }),
            Some(height),
        ),
    );
    diffs.same(
        &format!("{at} {label} summary"),
        &trimmed(&answer["summary"], &[]),
        &want["summary"],
    );
    for days in [30_u64, 90, 365] {
        let answer = node.ask(
            "/validator/sharing",
            at_block(
                json!({ "validator_identifier": { "name": name }, "window_days": days, "limit": 1 }),
                Some(height),
            ),
        );
        diffs.same(
            &format!("{at} {label} window {days}"),
            &trimmed(&answer["summary"], &[]),
            &want["windows"][days.to_string()],
        );
    }
}

fn entry_plain(names: &Names, entry: &Value, epoch: u64) -> Value {
    let mut out = trimmed(
        entry,
        &[
            "block_identifier",
            "timestamp",
            "transaction_identifier",
            "effective_from_ms",
        ],
    );
    out["height"] = entry["block_identifier"]["index"].clone();
    let seconds = entry["timestamp"].as_u64().unwrap_or(0) / 1000 - epoch;
    out["time_seconds"] = Value::from(seconds);
    if let Some(address) = entry["payout_address"].as_str() {
        out["payout_address"] = names.label(address);
    }
    out
}

fn compare_terms(
    node: &Node,
    names: &Names,
    label: &str,
    name: &str,
    want: &Value,
    diffs: &mut Differences,
    place: &Place<'_>,
) {
    let at = place.text;
    let answer = node.ask(
        "/validator/terms",
        at_block(
            json!({ "validator_identifier": { "name": name } }),
            place.block,
        ),
    );
    let got: Vec<Value> = answer["terms"]
        .as_array()
        .expect("terms")
        .iter()
        .map(|entry| entry_plain(names, entry, EPOCH))
        .collect();
    diffs.same(
        &format!("{at} {label} terms"),
        &Value::Array(got),
        &want["terms"],
    );
    let in_force = answer
        .get("in_force")
        .map_or(Value::Null, |entry| entry_plain(names, entry, EPOCH));
    diffs.same(
        &format!("{at} {label} in_force"),
        &in_force,
        &want["in_force"],
    );
}

fn compare_declarations(
    node: &Node,
    label: &str,
    name: &str,
    want: &Value,
    diffs: &mut Differences,
    place: &Place<'_>,
) {
    let at = place.text;
    let answer = node.ask(
        "/validator/declarations",
        at_block(
            json!({ "validator_identifier": { "name": name } }),
            place.block,
        ),
    );
    let plain = |entry: &Value| -> Value {
        let mut out = trimmed(
            entry,
            &["block_identifier", "timestamp", "transaction_identifier"],
        );
        out["height"] = entry["block_identifier"]["index"].clone();
        out["time_seconds"] = Value::from(entry["timestamp"].as_u64().unwrap_or(0) / 1000 - EPOCH);
        out
    };
    let got: Vec<Value> = answer["declarations"]
        .as_array()
        .expect("declarations")
        .iter()
        .map(plain)
        .collect();
    let want_all: Vec<Value> = want["declarations"]["all"]
        .as_array()
        .expect("all")
        .iter()
        .map(|entry| trimmed(entry, &["position"]))
        .collect();
    diffs.same(
        &format!("{at} {label} declarations"),
        &Value::Array(got),
        &Value::Array(want_all),
    );
    let current = answer.get("current").map_or(Value::Null, plain);
    let want_current = if want["declarations"]["current"].is_null() {
        Value::Null
    } else {
        trimmed(&want["declarations"]["current"], &["position"])
    };
    diffs.same(
        &format!("{at} {label} current declaration"),
        &current,
        &want_current,
    );
}

fn compare_block_reads(
    node: &Node,
    label: &str,
    name: &str,
    want: &Value,
    block: Option<u32>,
    diffs: &mut Differences,
    at: &str,
) {
    let mut extra = json!({ "validator_identifier": { "name": name } });
    let mut plain = json!({});
    if let Some(height) = block {
        extra["block_identifier"] = json!({ "index": height });
        plain["block_identifier"] = json!({ "index": height });
    }
    let funding = node.ask("/validator/funding", extra.clone());
    diffs.same(
        &format!("{at} {label} funding"),
        &funding["funding"],
        &want["funding"],
    );
    let reliability = node.ask("/validator/reliability", extra);
    diffs.same(
        &format!("{at} {label} reliability"),
        &trimmed(&reliability["windows"], &[]),
        &trimmed(&want["reliability"], &[]),
    );
    let mut request = plain;
    request["limit"] = Value::from(100);
    let snapshot = node.ask("/validator/snapshot", request);
    let record = snapshot["validators"]
        .as_array()
        .expect("validators")
        .iter()
        .find(|record| record["name"] == name)
        .cloned()
        .unwrap_or(Value::Null);
    diffs.same(
        &format!("{at} {label} snapshot record"),
        &trimmed(&record, &["name", "address", "registration_height"]),
        &want["snapshot_record"],
    );
}

fn check_asof(
    node: &Node,
    world: &World,
    names: &Names,
    meta: &Value,
    asof: &Value,
    diffs: &mut Differences,
) {
    let at = format!("as of {} (height {})", asof["time"], asof["height"]);
    for label in meta["reported"].as_array().expect("reported") {
        let label = label.as_str().expect("a label");
        let name = meta["validators"][label].as_str().expect("a name");
        let want = &asof["validators"][label];
        let place = Place {
            text: &at,
            block: None,
        };
        compare_terms(node, names, label, name, want, diffs, &place);
        compare_declarations(node, label, name, want, diffs, &place);
        compare_sharing(&Cx { node, world, names }, label, name, want, diffs, &at);
        let wanted = want["intervals"].as_array().expect("intervals");
        compare_voters((node, names), label, name, wanted, diffs, &place);
        compare_block_reads(node, label, name, want, None, diffs, &at);
    }
}

fn read_corpus(name: &str) -> (Value, Value, Vec<Value>) {
    let text = std::fs::read_to_string(corpus_file(name)).expect("the corpus file");
    let mut lines = text.lines();
    let meta: Value = serde_json::from_str(lines.next().expect("meta")).expect("JSON");
    let script: Value = serde_json::from_str(lines.next().expect("script")).expect("JSON");
    let asof: Vec<Value> = lines
        .map(|line| serde_json::from_str::<Value>(line).expect("JSON")["asof"].clone())
        .collect();
    (meta["meta"].clone(), script["script"].clone(), asof)
}

/// Replay the chain `name` into an index, asking the measurements at each as-of block. Returns
/// the node, the world and the corpus pieces.
fn replay(name: &str, diffs: &mut Differences) -> (Node, World, Value, Vec<Value>) {
    let (meta, script, asof) = read_corpus(name);
    let mut world = World::new(Script::read(&script), &vectors());
    let mut node = Node::new(&world, "corpus");
    let names = Names::of(&world);
    let mut run = measure_chain::Run::new(&world);
    node.observer.restarted(&run.state);
    assert_eq!(node.health.failure(), None);
    let mut digest = String::new();
    let wanted: BTreeMap<u64, Value> = asof
        .iter()
        .map(|record| (record["height"].as_u64().expect("a height"), record.clone()))
        .collect();
    if let Some(record) = wanted.get(&1) {
        check_asof(&node, &world, &names, &meta, record, diffs);
    }
    while let Some(made) = run.step(&mut world) {
        node.saved(&run.state, &made.bytes, &made.processed);
        let economics = &made.processed.applied.economics;
        let producer = world
            .labels
            .get(economics.producer.as_bytes())
            .cloned()
            .expect("a validator");
        digest.push_str(&format!(
            "{} {} {} {}\n",
            run.state.height(),
            made.time,
            producer,
            economics.forger_payout.units()
        ));
        if let Some(record) = wanted.get(&u64::from(run.state.height())) {
            // The script adds accounts on the way.
            let names = Names::of(&world);
            check_asof(&node, &world, &names, &meta, record, diffs);
        }
    }
    assert!(
        run.events_done(),
        "{name}: events after the end of the chain"
    );
    assert_eq!(
        hex::encode(&sha256(digest.as_bytes())),
        meta["block_digest"].as_str().expect("a digest"),
        "{name}: the blocks are not the ones the reference measured"
    );
    assert_eq!(
        u64::from(run.state.height()),
        meta["tip_height"].as_u64().expect("tip")
    );
    (node, world, meta, asof)
}

fn run(name: &str) {
    let mut diffs = Differences::default();
    let (node, world, meta, asof) = replay(name, &mut diffs);
    let names = Names::of(&world);
    let cx = Cx {
        node: &node,
        world: &world,
        names: &names,
    };
    // the same figures read afterwards, with the block named (terms, declarations, sharing,
    // funding, reliability, snapshot)
    for record in &asof {
        let height = u32::try_from(record["height"].as_u64().expect("a height")).expect("u32");
        for label in meta["reported"].as_array().expect("reported") {
            let label = label.as_str().expect("a label");
            let name = meta["validators"][label].as_str().expect("a name");
            let want = &record["validators"][label];
            let at = format!("later, as of height {height}");
            let place = Place {
                text: &at,
                block: Some(height),
            };
            compare_terms(&node, &names, label, name, want, &mut diffs, &place);
            compare_declarations(&node, label, name, want, &mut diffs, &place);
            compare_sharing_at(&cx, label, name, want, &mut diffs, &at, height);
            let wanted = want["intervals"].as_array().expect("intervals");
            compare_voters((&node, &names), label, name, wanted, &mut diffs, &place);
            compare_block_reads(&node, label, name, want, Some(height), &mut diffs, &at);
        }
    }
    assert!(
        diffs.0.is_empty(),
        "{name}: {} figures differ:\n{}",
        diffs.0.len(),
        diffs
            .0
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

macro_rules! chains {
    ($($test:ident => $name:expr),* $(,)?) => {
        $(
            #[test]
            fn $test() {
                run($name);
            }
        )*

        const NAMES: &[&str] = &[$($name),*];
    };
}

chains! {
    busy_blocks => "busy-blocks",
    daily_basic => "daily-basic",
    daily_to_weekly => "daily-to-weekly",
    declarations_memos => "declarations-memos",
    donations => "donations",
    funding_timing => "funding-timing",
    late_joiner => "late-joiner",
    never_paid => "never-paid",
    no_voters => "no-voters",
    non_voters => "non-voters",
    overlap_spill => "overlap-spill",
    own_wallets => "own-wallets",
    partial_payouts => "partial-payouts",
    payout_switch => "payout-switch",
    reliability_windows => "reliability-windows",
    resigned_validators => "resigned-validators",
    rounds_by_slot => "rounds-by-slot",
    short_history => "short-history",
    sparse_snapshots => "sparse-snapshots",
    superseded_weekly => "superseded-weekly",
    terms_change_daily => "terms-change-daily",
    threshold_whale => "threshold-whale",
    two_validators => "two-validators",
    validator_down => "validator-down",
    weekly_basic => "weekly-basic",
    weekly_overlap => "weekly-overlap",
    weekly_to_daily => "weekly-to-daily",
    shared_payout => "shared-payout",
    one_unit_voter => "one-unit-voter",
    late_declaration => "late-declaration",
    weights_move => "weights-move",
    window_edges => "window-edges",
    window_thirty_days => "window-thirty-days",
}

#[test]
fn the_voter_list_of_an_interval_leaves_out_what_a_request_does_not_ask_for_and_counts_it() {
    let mut diffs = Differences::default();
    let (node, world, meta, _) = replay("partial-payouts", &mut diffs);
    let names = Names::of(&world);
    let name = meta["validators"]["v0"].as_str().expect("a name");
    let start = json!(2 * 86_400);
    // The payout address paid voter a in full, voter b in part, and c, d and e nothing.
    let all = voter_pages(&node, name, &start, 100, &json!({}));
    let rows = rows_of(&names, &all, 100);
    let short = |voter: &str| -> u128 {
        let text = rows[voter]["shortfall"].as_str().expect("an amount");
        text.parse().expect("units")
    };
    // The labels of the voters listed, in the order of the alphabet.
    let keys = |rows: &Value| -> std::collections::BTreeSet<String> {
        rows.as_object().expect("rows").keys().cloned().collect()
    };
    let set = |labels: &[&str]| -> std::collections::BTreeSet<String> {
        labels.iter().map(|label| (*label).to_owned()).collect()
    };
    assert_eq!(keys(&rows), set(&["a", "b", "c", "d", "e"]));
    assert_eq!(short("a"), 0);
    assert!(short("e") < short("b") && short("b") < short("d") && short("d") < short("c"));
    let owed: u128 = ["b", "c", "d", "e"].into_iter().map(short).sum();
    assert_eq!(all[0]["interval"]["shortfall"], owed.to_string());

    // Only those who are still owed something.
    for limit in [1, 3, 100] {
        let pages = voter_pages(&node, name, &start, limit, &json!({ "only_owed": true }));
        let limit = usize::try_from(limit).expect("a limit");
        let some = rows_of(&names, &pages, limit);
        assert_eq!(keys(&some), set(&["b", "c", "d", "e"]));
        for page in &pages {
            assert_eq!(page["interval"], all[0]["interval"]);
            assert_eq!(
                (&page["voter_count"], &page["total_count"]),
                (&json!(5), &json!(4))
            );
        }
    }

    // A least amount: the voters below it are counted, and what they are still owed is added up.
    for (least, listed, below) in [
        (0, vec!["a", "b", "c", "d", "e"], vec![]),
        (1, vec!["b", "c", "d", "e"], vec![]),
        (short("d"), vec!["c", "d"], vec!["b", "e"]),
        (short("d") + 1, vec!["c"], vec!["b", "d", "e"]),
        (u128::MAX, vec![], vec!["b", "c", "d", "e"]),
    ] {
        for only_owed in [false, true] {
            let extra = json!({ "min_shortfall": least.to_string(), "only_owed": only_owed });
            let pages = voter_pages(&node, name, &start, 1, &extra);
            let mut listed = listed.clone();
            if only_owed {
                listed.retain(|voter| *voter != "a");
            }
            if listed.is_empty() {
                assert_eq!(pages.len(), 1);
                assert_eq!(pages[0]["voters"], json!([]));
            } else {
                assert_eq!(keys(&rows_of(&names, &pages, 1)), set(&listed));
            }
            let sum: u128 = below.iter().map(|voter| short(voter)).sum();
            for page in &pages {
                assert_eq!(page["total_count"], json!(listed.len()));
                assert_eq!(page["voter_count"], 5);
                let wanted = json!({ "voters": below.len(), "shortfall": sum.to_string() });
                assert_eq!(page["below_min"], wanted);
            }
        }
    }

    // The newest interval that has ended is the one of a request that names none.
    let named = json!({ "validator_identifier": { "name": name } });
    let newest = node.ask("/validator/sharing", named.clone())["intervals"][0].clone();
    let answer = node.ask("/validator/sharing/voters", named.clone());
    assert_eq!(answer["interval"], newest);
    // An address that is no voter is a place in the list like any other.
    let first = all[0]["voters"][0]["address"].as_str().expect("an address");
    let mut bytes = *Address::parse(first, HRP).expect("parsed").as_bytes();
    bytes[31] ^= 1;
    let near = Address::from_bytes(bytes);
    let mut request = named;
    request["start_seconds"] = start;
    request["after"] = Value::from(near.to_text(HRP));
    let answer = node.ask("/validator/sharing/voters", request);
    let left = if near < Address::parse(first, HRP).expect("parsed") {
        5
    } else {
        4
    };
    assert_eq!(answer["voters"].as_array().map(Vec::len), Some(left));
    assert_eq!(answer["total_count"], 5);
}

#[test]
fn the_voter_list_of_an_interval_holds_the_voters_that_have_left_since() {
    let mut diffs = Differences::default();
    let (node, world, meta, _) = replay("weights-move", &mut diffs);
    let names = Names::of(&world);
    let name = meta["validators"]["v0"].as_str().expect("a name");
    let voters_of = |interval: &Value| {
        let pages = voter_pages(&node, name, &interval["start_seconds"], 100, &json!({}));
        rows_of(&names, &pages, 100)
    };
    let intervals = intervals_of(&node, name, json!({}));
    let newest = voters_of(intervals.last().expect("an interval"));
    assert!(
        newest.get("a").is_none() && newest.get("b").is_none(),
        "{newest}"
    );
    let earlier = voters_of(&intervals[1]);
    assert!(
        earlier.get("a").is_some() && earlier.get("b").is_some(),
        "{earlier}"
    );
}

#[test]
fn every_file_of_the_corpus_is_replayed() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/measure");
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .expect("the corpus directory")
        .filter_map(|entry| {
            let name = entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            name.strip_suffix(".jsonl").map(str::to_owned)
        })
        .collect();
    found.sort();
    let mut listed: Vec<String> = NAMES.iter().map(|name| (*name).to_owned()).collect();
    listed.sort();
    assert_eq!(found, listed);
    assert!(listed.len() >= 20);
}
