//! The cost of a transaction search by account or recipient: every operation or received row that
//! a transaction is tested on is found by the transaction's own key, whatever else the search
//! names, so the steps of a search grow with the rows of the account and not with their square.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::address_tests::{filter_of, plan, query};
use super::*;
use crate::sealing::tests::support::Fixture;

const ACCOUNT: [u8; 32] = [0xa1; 32];
const PAYEE: [u8; 32] = [0xb2; 32];
const FUND: [u8; 32] = [0xc3; 32];
const PRODUCER: [u8; 32] = [0xd4; 32];

/// An index of `blocks` blocks written row by row: each has one transfer of `ACCOUNT` to `PAYEE`,
/// a donation to `FUND` and the payout of `PRODUCER`.
fn long_index(name: &str, blocks: u32) -> (Fixture, Connection) {
    let fixture = Fixture::new(name);
    let connection = Connection::open(&fixture.path).unwrap();
    connection
        .execute_batch(&format!(
            "BEGIN;
             CREATE TEMP TABLE h AS WITH RECURSIVE h(n) AS
                 (SELECT 1 UNION ALL SELECT n + 1 FROM h WHERE n < {blocks}) SELECT n FROM h;
             INSERT INTO blocks SELECT n, randomblob(32), zeroblob(32), n * 8, 1, x'{producer}', 1,
                 1, 0, 0, zeroblob(16), zeroblob(16), zeroblob(16), zeroblob(16), zeroblob(32),
                 zeroblob(32), zeroblob(32) FROM h;
             INSERT INTO transactions SELECT n, 0, randomblob(32), 1, 6, 'TRANSFER', x'{account}',
                 zeroblob(8), zeroblob(16), '', 0, zeroblob(1) FROM h;
             INSERT INTO operations SELECT n, 0, 0, 'FEE', x'{account}', zeroblob(32),
                 zeroblob(16), -1, NULL FROM h;
             INSERT INTO operations SELECT n, 0, 1, 'TRANSFER', x'{account}', zeroblob(32),
                 zeroblob(16), -1, NULL FROM h;
             INSERT INTO operations SELECT n, 0, 2, 'TRANSFER', x'{payee}', zeroblob(32),
                 zeroblob(16), 1, 1 FROM h;
             INSERT INTO operations SELECT n, 1, 0, 'DONATION', x'{fund}', zeroblob(32),
                 zeroblob(16), 1, NULL FROM h;
             INSERT INTO operations SELECT n, 1, 1, 'REWARD', x'{producer}', zeroblob(32),
                 zeroblob(16), 1, NULL FROM h;
             INSERT INTO received SELECT n, 0, 0, 'transfer', x'{payee}', x'{account}',
                 zeroblob(32), zeroblob(16) FROM h;
             INSERT INTO received SELECT n, 1, 1, 'donation', x'{fund}', NULL, zeroblob(32),
                 zeroblob(16) FROM h;
             INSERT INTO received SELECT n, 2, 1, 'reward', x'{producer}', NULL, zeroblob(32),
                 zeroblob(16) FROM h;
             DROP TABLE h;
             COMMIT;",
            account = hex(&ACCOUNT),
            payee = hex(&PAYEE),
            fund = hex(&FUND),
            producer = hex(&PRODUCER),
        ))
        .unwrap();
    (fixture, connection)
}

fn hex(bytes: &[u8]) -> String {
    crate::writer::hex(bytes)
}

/// The searches by account and by recipient, alone and with each second condition.
fn narrowed() -> Vec<(&'static str, TxQuery)> {
    let mut out = Vec::new();
    let mut add = |name, build: &dyn Fn(&mut TxQuery)| {
        let mut q = query(false);
        build(&mut q);
        out.push((name, q));
    };
    let kind = |name: &str| Some(name.to_owned());
    add("account", &|q| q.account = vec![ACCOUNT]);
    add("account and type", &|q| {
        q.account = vec![ACCOUNT];
        q.kind = kind("TRANSFER");
    });
    add("account and a type it has none of", &|q| {
        q.account = vec![ACCOUNT];
        q.kind = kind("VOTE");
    });
    add("account and asset", &|q| {
        q.account = vec![ACCOUNT];
        q.asset = Some([0; 32]);
    });
    add("account, asset and type", &|q| {
        q.account = vec![ACCOUNT];
        q.asset = Some([0; 32]);
        q.kind = kind("FEE");
    });
    add("fund", &|q| q.account = vec![FUND]);
    add("fund and type", &|q| {
        q.account = vec![FUND];
        q.kind = kind("DONATION");
    });
    add("fund and a type it has none of", &|q| {
        q.account = vec![FUND];
        q.kind = kind("TRANSFER");
    });
    add("account and recipient", &|q| {
        q.account = vec![ACCOUNT];
        q.recipient = Some(PAYEE);
    });
    add("account, recipient and type", &|q| {
        q.account = vec![ACCOUNT];
        q.recipient = Some(PAYEE);
        q.kind = kind("TRANSFER");
    });
    add("account, recipient and asset", &|q| {
        q.account = vec![ACCOUNT];
        q.recipient = Some(PAYEE);
        q.asset = Some([0; 32]);
    });
    add("account, sender and type", &|q| {
        q.account = vec![ACCOUNT];
        q.sender = Some(ACCOUNT);
        q.kind = kind("TRANSFER");
    });
    add("recipient", &|q| q.recipient = Some(PAYEE));
    add("recipient and type", &|q| {
        q.recipient = Some(PAYEE);
        q.kind = kind("TRANSFER");
    });
    add("recipient and asset", &|q| {
        q.recipient = Some(PAYEE);
        q.asset = Some([0; 32]);
    });
    out
}

/// The statements of a search between the heights `range` (a count and a page for each leg), with
/// their values.
fn statements(query: &TxQuery, range: (u32, u32)) -> Vec<(String, Vec<Sql>)> {
    let mut out = Vec::new();
    for (relation, block_level) in [(TRANSACTION_LEG, false), (BLOCK_LEG, true)] {
        if block_level && query.never_block_level() {
            continue;
        }
        let mut filter = filter_of(query, range);
        if let Some((clause, values)) = query.driving(block_level, range) {
            filter.and(&clause, values);
        }
        let filter_sql = filter.sql();
        out.push((
            format!("SELECT COUNT(*) FROM {relation} {filter_sql}"),
            filter.values(),
        ));
        out.push((
            format!(
                "SELECT t.height, t.position FROM {relation} {filter_sql}
                 ORDER BY t.height DESC, t.position DESC LIMIT 10"
            ),
            filter.values(),
        ));
    }
    out
}

/// The virtual machine steps `work` takes on `connection`.
fn steps(connection: &mut Connection, work: impl FnOnce(&Connection)) -> u64 {
    let taken = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&taken);
    connection
        .progress_handler(
            1,
            Some(move || {
                counter.fetch_add(1, Ordering::Relaxed);
                false
            }),
        )
        .unwrap();
    work(connection);
    connection
        .progress_handler(0, None::<fn() -> bool>)
        .unwrap();
    taken.load(Ordering::Relaxed)
}

/// The steps of the search `query` for its first page of 10 on an index of `blocks` blocks.
fn search_steps(connection: &mut Connection, query: &TxQuery, blocks: u32) -> u64 {
    let range = (1, blocks);
    let filter = filter_of(query, range);
    steps(connection, |connection| {
        legs(connection, query, &filter, range, 10, |leg, f| {
            count(connection, leg, f)
        })
        .unwrap();
    })
}

#[test]
fn a_search_by_account_or_recipient_reads_the_address_list_once() {
    let (_fixture, connection) = long_index("account-plans", 20);
    let mut wrong = Vec::new();
    for (name, query) in narrowed() {
        for (sql, values) in statements(&query, (1, 20)) {
            let steps = plan(&connection, &sql, values);
            // Each row a transaction is tested on is found by the transaction's height, and the
            // list of the address's rows serves one table only.
            let unkeyed = steps.iter().any(|step| {
                let tested = step.starts_with("SEARCH o ") || step.starts_with("SEARCH r ");
                tested && !step.contains("height=?")
                    || step.starts_with("SCAN o")
                    || step.starts_with("SCAN r")
            });
            let lists = steps.iter().filter(|s| s.contains("LIST SUBQUERY")).count();
            if unkeyed || lists > 1 {
                wrong.push(format!("{name}: {}", steps.join(" | ")));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_steps_of_a_search_by_account_or_recipient_grow_with_its_rows_and_not_their_square() {
    let (_short, mut short) = long_index("account-steps-short", 200);
    let (_long, mut long) = long_index("account-steps-long", 800);
    let mut wrong = Vec::new();
    for (name, query) in narrowed() {
        let few = search_steps(&mut short, &query, 200);
        let many = search_steps(&mut long, &query, 800);
        // Four times the rows are four times the steps, and five with room to spare.
        if many > few.saturating_mul(5) {
            wrong.push(format!("{name}: {few} steps at 200 rows, {many} at 800"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
