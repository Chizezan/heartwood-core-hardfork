//! A store with a damaged page: SQLite meets the damage at the open or at a later read, and its
//! error says what an operator does. The damage is made by hand in a closed file.

mod common;

use common::{Scratch, account_write, fill};
use heartwood_database::{ChainRead, ChainWrite, Database, DatabaseError, Reader, Settings};

/// What every text of a damaged store says, in this order.
const WAY_OUT: [&str; 5] = [
    "check the disk first",
    "stop the node",
    "delete the `database` directory of the node's data directory",
    "nothing else there (the forger's signing record is kept in it)",
    "start the node again",
];

/// The errors that the writer's open, the start's checks and reads, and a reader answer.
fn errors(settings: &Settings) -> Vec<DatabaseError> {
    let read = |database: &dyn Fn() -> Result<(), DatabaseError>| database().err();
    let writer = || {
        let database = Database::open(settings)?;
        let report = database.integrity().map(drop);
        let rows = database.blocks(1, 60, 60).map(drop);
        let records = database.state_records().map(drop);
        report.and(rows).and(records)
    };
    let reader = || {
        let mut reader = Reader::open(settings)?;
        let snapshot = reader.snapshot()?;
        snapshot.block_at(30)?;
        snapshot.state_records().map(drop)
    };
    [read(&writer), read(&reader)]
        .into_iter()
        .flatten()
        .collect()
}

#[test]
fn a_damaged_page_and_a_cut_file_say_what_to_do() {
    let scratch = Scratch::new("damaged");
    let mut database = scratch.open();
    fill(&mut database, 60);
    let mut chunk = database.begin().unwrap();
    chunk.put_state(&account_write(60, 0x21, 5)).unwrap();
    chunk.commit().unwrap();
    drop(database);
    let settings = scratch.settings();
    let whole = std::fs::read(&settings.path).unwrap();
    let mut named = 0;
    let mut meet = |file: &[u8], what: &str| {
        std::fs::write(&settings.path, file).unwrap();
        for error in errors(&settings) {
            let text = error.to_string();
            if !text.contains("malformed") {
                continue;
            }
            let at = WAY_OUT.map(|part| {
                text.find(part)
                    .unwrap_or_else(|| panic!("{what}: {part}: {text}"))
            });
            assert!(at.is_sorted(), "{text}");
            named += 1;
        }
        for beside in ["blockchain.db-wal", "blockchain.db-shm"] {
            let _ = std::fs::remove_file(settings.path.with_file_name(beside));
        }
    };
    meet(&whole[..20_000], "the file cut");
    // The first page holds SQLite's own header: without it the file is no database at all.
    for page in 1..whole.len() / 4096 {
        for byte in [0x00, 0x5a] {
            let mut damaged = whole.clone();
            damaged[page * 4096..(page + 1) * 4096].fill(byte);
            meet(&damaged, &format!("page {page}"));
        }
    }
    assert!(named > 10, "{named}");

    // The way out: the directory deleted, the node makes a new store and the files beside the
    // directory stay.
    let record = scratch.dir.join("forger");
    std::fs::write(&record, b"kept").unwrap();
    std::fs::remove_dir_all(scratch.dir.join("database")).unwrap();
    assert_eq!(scratch.open().tip_height().unwrap(), None);
    assert_eq!(std::fs::read(&record).unwrap(), b"kept");
}
