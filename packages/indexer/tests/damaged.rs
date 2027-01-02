//! An index file with a damaged page: SQLite meets the damage at the open or at a later read, and
//! its error says what an operator does. The damage is made by hand in a closed file.

mod common;

use common::{ROOT, Scratch, address, genesis, next};
use heartwood_indexer::reader::{Reader, check_existing};
use heartwood_indexer::sse::EventReader;
use heartwood_indexer::{Index, IndexError};

/// What every text of a damaged index says.
const WAY_OUT: [&str; 6] = [
    "check the disk first",
    "stop the indexer",
    "delete the `indexer` and `database` directories of the data directory and nothing else in",
    "the forger's signing record is kept there",
    "only for an indexer whose token is its own",
    "a relay or core of the same token keeps its store in",
];

/// The errors of the check before the open, of the writer's open and reads, and of the readers.
fn errors(file: &std::path::Path) -> Vec<IndexError> {
    let writer = || {
        let index = Index::open(file)?;
        index.status()?;
        for table in ["blocks", "transactions", "operations", "received"] {
            index.count(table)?;
        }
        index.balance_at(&address(2), &ROOT, 30)?;
        index.id_at(30).map(drop)
    };
    [
        check_existing(file).err(),
        writer().err(),
        Reader::open(file, 2).err(),
        EventReader::open(file).err(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[test]
fn a_damaged_page_and_a_cut_file_say_what_to_do() {
    let scratch = Scratch::new("damaged");
    let file = scratch.0.join("data").join("indexer").join("index.sqlite");
    {
        let mut index = Index::open(&file).unwrap();
        let mut block = genesis();
        block.transactions[0].operations[0]
            .change
            .as_mut()
            .unwrap()
            .amount = 1_000_000;
        block.credits[0].amount = 1_000_000;
        for _ in 0..60 {
            index.apply(&block, |_| Ok(())).unwrap();
            block = next(&block, 1);
        }
    }
    let whole = std::fs::read(&file).unwrap();
    let mut named = 0;
    let mut meet = |bytes: &[u8], what: &str| {
        std::fs::write(&file, bytes).unwrap();
        for error in errors(&file) {
            let text = error.to_string();
            if !text.contains("malformed") {
                continue;
            }
            for part in WAY_OUT {
                assert!(text.contains(part), "{what}: {part}: {text}");
            }
            named += 1;
        }
        for beside in ["index.sqlite-wal", "index.sqlite-shm"] {
            let _ = std::fs::remove_file(file.with_file_name(beside));
        }
    };
    meet(&whole[..20_000], "the file cut");
    // The first page holds SQLite's own header: without it the file is no database at all.
    for page in 1..whole.len() / 4096 {
        let mut damaged = whole.clone();
        damaged[page * 4096..(page + 1) * 4096].fill(0x5a);
        meet(&damaged, &format!("page {page}"));
    }
    assert!(named > 10, "{named}");
}
