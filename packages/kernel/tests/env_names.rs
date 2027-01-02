//! The names of variables that count as known in a node's `.env`: every name the code reads, the
//! documentation names or a unit file sets. They are gathered from the files of the repository, so
//! a new setting that the list of `config::names` lacks fails here, and not at an operator's start.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use heartwood_kernel::config::env;

const PREFIX: &str = "HEARTWOOD_";

/// The names that the start does warn of, although a file of the repository holds them.
const NOT_READ: &[&str] = &[
    // The earlier node's settings without a counterpart, as comments and tests name them.
    "API_CACHE",
    "API_LOG",
    "DB_HOST",
    "WALLET_SYNC_ENABLED",
    // The API's settings, which app.json holds.
    "API_DISABLED",
    "API_HOST",
    "API_PORT",
    "API_RATE_LIMIT_BLACKLIST",
    "API_RATE_LIMIT_DISABLED",
    "API_RATE_LIMIT_USER_EXPIRES",
    "API_RATE_LIMIT_USER_LIMIT",
    "API_RATE_LIMIT_WHITELIST",
    "API_TRUST_PROXY",
    // Set by the node itself before it reads the file.
    "ENV",
    "NETWORK_NAME",
    "PATH_CACHE",
    "PATH_CONFIG",
    "PATH_DATA",
    "PATH_LOG",
    "PATH_TEMP",
    "TOKEN",
    // The mistyped names of the tests.
    "P2P_HOTS",
    "PATH_X",
];

/// Add the names in the files under `dir` to `names`: a prefix alone (`HEARTWOOD_PATH_*`) is none.
fn gather(dir: &Path, names: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            gather(&path, names);
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for (at, _) in text.match_indices(PREFIX) {
            let word = |b: &u8| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_';
            let name: Vec<u8> = text.as_bytes()[at..]
                .iter()
                .copied()
                .take_while(word)
                .collect();
            let name = String::from_utf8(name).unwrap();
            if !name.ends_with('_') {
                names.insert(name);
            }
        }
    }
}

#[test]
fn every_name_of_the_code_the_units_and_the_documentation_is_known() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut names = BTreeSet::new();
    for package in fs::read_dir(root.join("packages")).unwrap() {
        let src = package.unwrap().path().join("src");
        if src.is_dir() {
            gather(&src, &mut names);
        }
    }
    gather(&root.join("docs"), &mut names);
    // The walk found what it is for: a setting, a unit's line, a name of the documentation alone.
    for name in ["P2P_PORT", "SERVICE_SCOPE", "DEVNET_PREFIX"] {
        assert!(names.contains(&format!("{PREFIX}{name}")), "{name}");
    }

    let dir = std::env::temp_dir().join(format!("heartwood-env-names-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let text: String = names.iter().map(|name| format!("{name}=x\n")).collect();
    fs::write(dir.join(".env"), text).unwrap();
    let env = env::load(&dir, &dir, "heartwood", []).unwrap();
    let named: BTreeSet<&str> = (env.unread().iter())
        .filter_map(|line| line.split(' ').next()?.strip_prefix(PREFIX))
        .collect();
    assert_eq!(named, NOT_READ.iter().copied().collect::<BTreeSet<_>>());
    fs::remove_dir_all(&dir).unwrap();
}
