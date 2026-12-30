//! `env get`, `list`, `set` and `paths` over an instance's `<config>/.env`: the reading with the
//! kernel's parser, the rewrite as `envfile` writes it, the refusal of a link in the file's place,
//! the flags as the reference's argument parser reads them, and the tables.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use heartwood_cli::env::{
    EnvError, flag_text, get, get_text, list, list_text, parse, paths_text, set, set_text,
    stringify,
};
use heartwood_cli::seams::{Instance, Role};
use heartwood_kernel::paths::Paths;

fn scratch(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli-env")
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// An instance whose configuration directory holds `env` as its `.env`, when there is one.
fn with_env(test: &str, env: Option<&str>) -> Instance {
    let root = scratch(test);
    let config = root.join("config");
    fs::create_dir_all(&config).unwrap();
    if let Some(text) = env {
        fs::write(config.join(".env"), text).unwrap();
    }
    Instance {
        token: "node1".into(),
        network: "devnet".into(),
        role: Role::Relay,
        paths: Paths {
            config,
            data: root.join("data"),
            cache: root.join("cache"),
            log: root.join("log"),
            temp: root.join("temp"),
        },
    }
}

fn file(instance: &Instance) -> PathBuf {
    instance.paths.config.join(".env")
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .collect()
}

#[test]
fn a_file_is_read_with_the_kernels_parser() {
    let text = "# a comment\nA=1\nB: two\nC=\"quoted\"\nD=true\n\n10=x\n";
    let read = parse(text);
    // The array-index key comes first; the node drops a quote pair and keeps digits and words.
    assert_eq!(
        read,
        pairs(&[
            ("10", "x"),
            ("A", "1"),
            ("B", "two"),
            ("C", "quoted"),
            ("D", "true")
        ])
    );
    let instance = with_env("read", Some(text));
    assert_eq!(list(&instance).unwrap(), read);
    assert_eq!(get(&instance, "B").unwrap().as_deref(), Some("two"));
    assert_eq!(get(&instance, "missing").unwrap(), None);
}

#[test]
fn a_missing_file_is_named_as_the_reference_names_it() {
    let instance = with_env("absent", None);
    let message = format!("No environment file found at {}", file(&instance).display());
    for got in [
        get(&instance, "A").map(drop),
        list(&instance).map(drop),
        set(&instance, "A", "1"),
    ] {
        assert_eq!(got.unwrap_err().to_string(), message);
    }
    // No configuration directory at all is the same answer.
    let mut gone = with_env("no-config", None);
    gone.paths.config = gone.paths.config.join("more");
    assert!(matches!(list(&gone), Err(EnvError::NoFile { .. })));
    assert!(!file(&gone).exists());
}

#[test]
fn set_writes_every_variable_as_envfile_does() {
    let instance = with_env("set", Some("# top\nb=1\n\n# note\na=2\n10=3\n"));
    set(&instance, "c", "4").unwrap();
    // Comments and blank lines are gone, the array index comes first and no line break ends it.
    assert_eq!(
        fs::read_to_string(file(&instance)).unwrap(),
        "10=3\nb=1\na=2\nc=4"
    );
    set(&instance, "b", "changed").unwrap();
    assert_eq!(
        fs::read_to_string(file(&instance)).unwrap(),
        "10=3\nb=changed\na=2\nc=4"
    );
    // Only the file and its lock are left in the directory.
    let mut names: Vec<_> = fs::read_dir(&instance.paths.config)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    names.sort();
    assert_eq!(names, [".env", ".env.lock"]);
}

#[test]
fn set_keeps_the_files_mode_and_the_stringify_rules() {
    let instance = with_env("mode", Some("A=1\n"));
    fs::set_permissions(file(&instance), fs::Permissions::from_mode(0o640)).unwrap();
    // `__proto__` would set nothing (the reference's object): it is refused, as the node skips it.
    assert!(matches!(
        set(&instance, "__proto__", "x"),
        Err(EnvError::NotRead(_))
    ));
    set(&instance, "B", "2").unwrap();
    let mode = fs::metadata(file(&instance)).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);
    assert_eq!(fs::read_to_string(file(&instance)).unwrap(), "A=1\nB=2");
    assert_eq!(
        stringify(&pairs(&[("", "x"), ("A", "1"), ("A", "2")])),
        "A=2"
    );
    assert_eq!(stringify(&pairs(&[("A", "\n")])), "A=");
    assert_eq!(stringify(&[]), "");
}

#[test]
fn set_refuses_an_empty_key_or_value() {
    let instance = with_env("empty", Some("A=1\n"));
    for (key, value) in [("", "x"), ("A", "")] {
        assert!(
            matches!(set(&instance, key, value), Err(EnvError::Empty(_))),
            "{key:?}"
        );
    }
    assert_eq!(fs::read_to_string(file(&instance)).unwrap(), "A=1\n");
}

#[test]
fn set_refuses_a_name_of_the_earlier_node_and_names_the_new_one() {
    let instance = with_env("old-name", Some("A=1\n"));
    let refused = set(&instance, "CORE_P2P_PORT", "7668").unwrap_err();
    assert_eq!(
        refused.to_string(),
        "CORE_P2P_PORT is an old name: use HEARTWOOD_P2P_PORT"
    );
    let gone = set(&instance, "CORE_API_SSL", "1").unwrap_err();
    assert!(gone.to_string().contains("no longer read"), "{gone}");
    assert_eq!(fs::read_to_string(file(&instance)).unwrap(), "A=1\n");
    // The new name is taken.
    set(&instance, "HEARTWOOD_P2P_PORT", "7668").unwrap();
    assert_eq!(
        get(&instance, "HEARTWOOD_P2P_PORT").unwrap().as_deref(),
        Some("7668")
    );
}

#[test]
fn set_refuses_a_variable_the_node_sets_before_it_reads_the_file_and_says_where_it_goes() {
    let instance = with_env("node-set", Some("A=1\n"));
    for kind in ["DATA", "CONFIG", "CACHE", "LOG", "TEMP"] {
        let key = format!("HEARTWOOD_PATH_{kind}");
        let refused = set(&instance, &key, "/bigdisk").unwrap_err().to_string();
        assert!(
            refused.starts_with(&format!("{key} is not read from .env: ")),
            "{refused}"
        );
        assert!(refused.contains("process's environment"), "{refused}");
    }
    for (key, flag) in [
        ("HEARTWOOD_TOKEN", "--token"),
        ("HEARTWOOD_NETWORK_NAME", "--network"),
    ] {
        let refused = set(&instance, key, "x").unwrap_err().to_string();
        assert!(refused.contains(flag), "{refused}");
    }
    assert!(set(&instance, "HEARTWOOD_ENV", "test").is_err());
    assert_eq!(fs::read_to_string(file(&instance)).unwrap(), "A=1\n");
}

/// Every change of commands that run at the same time is in the file: each waits for the one
/// before it to have written.
#[test]
fn changes_made_at_the_same_time_are_all_kept() {
    for round in 0..20 {
        let instance = with_env(&format!("at-once-{round}"), Some("A=1\n"));
        let done: Vec<Result<(), EnvError>> = std::thread::scope(|scope| {
            let set_one = |k: u32| {
                let instance = &instance;
                scope.spawn(move || set(instance, &format!("KEY_{k}"), "x"))
            };
            let running: Vec<_> = (0..8).map(set_one).collect();
            running.into_iter().map(|one| one.join().unwrap()).collect()
        });
        assert_eq!(done, vec![Ok(()); 8], "round {round}");
        for k in 0..8 {
            let kept = get(&instance, &format!("KEY_{k}")).unwrap();
            assert_eq!(kept.as_deref(), Some("x"), "round {round}, KEY_{k}");
        }
    }
}

/// The wait has an end: a command that keeps the lock keeps the next from its change, which says
/// so, and nothing is written. `config publish --force` replaces the same file, so it waits too.
#[test]
fn a_change_that_waits_too_long_is_refused_and_writes_nothing() {
    let instance = with_env("held", Some("A=1\n"));
    let lock = instance.paths.config.join(".env.lock");
    let held = fs::File::create(&lock).unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    held.lock().unwrap();
    let wanted = format!(
        "another command is changing {}: try again when it has ended",
        file(&instance).display()
    );
    std::thread::scope(|scope| {
        let changed = scope.spawn(|| set(&instance, "B", "2").map_err(|e| e.to_string()));
        let published = scope.spawn(|| {
            let done = heartwood_cli::config::publish(&instance, true);
            done.map(drop).map_err(|e| e.to_string())
        });
        assert_eq!(changed.join().unwrap(), Err(wanted.clone()));
        assert_eq!(published.join().unwrap(), Err(wanted.clone()));
    });
    assert_eq!(fs::read_to_string(file(&instance)).unwrap(), "A=1\n");
    assert!(!instance.paths.config.join("app.json").exists());
    // Let go, it is free at once.
    drop(held);
    set(&instance, "B", "2").unwrap();
}

/// A mistyped name of a setting is refused with the reason, and so is one of the earlier node's
/// that has no counterpart; a known name, a name without the node's prefix, and a file that holds
/// such a line already are not.
#[test]
fn set_refuses_a_name_that_the_node_does_not_know() {
    let instance = with_env("unknown-name", Some("HEARTWOOD_P2P_HOTS=1\n"));
    for (key, why) in [
        ("HEARTWOOD_P2P_HOTS", "no setting of the node has this name"),
        (
            "HEARTWOOD_DB_HOST",
            "the database is a local SQLite file, not a server",
        ),
    ] {
        let refused = set(&instance, key, "46111").unwrap_err().to_string();
        assert_eq!(refused, format!("{key} is not read from .env: {why}"));
        assert_eq!(
            fs::read_to_string(file(&instance)).unwrap(),
            "HEARTWOOD_P2P_HOTS=1\n"
        );
    }
    for key in ["HEARTWOOD_P2P_PORT", "HEARTWOOD_P2P_HOST", "MY_OWN"] {
        set(&instance, key, "46111").unwrap();
        assert_eq!(get(&instance, key).unwrap().as_deref(), Some("46111"));
    }
}

/// The names of the API's settings, which `app.json` holds.
const API_NAMES: [&str; 9] = [
    "HEARTWOOD_API_HOST",
    "HEARTWOOD_API_PORT",
    "HEARTWOOD_API_DISABLED",
    "HEARTWOOD_API_TRUST_PROXY",
    "HEARTWOOD_API_RATE_LIMIT_DISABLED",
    "HEARTWOOD_API_RATE_LIMIT_WHITELIST",
    "HEARTWOOD_API_RATE_LIMIT_BLACKLIST",
    "HEARTWOOD_API_RATE_LIMIT_USER_LIMIT",
    "HEARTWOOD_API_RATE_LIMIT_USER_EXPIRES",
];

/// `set` refuses a name of the API's settings without a word of the value, and the file stays.
#[test]
fn set_refuses_the_names_of_the_apis_settings() {
    let instance = with_env("api-refused", Some("A=1\n"));
    for key in API_NAMES {
        let refused = set(&instance, key, "zq7391").unwrap_err().to_string();
        let start = format!("{key} is not read from .env");
        assert!(refused.starts_with(&start), "{refused}");
        // The API's rate limit has no lists of addresses: there is no place to name.
        let none = key.ends_with("LIST");
        assert_eq!(refused.contains("app.json"), !none, "{refused}");
        assert_eq!(refused == start, none, "{refused}");
        assert!(!refused.contains("zq7391"), "{refused}");
    }
    let late = set(&instance, "HEARTWOOD_API_HOST zq7391", "1").unwrap_err();
    assert!(!late.to_string().contains("zq7391"), "{late}");
    assert_eq!(fs::read_to_string(file(&instance)).unwrap(), "A=1\n");
}

/// Lines under the names of the API's settings that are in the file already are shown by `list` and
/// `get`, stay when another variable is set, and one taken out of the file is gone.
#[test]
fn lines_of_the_apis_settings_are_listed_kept_and_can_be_taken_out() {
    let lines = API_NAMES.map(|name| format!("{name}=zq7391\n"));
    let instance = with_env("api-lines", Some(&(lines.concat() + "A=1\n")));
    let held = |there: &[&str]| {
        let (vars, shown) = (list(&instance).unwrap(), list_text(&instance).unwrap());
        for name in API_NAMES {
            let has = there.contains(&name);
            assert_eq!(
                vars.contains(&(name.into(), "zq7391".into())),
                has,
                "{name}"
            );
            assert_eq!(shown.contains(&format!("{name} ")), has, "{shown}");
            let got = get_text(&instance, name);
            assert_eq!(got.is_ok_and(|text| text == "zq7391\n"), has, "{name}");
        }
    };
    held(&API_NAMES);
    set(&instance, "HEARTWOOD_P2P_PORT", "46111").unwrap();
    set(&instance, "A", "2").unwrap();
    held(&API_NAMES);
    let text = fs::read_to_string(file(&instance)).unwrap();
    fs::write(file(&instance), text.replace(&lines[1], "")).unwrap();
    set(&instance, "A", "3").unwrap();
    held(&[&API_NAMES[..1], &API_NAMES[2..]].concat());
    assert_eq!(get(&instance, "A").unwrap().as_deref(), Some("3"));
}

#[test]
fn a_link_in_the_files_place_is_refused_and_never_written_through() {
    let instance = with_env("link", None);
    let target = instance.paths.config.join("real");
    fs::write(&target, "A=1\n").unwrap();
    symlink(&target, file(&instance)).unwrap();
    assert!(matches!(get(&instance, "A"), Err(EnvError::Io { .. })));
    assert!(matches!(list(&instance), Err(EnvError::Io { .. })));
    assert!(matches!(set(&instance, "B", "2"), Err(EnvError::Io { .. })));
    assert_eq!(fs::read_to_string(&target).unwrap(), "A=1\n");
    // A link where the temporary file goes is refused as well, and nothing is written through it.
    let plain = with_env("link-temp", Some("A=1\n"));
    let outside = plain.paths.config.join("outside");
    fs::write(&outside, "kept").unwrap();
    symlink(&outside, plain.paths.config.join(".env.tmp")).unwrap();
    assert!(set(&plain, "B", "2").is_err());
    assert_eq!(fs::read_to_string(&outside).unwrap(), "kept");
    assert_eq!(fs::read_to_string(file(&plain)).unwrap(), "A=1\n");
}

#[test]
fn a_linked_configuration_directory_is_followed() {
    let instance = with_env("linked-config", Some("A=1\n"));
    let real = instance.paths.config.clone();
    let mut linked = instance.clone();
    linked.paths.config = real.with_file_name("link");
    symlink(&real, &linked.paths.config).unwrap();
    assert_eq!(get(&linked, "A").unwrap().as_deref(), Some("1"));
    set(&linked, "B", "2").unwrap();
    assert_eq!(fs::read_to_string(real.join(".env")).unwrap(), "A=1\nB=2");
}

#[test]
fn the_flags_read_as_the_reference_argument_parser_reads_them() {
    for (given, read) in [
        ("plain", "plain"),
        ("42", "42"),
        ("-5", "-5"),
        ("007", "007"),
        ("-007", "-007"),
        ("-08.5", "-08.5"),
        ("-0.5", "-0.5"),
        ("0x10", "16"),
        ("0X1f", "31"),
        ("0x", "0x"),
        ("1e3", "1000"),
        ("1E3", "1E3"),
        (".5", "0.5"),
        ("5.", "5"),
        ("1.50", "1.5"),
        ("1e21", "1e21"),
        ("1e15", "1000000000000000"),
        ("9007199254740993", "9007199254740993"),
        ("9007199254740991", "9007199254740991"),
        ("1e400", "1e400"),
        ("1-2", "1-2"),
        ("0.5", "0.5"),
        ("00.5", "00.5"),
        ("--x", "--x"),
        ("a b", "a b"),
        ("0", "0"),
        ("-0", "0"),
        ("+5", "+5"),
        ("0.0", "0"),
        ("1e-7", "1e-7"),
        ("-.5", "-0.5"),
        ("0e5", "0e5"),
        ("08.5", "08.5"),
        ("Infinity", "Infinity"),
        ("NaN", "NaN"),
        ("1_000", "1_000"),
        (" 5", " 5"),
    ] {
        assert_eq!(flag_text(given), read, "{given}");
    }
}

#[test]
fn the_texts_of_the_commands() {
    let instance = with_env("text", Some("A=1\nLONGER_KEY=two words\nEMPTY=\n"));
    assert_eq!(get_text(&instance, "A").unwrap(), "1\n");
    // The reference validates `--key` as text before it reads the file: a key its argument
    // parser reads as a number, or an empty one, is refused whatever the file holds.
    let absent = with_env("text-absent", None);
    for (key, message) in [
        ("0x10", "\"key\" must be a string"),
        ("42", "\"key\" must be a string"),
        ("", "\"key\" is not allowed to be empty"),
    ] {
        for on in [&instance, &absent] {
            assert_eq!(get_text(on, key).unwrap_err().to_string(), message, "{key}");
        }
    }
    assert_eq!(
        get_text(&instance, "007").unwrap_err().to_string(),
        "The \"007\" doesn't exist"
    );
    // The node's parser leaves out a variable whose value is empty, so it does not exist.
    assert_eq!(
        get_text(&instance, "EMPTY").unwrap_err().to_string(),
        "The \"EMPTY\" doesn't exist"
    );
    assert_eq!(
        list_text(&instance).unwrap(),
        "Key         Value\nA           1\nLONGER_KEY  two words\n"
    );
    assert_eq!(set_text(&instance, "N", "0x10").unwrap(), "");
    assert_eq!(get(&instance, "N").unwrap().as_deref(), Some("16"));
    // `env set` refuses the keys `env get` refuses, and never writes a key as a number's text.
    for (key, message) in [
        ("0x10", "\"key\" must be a string"),
        ("1e3", "\"key\" must be a string"),
        ("", "\"key\" is not allowed to be empty"),
    ] {
        let refused = set_text(&instance, key, "hello").unwrap_err();
        assert_eq!(refused.to_string(), message, "{key}");
    }
    assert_eq!(get(&instance, "16").unwrap(), None);
    assert_eq!(get(&instance, "1000").unwrap(), None);
    // A value with a leading zero is not read as a number, with a sign or without: `007` is
    // refused (the node reads its digits as 7) and `-007` is set as it is given.
    let refused = set_text(&instance, "Z", "007").unwrap_err();
    assert!(
        matches!(refused, EnvError::Unwritable("value")),
        "{refused}"
    );
    assert_eq!(set_text(&instance, "Z", "-007").unwrap(), "");
    assert_eq!(get(&instance, "Z").unwrap().as_deref(), Some("-007"));
    let table = paths_text(&instance).unwrap();
    let rows: Vec<&str> = table.lines().collect();
    assert_eq!(rows.len(), 6);
    assert_eq!(rows[0], "Type    Path");
    for (row, kind) in rows[1..]
        .iter()
        .zip(["data", "config", "cache", "log", "temp"])
    {
        assert!(row.starts_with(kind), "{row}");
    }
    // The reference's order: env-paths' keys, data first.
    assert!(rows[1].ends_with(&instance.paths.data.display().to_string()));
    assert!(rows[2].ends_with(&instance.paths.config.display().to_string()));
}

/// A key that no line of the file can hold is refused by `env get` with the words of `env set`, and
/// not looked for: the answer that it does not exist would say that it could.
#[test]
fn get_refuses_a_key_that_the_file_cannot_hold() {
    let instance = with_env("get-unwritable", Some("A=1\nHEARTWOOD_P2P_HOTS=2\n"));
    for key in ["K=V", "K:V", "K#V", "K\nV", "K\rV", "K\u{2028}V"] {
        let refused = get_text(&instance, key);
        assert_eq!(refused, Err(EnvError::Unwritable("key")), "{key:?}");
        assert_eq!(set_text(&instance, key, "x"), refused, "{key:?}");
    }
    // A line that is there stays readable under a name that `env set` would refuse.
    assert_eq!(get_text(&instance, "HEARTWOOD_P2P_HOTS").unwrap(), "2\n");
}

#[test]
fn set_refuses_what_the_node_would_read_differently() {
    let instance = with_env("unwritable", Some("A=1\n"));
    let cases = [
        ("B", "x\nC=2"),
        ("B", "x\ry"),
        ("B", "x\u{2028}y"),
        ("B", "x\u{2029}y"),
        ("B:C", "x"),
        ("B=C", "x"),
        ("B#C", "x"),
        ("B\nC", "x"),
        (" B", "x"),
        ("B", " padded "),
        ("B", "\"quoted\""),
    ];
    for (key, value) in cases {
        let refused = set(&instance, key, value);
        assert!(
            matches!(refused, Err(EnvError::Unwritable(_))),
            "{key:?} {value:?}: {refused:?}"
        );
        assert_eq!(fs::read_to_string(file(&instance)).unwrap(), "A=1\n");
    }
    // A key the node's load refuses (a dot) or skips (a part named as the prototype) is refused
    // here too, and the file stays as it was.
    for key in [
        "a.b",
        "constructor",
        "prototype",
        "a.constructor",
        "__proto__.x",
    ] {
        let refused = set(&instance, key, "1").unwrap_err().to_string();
        assert!(refused.starts_with(key), "{key:?}: {refused}");
        assert_eq!(fs::read_to_string(file(&instance)).unwrap(), "A=1\n");
    }
    // A file that already holds a key the node's start refuses is not written again either.
    for held in ["a.b=1", "CORE_P2P_PORT=1"] {
        let poisoned = with_env("poisoned", Some(&format!("A=1\n{held}\n")));
        let refused = set(&poisoned, "B", "2").unwrap_err().to_string();
        assert!(refused.contains(&held[..held.len() - 2]), "{refused}");
        let text = fs::read_to_string(file(&poisoned)).unwrap();
        assert_eq!(text, format!("A=1\n{held}\n"));
    }
    // What survives the reader is written, and read back as it was set.
    set(&instance, "B", "two words").unwrap();
    assert_eq!(get(&instance, "B").unwrap().as_deref(), Some("two words"));
    assert_eq!(
        list(&instance).unwrap(),
        pairs(&[("A", "1"), ("B", "two words")])
    );
}
