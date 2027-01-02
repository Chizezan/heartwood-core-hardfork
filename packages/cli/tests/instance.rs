//! Instance resolution: explicit flags over `config.json`, the five `HEARTWOOD_PATH_*` variables, the
//! discovery of the one network with a complete chain definition, and the instance's name.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use heartwood_cli::InstanceError;
use heartwood_cli::instance::{CRYPTO_FILES, InstanceFlags, config_paths, resolve, token_option};
use heartwood_cli::process::RunningForger;
use heartwood_cli::seams::Role;

/// A fresh directory for one test, under the target's temporary directory.
fn scratch(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli-instance")
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn flags(token: Option<&str>, network: Option<&str>) -> InstanceFlags {
    InstanceFlags {
        token: token.map(str::to_owned),
        network: network.map(str::to_owned),
    }
}

/// An environment with `vars`, the home directory `home` as XDG's defaults use it.
fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
    let vars: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |name: &str| vars.get(name).cloned()
}

fn write_config(dir: &Path, text: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("config.json"), text).unwrap();
}

#[test]
fn flags_name_the_instance_and_its_directories_under_the_token() {
    let home = scratch("flags");
    let cwd = home.join("work");
    let env = env(&[]);
    let instance = resolve(
        Role::Relay,
        &flags(Some("node1"), Some("devnet")),
        &env,
        &home,
        &cwd,
    )
    .unwrap();
    assert_eq!(instance.name(), "node1-devnet-relay");
    assert_eq!(instance.token, "node1");
    assert_eq!(instance.network, "devnet");
    assert_eq!(instance.paths.config, home.join(".config/node1/devnet"));
    assert_eq!(instance.paths.data, home.join(".local/share/node1/devnet"));
    assert_eq!(instance.paths.cache, home.join(".cache/node1/devnet"));
    assert_eq!(instance.paths.log, home.join(".local/state/node1/devnet"));
    let user = home.file_name().unwrap().to_str().unwrap();
    assert_eq!(
        instance.paths.temp,
        Path::new("/tmp").join(user).join("node1/devnet")
    );
    let forger = resolve(
        Role::Forger,
        &flags(Some("node1"), Some("devnet")),
        &env,
        &home,
        &cwd,
    )
    .unwrap();
    assert_eq!(forger.name(), "node1-devnet-forger");
    assert_eq!(forger.paths, instance.paths);
}

#[test]
fn every_one_of_the_five_core_path_variables_is_honoured() {
    let home = scratch("paths");
    let cwd = home.join("work");
    let env = env(&[
        ("HEARTWOOD_PATH_CONFIG", "/nodes/n3/config"),
        ("HEARTWOOD_PATH_DATA", "~/n3/data"),
        ("HEARTWOOD_PATH_CACHE", "~+/cache"),
        ("HEARTWOOD_PATH_LOG", "relative/log"),
        ("HEARTWOOD_PATH_TEMP", "/nodes/n3/temp/../tmp"),
    ]);
    let instance = resolve(
        Role::Forger,
        &flags(Some("node3"), Some("devnet")),
        &env,
        &home,
        &cwd,
    )
    .unwrap();
    assert_eq!(instance.paths.config, Path::new("/nodes/n3/config"));
    assert_eq!(instance.paths.data, home.join("n3/data"));
    assert_eq!(instance.paths.cache, cwd.join("cache"));
    assert_eq!(instance.paths.log, cwd.join("relative/log"));
    assert_eq!(instance.paths.temp, Path::new("/nodes/n3/tmp"));
}

#[test]
fn config_json_fills_missing_flags_and_never_overrides_a_given_one() {
    let home = scratch("config");
    let cwd = home.clone();
    let config = home.join("nodes/n2/config");
    write_config(&config, r#"{"token": "node2", "network": "devnet"}"#);
    let config_dir = config.to_str().unwrap().to_owned();
    let env = env(&[("HEARTWOOD_PATH_CONFIG", &config_dir)]);
    let filled = resolve(Role::Relay, &flags(None, None), &env, &home, &cwd).unwrap();
    assert_eq!(filled.name(), "node2-devnet-relay");
    assert_eq!(filled.paths.config, config);
    assert_eq!(filled.paths.data, home.join(".local/share/node2/devnet"));

    let token_given = resolve(Role::Relay, &flags(Some("other"), None), &env, &home, &cwd).unwrap();
    assert_eq!(token_given.name(), "other-devnet-relay");
    let both_given = resolve(
        Role::Forger,
        &flags(Some("mine"), Some("testnet")),
        &env,
        &home,
        &cwd,
    )
    .unwrap();
    assert_eq!(both_given.name(), "mine-testnet-forger");
}

#[test]
fn config_json_is_found_where_the_reference_looks_for_it() {
    let home = scratch("config-places");
    let cwd = home.clone();
    let none = env(&[]);
    assert_eq!(
        config_paths("heartwood", None, &none, &home, &cwd),
        vec![home.join(".config/heartwood/config.json")]
    );
    assert_eq!(
        config_paths("heartwood", Some("testnet"), &none, &home, &cwd),
        vec![home.join(".config/heartwood/testnet/config.json")]
    );
    let set = env(&[("HEARTWOOD_PATH_CONFIG", "/etc/node")]);
    assert_eq!(
        config_paths("heartwood", Some("testnet"), &set, &home, &cwd),
        vec![
            PathBuf::from("/etc/node/config.json"),
            home.join(".config/heartwood/testnet/config.json")
        ]
    );

    // Without flags, the token defaults to heartwood and the network comes from the token's own
    // config.json; a HEARTWOOD_PATH_CONFIG without one falls back to it, as the reference does.
    write_config(&home.join(".config/heartwood"), r#"{"network": "testnet"}"#);
    let empty = home.join("empty");
    fs::create_dir_all(&empty).unwrap();
    let empty = env(&[("HEARTWOOD_PATH_CONFIG", empty.to_str().unwrap())]);
    for env in [&none as &dyn Fn(&str) -> Option<String>, &empty] {
        let instance = resolve(Role::Relay, &flags(None, None), env, &home, &cwd).unwrap();
        assert_eq!(instance.name(), "heartwood-testnet-relay");
    }
}

/// The token named for the user stays the default when only `--network` is given: `config.json` of
/// the network wins over it when it names a token itself, and a flag over both.
#[test]
fn the_default_token_of_config_json_holds_with_the_network_flag_too() {
    let home = scratch("token-with-network");
    let own = home.join(".config/heartwood");
    write_config(&own, r#"{"token": "second", "network": "testnet"}"#);
    let elsewhere = home.join("elsewhere");
    write_config(&elsewhere, r#"{"token": "moved"}"#);
    let set = env(&[("HEARTWOOD_PATH_CONFIG", elsewhere.to_str().unwrap())]);
    let none = env(&[]);
    let named = |env: &dyn Fn(&str) -> Option<String>, token, network| {
        let found = resolve(Role::Relay, &flags(token, network), env, &home, &home);
        found.map(|instance| instance.name())
    };
    let name = |text: &str| Ok::<_, InstanceError>(format!("{text}-relay"));
    assert_eq!(named(&none, None, None), name("second-testnet"));
    assert_eq!(named(&none, None, Some("devnet")), name("second-devnet"));
    // The network's own file, without a token and then with one.
    write_config(&own.join("devnet"), r#"{"network": "other"}"#);
    assert_eq!(named(&none, None, Some("devnet")), name("second-devnet"));
    write_config(&own.join("devnet"), r#"{"token": "named"}"#);
    assert_eq!(named(&none, None, Some("devnet")), name("named-devnet"));
    // The flags win, and a token given leads to no file but its own.
    let both = named(&none, Some("heartwood"), Some("devnet"));
    assert_eq!(both, name("heartwood-devnet"));
    let refused = named(&none, Some("heartwood"), None);
    assert_eq!(refused, name("heartwood-testnet"));
    write_config(&home.join(".config/mine"), r#"{"network": "devnet"}"#);
    assert_eq!(named(&none, Some("mine"), None), name("mine-devnet"));
    // The directory of HEARTWOOD_PATH_CONFIG comes first, with the flag as without it.
    assert_eq!(named(&set, None, Some("devnet")), name("moved-devnet"));
    // A broken file is refused, and not passed over for another instance.
    write_config(&own, "{ not json");
    let refused = named(&none, None, Some("testnet"));
    assert!(
        matches!(&refused, Err(InstanceError::Config { path, .. }) if *path == own.join("config.json")),
        "{refused:?}"
    );
}

/// A command that a message prints for an instance reaches that instance, also the one of the token
/// `heartwood` where `config.json` names another.
#[test]
fn a_printed_command_names_the_token_whatever_config_json_says() {
    let home = scratch("printed-command");
    let env = env(&[]);
    write_config(&home.join(".config/heartwood"), r#"{"token": "second"}"#);
    for token in ["heartwood", "second"] {
        let given = flags(Some(token), Some("devnet"));
        let forger = resolve(Role::Forger, &given, &env, &home, &home).unwrap();
        let option = format!(" --token {token}");
        assert_eq!(token_option(token), option);
        assert_eq!(
            RunningForger::stop_command(&forger),
            format!("heartwood forger stop --network devnet{option}")
        );
    }
}

/// The same for a token or a network that begins with a dash, which a flag takes only after `=`.
#[test]
fn a_printed_command_gives_a_name_that_begins_with_a_dash_after_an_equals_sign() {
    let home = scratch("printed-dash");
    let given = flags(Some("-acme"), Some("-net"));
    let forger = resolve(Role::Forger, &given, &env(&[]), &home, &home).unwrap();
    assert_eq!(token_option("-acme"), " --token=-acme");
    assert_eq!(
        RunningForger::stop_command(&forger),
        "heartwood forger stop --network=-net --token=-acme"
    );
    assert_eq!(
        heartwood_cli::update_run::forger_start_command(&forger, None, None),
        "heartwood forger start --token=-acme --network=-net"
    );
}

/// The refusal of a missing network names the `config.json` that was read, the first that exists,
/// and the last place looked at only when none does.
#[test]
fn a_missing_network_names_the_config_json_that_was_read() {
    let home = scratch("missing-network-file");
    let cwd = home.clone();
    let named = |dir: &Path| {
        let set = env(&[("HEARTWOOD_PATH_CONFIG", dir.to_str().unwrap())]);
        match resolve(Role::Relay, &flags(None, None), &set, &home, &cwd) {
            Err(InstanceError::MissingNetwork { config }) => config,
            other => panic!("{other:?}"),
        }
    };
    let set = home.join("set");
    write_config(&set, r#"{"token": "heartwood"}"#);
    assert_eq!(named(&set), set.join("config.json"));
    let empty = home.join("empty");
    fs::create_dir_all(&empty).unwrap();
    let own = home.join(".config/heartwood/config.json");
    assert_eq!(named(&empty), own);
}

#[test]
fn a_network_is_discovered_only_when_one_has_a_complete_chain_definition() {
    let home = scratch("discover");
    let cwd = home.clone();
    let env = env(&[]);
    let root = home.join(".config/heartwood");
    let missing = resolve(Role::Relay, &flags(None, None), &env, &home, &cwd);
    assert!(matches!(missing, Err(InstanceError::MissingNetwork { .. })));

    let crypto = root.join("devnet/crypto");
    fs::create_dir_all(&crypto).unwrap();
    for file in &CRYPTO_FILES[..3] {
        fs::write(crypto.join(file), "{}").unwrap();
    }
    fs::create_dir_all(root.join("notes")).unwrap();
    let incomplete = resolve(Role::Relay, &flags(None, None), &env, &home, &cwd);
    assert!(matches!(
        incomplete,
        Err(InstanceError::MissingNetwork { .. })
    ));

    fs::write(crypto.join(CRYPTO_FILES[3]), "{}").unwrap();
    let found = resolve(Role::Relay, &flags(None, None), &env, &home, &cwd).unwrap();
    assert_eq!(found.name(), "heartwood-devnet-relay");

    let second = root.join("iceroot/crypto");
    fs::create_dir_all(&second).unwrap();
    for file in CRYPTO_FILES {
        fs::write(second.join(file), "{}").unwrap();
    }
    let two = resolve(Role::Relay, &flags(None, None), &env, &home, &cwd);
    assert!(matches!(two, Err(InstanceError::MissingNetwork { .. })));
}

/// A network built into the release is complete with its genesis block and exceptions: the
/// updater moves its `network.json` and `milestones.json` aside, and the commands still find it.
#[test]
fn a_built_in_network_is_discovered_from_its_genesis_block_and_exceptions() {
    let home = scratch("discover-built-in");
    let cwd = home.clone();
    let env = env(&[]);
    let name = heartwood_kernel::config::embedded::TEST_PROFILE;
    let crypto = home.join(".config/heartwood").join(name).join("crypto");
    fs::create_dir_all(&crypto).unwrap();
    fs::write(crypto.join("genesisBlock.json"), "{}").unwrap();
    let partial = resolve(Role::Relay, &flags(None, None), &env, &home, &cwd);
    assert!(matches!(partial, Err(InstanceError::MissingNetwork { .. })));
    fs::write(crypto.join("exceptions.json"), "{}").unwrap();
    let found = resolve(Role::Relay, &flags(None, None), &env, &home, &cwd).unwrap();
    assert_eq!(found.network, name);
    assert_eq!(
        heartwood_cli::instance::discover_network("heartwood", &env, &home, &cwd).as_deref(),
        Some(name)
    );
}

#[test]
fn a_config_json_that_is_not_valid_is_refused() {
    let home = scratch("invalid");
    let cwd = home.clone();
    let config = home.join("config");
    let config_dir = config.to_str().unwrap().to_owned();
    let env = env(&[("HEARTWOOD_PATH_CONFIG", &config_dir)]);
    for text in ["{", "[]", r#"{"token": 3}"#, r#"{"network": ["devnet"]}"#] {
        write_config(&config, text);
        let refused = resolve(Role::Relay, &flags(None, Some("devnet")), &env, &home, &cwd);
        assert!(
            matches!(&refused, Err(InstanceError::Config { path, .. }) if *path == config.join("config.json")),
            "{text}: {refused:?}"
        );
    }
    write_config(&config, r#"{"token": null, "other": 1}"#);
    let accepted = resolve(Role::Relay, &flags(None, Some("devnet")), &env, &home, &cwd).unwrap();
    assert_eq!(accepted.name(), "heartwood-devnet-relay");
}

/// A parser keeps the last of two values: every command without `--network` would act on another
/// network than the one a person who reads the file from the top sees.
#[test]
fn a_config_json_that_gives_a_name_twice_is_refused_with_the_name() {
    let home = scratch("twice");
    let config = home.join("config");
    let config_dir = config.to_str().unwrap().to_owned();
    let env = env(&[("HEARTWOOD_PATH_CONFIG", &config_dir)]);
    write_config(&config, r#"{"network": "testnet", "network": "devnet"}"#);
    let refused = resolve(Role::Relay, &flags(None, None), &env, &home, &home).unwrap_err();
    assert!(
        matches!(&refused, InstanceError::Config { path, .. } if *path == config.join("config.json")),
        "{refused:?}"
    );
    let said = r#"the name "network" is given twice in one object"#;
    assert!(refused.to_string().contains(said), "{refused}");
}

/// Both flags answer all that `config.json` is read for, so a broken one keeps no command from its
/// instance. With one flag or none it is still refused, with its path.
#[test]
fn a_broken_config_json_is_not_in_the_way_of_a_command_that_names_token_and_network() {
    let home = scratch("invalid-both-flags");
    let env = env(&[]);
    let own = home.join(".config/node1/devnet");
    let wide = home.join(".config/node1");
    let default = home.join(".config/heartwood");
    for dir in [&own, &wide, &default] {
        write_config(dir, "{\"token\": ");
    }
    let both = flags(Some("node1"), Some("devnet"));
    let named = resolve(Role::Relay, &both, &env, &home, &home).unwrap();
    assert_eq!(named.name(), "node1-devnet-relay");
    assert_eq!(named.paths.config, own);
    write_config(&default.join("devnet"), "[]");
    for (flags, dir) in [
        (flags(Some("node1"), None), wide),
        (flags(None, Some("devnet")), default.join("devnet")),
        (flags(None, None), default),
    ] {
        let refused = resolve(Role::Relay, &flags, &env, &home, &home);
        assert!(
            matches!(&refused, Err(InstanceError::Config { path, .. }) if *path == dir.join("config.json")),
            "{flags:?}: {refused:?}"
        );
    }
    // The flags themselves are checked as before.
    let bad = flags(Some("../node1"), Some("devnet"));
    assert!(resolve(Role::Relay, &bad, &env, &home, &home).is_err());
}

#[test]
fn names_that_cannot_be_part_of_a_file_name_are_refused() {
    let home = scratch("names");
    let cwd = home.clone();
    let env = env(&[]);
    for (token, network, what) in [
        ("../x", "devnet", "token"),
        ("node 1", "devnet", "token"),
        ("", "devnet", "token"),
        ("node1", "dev/net", "network"),
        ("node1", "", "network"),
    ] {
        let refused = resolve(
            Role::Relay,
            &flags(Some(token), Some(network)),
            &env,
            &home,
            &cwd,
        );
        assert!(
            matches!(&refused, Err(InstanceError::InvalidName { what: w, .. }) if *w == what),
            "{token:?} {network:?}: {refused:?}"
        );
    }
    let fine = resolve(
        Role::Relay,
        &flags(Some("Node_1-a"), Some("dev-net_2")),
        &env,
        &home,
        &cwd,
    );
    assert_eq!(fine.unwrap().name(), "Node_1-a-dev-net_2-relay");
}

/// A flag is judged before any path is made of it: the `config.json` its text would lead to is
/// not opened, whatever is there.
#[test]
fn a_flag_that_is_no_name_is_refused_before_a_config_json_is_read() {
    let home = scratch("names-first");
    let env = env(&[]);
    write_config(&home.join("outside"), "{ not json");
    write_config(&home.join(".config/heartwood"), "{ not json");
    for (flags, what, value) in [
        (flags(Some("../outside"), None), "token", "../outside"),
        (flags(Some(""), None), "token", ""),
        (
            flags(None, Some("../../outside")),
            "network",
            "../../outside",
        ),
        (flags(None, Some("")), "network", ""),
    ] {
        let refused = resolve(Role::Relay, &flags, &env, &home, &home);
        let value = value.to_owned();
        assert_eq!(
            refused,
            Err(InstanceError::InvalidName { what, value }),
            "{flags:?}"
        );
    }
}

/// One test per old directory variable: the start is refused with the new name.
macro_rules! old_path_variable {
    ($($test:ident: $old:literal => $new:literal;)*) => {$(
        #[test]
        fn $test() {
            let home = scratch(stringify!($test));
            let env = env(&[($old, "/somewhere")]);
            let refused = resolve(
                Role::Relay,
                &flags(Some("node1"), Some("devnet")),
                &env,
                &home,
                &home,
            )
            .unwrap_err();
            assert!(matches!(refused, InstanceError::OldName(_)), "{refused:?}");
            // The new name, and where it is set: not in .env, which is read after the directories.
            let text = refused.to_string();
            let named = format!("(environment): {} is an old name: use {}, ", $old, $new);
            assert!(text.starts_with(&named), "{text}");
            assert!(text.contains("process's environment"), "{text}");
        }
    )*};
}

old_path_variable! {
    the_old_data_variable_is_refused: "CORE_PATH_DATA" => "HEARTWOOD_PATH_DATA";
    the_old_config_variable_is_refused: "CORE_PATH_CONFIG" => "HEARTWOOD_PATH_CONFIG";
    the_old_cache_variable_is_refused: "CORE_PATH_CACHE" => "HEARTWOOD_PATH_CACHE";
    the_old_log_variable_is_refused: "CORE_PATH_LOG" => "HEARTWOOD_PATH_LOG";
    the_old_temp_variable_is_refused: "CORE_PATH_TEMP" => "HEARTWOOD_PATH_TEMP";
}

#[test]
fn the_default_token_is_heartwood_and_the_directories_are_named_after_it() {
    let home = scratch("default-token");
    let env = env(&[]);
    let instance = resolve(
        Role::Relay,
        &flags(None, Some("devnet")),
        &env,
        &home,
        &home,
    )
    .unwrap();
    assert_eq!(instance.token, "heartwood");
    assert_eq!(instance.name(), "heartwood-devnet-relay");
    assert_eq!(instance.paths.config, home.join(".config/heartwood/devnet"));
}
