//! One update at a time, the record's file, and the file of the newest channel file accepted.

mod support;

use std::fs;
use std::time::Duration;

use heartwood_update::UpdateError;
use heartwood_update::channel::Channel;
use heartwood_update::lock::acquire;
use heartwood_update::record::{InstalledRecord, SeenChannels};
use support::{NOW, TempDir, TestKey, channel_text};

#[test]
fn a_second_update_is_refused_while_the_lock_is_held() {
    let root = TempDir::new("lock");
    let update_dir = root.join("update");
    let held = acquire(&update_dir).unwrap();
    assert_eq!(
        fs::read_to_string(update_dir.join("lock")).unwrap().trim(),
        std::process::id().to_string()
    );
    let error = acquire(&update_dir).unwrap_err();
    assert_eq!(error, UpdateError::Busy(Some(std::process::id())));
    assert_eq!(
        error.to_string(),
        format!("another update is running (pid {})", std::process::id())
    );
    drop(held);
    let again = acquire(&update_dir).unwrap();
    drop(again);
}

#[test]
fn the_record_round_trips_and_refuses_unknown_fields() {
    let root = TempDir::new("record");
    assert_eq!(InstalledRecord::read(root.path()).unwrap(), None);
    let record = InstalledRecord {
        tag: None,
        sha256: "ab".repeat(32),
        previous_tag: None,
        prev_sha256: None,
        time: 7,
    };
    record.write(root.path()).unwrap();
    assert_eq!(InstalledRecord::read(root.path()).unwrap(), Some(record));
    fs::write(root.join("installed.json"), r#"{"tag": null, "extra": 1}"#).unwrap();
    assert!(matches!(
        InstalledRecord::read(root.path()),
        Err(UpdateError::Record(_))
    ));
}

/// A checked channel file of `network` issued at `issued`.
fn issued(network: &str, issued: &str) -> Channel {
    let key = TestKey::new();
    let (newest, lowest) = match network {
        "testnet" => ("v0.1.0-testnet.10", "v0.1.0-testnet.3"),
        _ => ("v0.1.10", "v0.1.0"),
    };
    let text = channel_text(network, newest, lowest, issued, "2027-05-01T00:00:00Z");
    let signature = key.sign(text.as_bytes());
    Channel::open(text.as_bytes(), &signature, &key.trusted(), network, NOW).unwrap()
}

#[test]
fn a_channel_file_issued_before_one_accepted_is_refused_for_its_network() {
    let root = TempDir::new("seen");
    let mut seen = SeenChannels::read(root.path()).unwrap();
    assert_eq!(seen, SeenChannels::default());
    let (older, newer) = ("2026-12-01T00:00:00Z", "2026-12-10T00:00:00Z");
    assert_eq!(seen.admit(&issued("testnet", newer)), Ok(true));
    seen.write(root.path()).unwrap();
    let mut seen = SeenChannels::read(root.path()).unwrap();
    assert_eq!(seen.admit(&issued("testnet", newer)), Ok(false));
    let refused = seen.admit(&issued("testnet", older)).unwrap_err();
    assert_eq!(
        refused,
        UpdateError::ChannelOlder {
            issued: older.to_owned(),
            seen: newer.to_owned(),
        }
    );
    let said = refused.to_string();
    assert!(said.contains(older) && said.contains(newer), "{said}");
    assert_eq!(seen.issued["testnet"], newer);
    // Each network keeps its own.
    assert_eq!(seen.admit(&issued("mainnet", older)), Ok(true));
    // A damaged record is an error that names the file: an unknown field, or a date that is none.
    for damaged in [
        r#"{"issued": {}, "extra": 1}"#,
        r#"{"issued": {"testnet": "yesterday"}}"#,
    ] {
        fs::write(root.join("channel-seen.json"), damaged).unwrap();
        let error = SeenChannels::read(root.path()).unwrap_err();
        assert!(matches!(error, UpdateError::Record(_)), "{damaged}");
        assert!(
            error.to_string().starts_with("channel-seen.json: "),
            "{error}"
        );
    }
}

#[test]
fn a_channel_file_is_noted_under_a_lock_of_its_own_and_never_over_a_later_date() {
    let root = TempDir::new("note");
    let (older, newer) = ("2026-12-01T00:00:00Z", "2026-12-10T00:00:00Z");
    let once = Duration::ZERO;
    let noted = |channel: &Channel, wait| SeenChannels::note(root.path(), channel, wait);
    let seen = || SeenChannels::read(root.path()).unwrap().issued["testnet"].clone();
    assert_eq!(noted(&issued("testnet", newer), once), Ok(true));
    assert_eq!(noted(&issued("testnet", older), once), Ok(true));
    assert_eq!(seen(), newer);
    // The update lock is another one.
    let update = acquire(root.path()).unwrap();
    assert_eq!(noted(&issued("mainnet", older), once), Ok(true));
    drop(update);
    // Held: nothing is written, at once or after the wait; free within it: written.
    fs::remove_file(root.join("channel-seen.json")).unwrap();
    let lock = fs::File::open(root.join("channel-seen.lock")).unwrap();
    lock.lock().unwrap();
    for wait in [once, Duration::from_millis(100)] {
        assert_eq!(noted(&issued("testnet", newer), wait), Ok(false));
        assert!(!root.join("channel-seen.json").exists());
    }
    std::thread::scope(|scope| {
        let waits = scope.spawn(|| noted(&issued("testnet", newer), Duration::from_secs(60)));
        std::thread::sleep(Duration::from_millis(100));
        lock.unlock().unwrap();
        assert_eq!(waits.join().unwrap(), Ok(true));
    });
    // A damaged file is replaced.
    fs::write(root.join("channel-seen.json"), "not json").unwrap();
    assert_eq!(noted(&issued("testnet", older), once), Ok(true));
    assert_eq!(seen(), older);
}
