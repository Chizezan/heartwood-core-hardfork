//! The process table of `status`: a running node's CPU use and resident memory, from `/proc` on
//! Linux (from `/bin/ps`, with an explicit argv, elsewhere), and the table's text.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::errors::ProcessError;
use crate::seams::{OLDER, StatusRow};
use crate::supervisor::{VERSION, at};

/// The unit of the times in `/proc/<pid>/stat`: the kernel's `USER_HZ`, 100 on every
/// architecture a node runs on.
const USER_HZ: f64 = 100.0;

/// The longest a node is taken to need from its start to its pid file, in ms: far more than it
/// takes to read its configuration and lock its role. It asks for a passphrase only after that.
const START: i64 = 5_000;

/// A running process's resource use.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    /// CPU use since the process started, in percent of one core.
    pub cpu_percent: f64,
    /// Resident memory, in bytes.
    pub rss_bytes: u64,
    /// How long the process has run, from its start time in `/proc/<pid>/stat`; `None` from
    /// `/bin/ps` or when the start time cannot be read.
    pub age: Option<Duration>,
}

/// The resource use of `pid`.
pub fn sample(pid: u32) -> Result<Sample, ProcessError> {
    if cfg!(target_os = "linux") {
        from_proc(pid)
    } else {
        from_ps(pid)
    }
}

/// The full path the process `pid` was started by, links and all: the first word of its command
/// line, which stays readable when it is undumpable. `None` for a word that is no full path (a
/// program found in `PATH`, or named from a folder): neither is known here.
pub(crate) fn started_as(pid: u32) -> Option<PathBuf> {
    let cmdline = File::open(format!("/proc/{pid}/cmdline")).ok()?;
    let mut word = Vec::new();
    // The longest path Linux takes, its end included.
    let mut cmdline = BufReader::new(cmdline.take(4096));
    cmdline.read_until(0, &mut word).ok()?;
    let path = PathBuf::from(OsStr::from_bytes(word.strip_suffix(b"\0")?));
    path.is_absolute().then_some(path)
}

/// The change time of `meta`, in ms.
fn changed_ms(meta: &fs::Metadata) -> Option<i64> {
    (meta.ctime().checked_mul(1000)?).checked_add(meta.ctime_nsec() / 1_000_000)
}

/// The latest change time, in ms, of the links that `path` leads through, and `at_least`: a link set
/// anew after a node's start may have led to another file at that start.
fn links_changed_ms(path: &Path, at_least: i64) -> Option<i64> {
    let (mut path, mut latest) = (path.to_path_buf(), at_least);
    // As many links as Linux follows.
    for _ in 0..40 {
        let steps: Vec<PathBuf> = path.ancestors().map(Path::to_path_buf).collect();
        let Some(link) = steps.iter().rev().find(|step| step.is_symlink()) else {
            break;
        };
        latest = latest.max(changed_ms(&fs::symlink_metadata(link).ok()?)?);
        let to = link.parent()?.join(fs::read_link(link).ok()?);
        let rest = path.strip_prefix(link).ok()?;
        path = to.components().chain(rest.components()).collect();
    }
    Some(latest)
}

/// Check the absolute launch path, its links resolved, against this CLI's executable. The node's
/// command line stays readable when it is undumpable. The file the process has open settles which
/// build it runs; where it cannot be read (a node that holds keys), the time stamp of its `pid_file`
/// does ([`by_start`]), which a node writes once, at its start. Use ctime so replacing the executable
/// with a file that preserves an old mtime still invalidates this check, and that of the links on
/// the way, so that a link set anew does too.
pub(crate) fn running_version(
    pid: u32,
    pid_file: &Path,
    age: Duration,
    sampled_ms: i64,
) -> Option<&'static str> {
    let exe = std::env::current_exe().ok()?;
    let path = started_as(pid)?;
    if fs::canonicalize(&path).ok()? != exe {
        return None;
    }
    let binary = fs::metadata("/proc/self/exe").ok()?;
    if let Ok(open) = fs::metadata(format!("/proc/{pid}/exe")) {
        let same = (open.dev(), open.ino()) == (binary.dev(), binary.ino());
        return Some(if same { VERSION } else { OLDER });
    }
    let changed_ms = links_changed_ms(&path, changed_ms(&binary)?)?;
    let started_ms = sampled_ms.checked_sub(age.as_millis().try_into().ok()?)?;
    let since = started_ms.checked_sub(changed_ms)?;
    let stamp = fs::metadata(pid_file).ok()?;
    // A file system that keeps whole seconds stamps up to a second early.
    let nanos = Some(stamp.mtime_nsec()).filter(|n| *n != 0);
    let written_ms = stamp
        .mtime()
        .checked_mul(1000)?
        .checked_add(nanos.unwrap_or(999_000_000) / 1_000_000)?;
    by_start(written_ms.checked_sub(changed_ms)?, since, age)
}

/// The version of a process whose pid file was written `written` ms after its executable's file
/// changed, both stamps of the system clock at that moment, and which started `since` ms after
/// that change by its `age`, which each step of the clock since its start moves. Written before the
/// change: an earlier build. Written after it: this build when the age too puts the start after the
/// change, leaving room for `/proc` clock rounding, and before the stamp; or when the stamp is
/// [`START`] or more later and the age denies it by no more than a clock 500 ppm off can explain.
/// Otherwise none: the file may have changed between the start and the stamp.
pub(crate) fn by_start(written: i64, since: i64, age: Duration) -> Option<&'static str> {
    let moved = i64::try_from(age.as_millis() / 2000).ok()?;
    let agreed = (21..=written).contains(&since);
    match written {
        ..=-1 => Some(OLDER),
        _ if agreed || written >= START && since.saturating_add(moved) >= 0 => Some(VERSION),
        _ => None,
    }
}

/// The resource use of `pid` from `/proc`: user and system time over the process's age, `VmRSS`,
/// and the age itself (the kernel boot clock minus the process's start time). `/proc/<pid>/stat`
/// and `status` stay readable for a process that is not dumpable.
pub fn from_proc(pid: u32) -> Result<Sample, ProcessError> {
    let read = |path: String| at(Path::new(&path), fs::read_to_string(&path));
    #[cfg(target_os = "linux")]
    let boot_time = || {
        nix::time::ClockId::CLOCK_BOOTTIME
            .now()
            .ok()
            .map(Into::into)
    };
    #[cfg(not(target_os = "linux"))]
    let boot_time = || None;
    sample_proc(pid, read, boot_time)
}

fn sample_proc(
    pid: u32,
    read: impl Fn(String) -> Result<String, ProcessError>,
    boot_time: impl FnOnce() -> Option<Duration>,
) -> Result<Sample, ProcessError> {
    let stat = read(format!("/proc/{pid}/stat"))?;
    // The fields after the command name, which is in parentheses and may hold anything; the
    // first of them is field 3.
    let fields: Vec<f64> = stat
        .rsplit_once(") ")
        .map(|(_, rest)| rest.split(' ').map(|f| f.parse().unwrap_or(0.0)).collect())
        .unwrap_or_default();
    let field = |n: usize| fields.get(n - 3).copied().unwrap_or(0.0) / USER_HZ;
    // lxcfs can report container uptime in /proc/uptime. Field 22 uses the kernel boot
    // clock even there. Read that clock after stat so even a new process has a valid age.
    let start = field(22);
    let age = boot_time()
        .and_then(|now| now.checked_sub(Duration::try_from_secs_f64(start).ok()?))
        .filter(|_| start > 0.0);
    let status = read(format!("/proc/{pid}/status"))?;
    let rss = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
    let rss_kb: u64 = rss
        .and_then(|kb| kb.trim().trim_end_matches(" kB").parse().ok())
        .unwrap_or(0);
    Ok(Sample {
        cpu_percent: age.filter(|age| !age.is_zero()).map_or(0.0, |age| {
            (field(14) + field(15)) / age.as_secs_f64() * 100.0
        }),
        rss_bytes: rss_kb.saturating_mul(1024),
        age,
    })
}

/// The resource use of `pid` from `/bin/ps -o %cpu=,rss= -p <pid>`.
pub fn from_ps(pid: u32) -> Result<Sample, ProcessError> {
    let ps = Path::new("/bin/ps");
    let output = Command::new(ps)
        .args(["-o", "%cpu=,rss=", "-p", &pid.to_string()])
        .output();
    let output = String::from_utf8_lossy(&at(ps, output)?.stdout).into_owned();
    match output.split_whitespace().collect::<Vec<_>>().as_slice() {
        [cpu, kb] => Ok(Sample {
            cpu_percent: cpu.parse().unwrap_or(0.0),
            rss_bytes: kb.parse::<u64>().unwrap_or(0).saturating_mul(1024),
            age: None,
        }),
        _ => at(ps, Err(std::io::Error::other(format!("no process {pid}")))),
    }
}

/// The table of `rows`, with its header: ID, Name, Version, Status, Uptime, Restarts, CPU, RAM.
pub fn render(rows: &[StatusRow]) -> String {
    let header = [
        "ID", "Name", "Version", "Status", "Uptime", "Restarts", "CPU", "RAM",
    ];
    let mut table = vec![header.map(str::to_owned)];
    for row in rows {
        let or_dash = |cell: Option<String>| cell.unwrap_or_else(|| "-".into());
        table.push([
            or_dash(row.pid.map(|pid| pid.to_string())),
            row.name.clone(),
            row.version.clone(),
            row.status.name().to_owned(),
            or_dash(row.uptime.map(pretty_time)),
            row.restarts.to_string(),
            or_dash(row.cpu_percent.map(|cpu| format!("{cpu:.1}%"))),
            or_dash(row.rss_bytes.map(pretty_bytes)),
        ]);
    }
    let widths: [usize; 8] = std::array::from_fn(|column| {
        let cells = table.iter().filter_map(|row| row.get(column));
        cells.map(|cell| cell.chars().count()).max().unwrap_or(0)
    });
    let line = |row: &[String; 8]| {
        let cells = row.iter().zip(widths).map(|(cell, w)| format!("{cell:w$}"));
        format!("{}\n", cells.collect::<Vec<_>>().join("  ").trim_end())
    };
    table.iter().map(line).collect()
}

/// The rows as a JSON array, one object per row with the table's facts in numbers: `pid`, `name`,
/// `version`, `status`, `uptimeSeconds`, `restarts`, `cpuPercent` and `rssBytes` (`null` where the
/// table shows `-`), and a line end.
pub fn render_json(rows: &[StatusRow]) -> String {
    let rows = rows.iter().map(|row| {
        serde_json::json!({
            "pid": row.pid,
            "name": row.name,
            "version": row.version,
            "status": row.status.name(),
            "uptimeSeconds": row.uptime.map(|uptime| uptime.as_secs()),
            "restarts": row.restarts,
            "cpuPercent": row.cpu_percent,
            "rssBytes": row.rss_bytes,
        })
    });
    format!("{}\n", serde_json::Value::Array(rows.collect()))
}

/// `1d 2h`, `2h 3m`, `3m 4s` or `5s`.
fn pretty_time(duration: Duration) -> String {
    let s = duration.as_secs();
    match (s / 86_400, s / 3_600 % 24, s / 60 % 60) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, m) => format!("{m}m {}s", s % 60),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

/// Bytes in decimal units, as `pretty-bytes` writes them: `512 B`, `52.3 MB`.
fn pretty_bytes(bytes: u64) -> String {
    let (mut value, mut unit) = (bytes as f64, "B");
    for next in ["kB", "MB", "GB", "TB"] {
        if value < 1000.0 {
            break;
        }
        (value, unit) = (value / 1000.0, next);
    }
    match unit {
        "B" => format!("{bytes} B"),
        _ => format!("{value:.1} {unit}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_started_before_its_file_was_replaced_runs_an_older_build() {
        let by_start = |written, since| by_start(written, since, Duration::ZERO);
        assert_eq!(by_start(60_000, 60_000), Some(VERSION));
        assert_eq!(by_start(-60_000, -60_000), Some(OLDER));
        assert_eq!(by_start(-1, -20), Some(OLDER));
        assert_eq!(by_start(80, 50), Some(VERSION));
        // Between the start and the pid file the file may have changed: it cannot be told when the
        // age puts the start before the change, within the clocks' rounding or after the stamp.
        for since in [-60, -20, 0, 20, 81] {
            assert_eq!(by_start(80, since), None, "{since}");
        }
    }

    /// The start worked out from the process's age moves with each step of the system clock since
    /// then: an up-to-date node is never called older for that, and an older one is still found.
    #[test]
    fn a_clock_that_moved_makes_no_node_older_and_hides_no_older_one() {
        let hours = |h: u64| Duration::from_secs(h * 3600);
        for moved in [-3_600_000, -500, 500, 3_600_000] {
            // Started 50 ms after the change, its pid file written 30 ms later.
            assert_eq!(by_start(80, 50 + moved, hours(4)), None, "{moved}");
            assert_eq!(by_start(-20, -50 + moved, hours(4)), Some(OLDER), "{moved}");
        }
        // A start 25 s after the change stays told for as long as the clock runs within 500 ppm.
        let after = |moved: i64, age| by_start(25_030, 25_000 + moved, age);
        assert_eq!(after(-96_000, hours(720)), Some(VERSION));
        // A step back, or a start that took a minute while the file changed: which is not known.
        assert_eq!(after(-96_000, hours(4)), None);
    }

    #[test]
    fn container_uptime_can_be_shorter_than_the_process_start_time() {
        let read = |path: String| {
            Ok(match path.as_str() {
                "/proc/42/stat" => format!("42 (a ) name) S {}12000 0", "0 ".repeat(18)),
                "/proc/42/status" => "VmRSS: 8 kB".into(),
                "/proc/uptime" => "3.00 0".into(),
                _ => panic!("unexpected path {path}"),
            })
        };
        let sample = sample_proc(42, read, || Some(Duration::from_secs(121))).unwrap();
        assert_eq!(sample.age, Some(Duration::from_secs(1)));
        assert_eq!(sample.rss_bytes, 8192);
        for clock in [None, Some(Duration::from_secs(119))] {
            assert_eq!(sample_proc(42, read, || clock).unwrap().age, None);
        }
    }
}
