//! The anchored log readers of the live runs: every marker is read from the start of a line's
//! message, after the time, the level and any colour code, never anywhere inside a line, so a text
//! that a peer, a memo or a TLS alert put inside its own message cannot pass for a marker (the
//! logger writes one line per call and escapes control characters, but a marker matched in the
//! middle of a line could still be forged by outside text inside it).
//!
//! The marker set is fixed here, from the messages of the code at the time of writing; the first
//! run's logs confirm each text.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::driver::Shell;
use super::run::Res;

/// A message a verdict reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Marker {
    /// A ban of an address, a node id or a subnet.
    Banning,
    /// A protocol violation by a peer.
    ProtocolViolation,
    /// A dropped socket.
    DroppedSocket,
    /// A refused connection, TLS connection or frame.
    RefusedConnection,
    /// The conservation rule stopped the node.
    ConservationViolation,
    /// A fork was detected and the node rolls back.
    ForkDetected,
    /// A rollback started.
    RollingBack,
    /// An attestation could not be made or taken.
    AttestationFailure,
    /// A peer was accepted.
    AcceptedPeer,
}

impl Marker {
    /// The text a message of this kind begins with.
    pub fn text(self) -> &'static str {
        match self {
            Marker::Banning => "Banning",
            Marker::ProtocolViolation => "Protocol violation",
            Marker::DroppedSocket => "Dropped the socket of",
            Marker::RefusedConnection => "Refused a",
            Marker::ConservationViolation => "conservation_violation at height",
            Marker::ForkDetected => "Fork detected",
            Marker::RollingBack => "Rolling back the blockchain",
            Marker::AttestationFailure => "Attestation:",
            Marker::AcceptedPeer => "Accepted new peer",
        }
    }

    /// Every marker, the longer texts before the shorter ones that could share a start.
    pub fn all() -> [Marker; 9] {
        [
            Marker::ConservationViolation,
            Marker::ProtocolViolation,
            Marker::RefusedConnection,
            Marker::DroppedSocket,
            Marker::ForkDetected,
            Marker::RollingBack,
            Marker::AttestationFailure,
            Marker::AcceptedPeer,
            Marker::Banning,
        ]
    }

    /// Whether a ban or a drop of this kind is a fault of the peer that a run must not see outside
    /// its fault windows.
    pub fn is_fault(self) -> bool {
        matches!(
            self,
            Marker::Banning | Marker::ProtocolViolation | Marker::ConservationViolation
        )
    }
}

/// One formatted line of a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The time in milliseconds since 1970 (UTC), when the stamp is a date.
    pub at_ms: Option<i64>,
    /// The level in capitals.
    pub level: String,
    /// The message, without the time, the level and any colour code.
    pub message: String,
}

/// `text` without ANSI escape sequences.
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        for e in chars.by_ref() {
            if e.is_ascii_alphabetic() {
                break;
            }
        }
    }
    out
}

/// The line `[YYYY-MM-DD HH:MM:SS.mmm] LEVEL: message`, or `None` for a line that is not formatted
/// (a continuation, a blank line).
pub fn parse_line(raw: &str) -> Option<Line> {
    let bare = strip_ansi(raw);
    let rest = bare.strip_prefix('[')?;
    let (stamp, rest) = rest.split_once("] ")?;
    let (level, message) = match rest.split_once(": ") {
        Some(parts) => parts,
        // An empty message leaves `LEVEL:` at the end.
        None => (rest.strip_suffix(':')?, ""),
    };
    let level = level.trim();
    if level.is_empty() || !level.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    Some(Line {
        at_ms: stamp_ms(stamp),
        level: level.to_owned(),
        message: message.to_owned(),
    })
}

/// The unix milliseconds of `YYYY-MM-DD HH:MM:SS.mmm`.
fn stamp_ms(stamp: &str) -> Option<i64> {
    let (date, time) = stamp.split_once(' ')?;
    let mut d = date.split('-');
    let (y, m, day): (i64, i64, i64) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let (clock, millis) = time.split_once('.')?;
    let mut t = clock.split(':');
    let (h, mi, s): (i64, i64, i64) = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
    );
    let ms: i64 = millis.parse().ok()?;
    Some((days_from_civil(y, m, day) * 86_400 + h * 3_600 + mi * 60 + s) * 1_000 + ms)
}

/// The days from 1970-01-01 to the civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The marker a message begins with, if any. Anchored at the start of the message: text inside the
/// message never counts.
pub fn marker_of(message: &str) -> Option<Marker> {
    Marker::all()
        .into_iter()
        .find(|marker| message.starts_with(marker.text()))
}

/// The formatted lines of `text`.
pub fn lines_of(text: &str) -> Vec<Line> {
    text.lines().filter_map(parse_line).collect()
}

/// The formatted lines of every file of the log directory `dir`, in file-name order, or none when
/// the directory does not exist (a node that never started).
pub fn read_dir(dir: &Path) -> Res<Vec<Line>> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut files: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    files.retain(|p| p.is_file() && p.extension().is_none_or(|e| e != "gz"));
    files.sort();
    let mut lines = Vec::new();
    for file in files {
        let bytes = fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        lines.extend(lines_of(&String::from_utf8_lossy(&bytes)));
    }
    Ok(lines)
}

/// The longest that packing the logs of a node, or reading them packed, may take.
const PACK_TIMEOUT: Duration = Duration::from_secs(600);

/// The script that packs each file it is given into `<file>.gz`. What was packed is read back and
/// compared before the file goes, and a packed file that is there already is not written over.
const PACK_SCRIPT: &str = "import gzip, itertools, os, shutil, sys
def pieces(file):
    return iter(lambda: file.read(1 << 20), b'')
for name in sys.argv[1:]:
    part = name + '.gz.part'
    with open(name, 'rb') as log, gzip.open(part, 'wb') as packed:
        shutil.copyfileobj(log, packed)
    shutil.copymode(name, part)
    with open(name, 'rb') as log, gzip.open(part) as packed:
        if any(a != b for a, b in itertools.zip_longest(pieces(log), pieces(packed))):
            sys.exit(name + ': the packed file differs')
    os.link(part, name + '.gz')
    os.unlink(part)
    os.unlink(name)
";

/// The script that prints what the packed files it is given hold.
const UNPACK_SCRIPT: &str = "import gzip, shutil, sys
for name in sys.argv[1:]:
    with gzip.open(name) as packed:
        shutil.copyfileobj(packed, sys.stdout.buffer)
    sys.stdout.buffer.write(b'\\n')
";

/// Run `script` with python3 on `files`; what it printed.
fn on_files<S: Shell>(shell: &mut S, script: &str, files: &[PathBuf]) -> Res<String> {
    let mut args = vec!["-I".to_owned(), "-c".to_owned(), script.to_owned()];
    args.extend(files.iter().map(|f| f.display().to_string()));
    let out = shell.run(Path::new("python3"), &args, &[], PACK_TIMEOUT)?;
    if out.code == Some(0) {
        Ok(out.stdout)
    } else {
        Err(format!("packed logs: {}", out.stderr.trim()))
    }
}

/// The files of the log directory `dir` that are packed, or that are not, in file-name order.
fn files_of(dir: &Path, packed: bool) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let mut files: Vec<_> = entries.map(|e| e.path()).collect();
    files.retain(|p| p.is_file() && p.extension().is_some_and(|e| e == "gz") == packed);
    files.sort();
    files
}

/// The formatted lines of the log directory `dir` as [`read_dir`] reads them, and after them the
/// lines of its packed files: those of [`pack`], and those the node's logger packed itself.
pub fn read_with_packed<S: Shell>(shell: &mut S, dir: &Path) -> Res<Vec<Line>> {
    let mut lines = read_dir(dir)?;
    let files = files_of(dir, true);
    if !files.is_empty() {
        lines.extend(lines_of(&on_files(shell, UNPACK_SCRIPT, &files)?));
    }
    Ok(lines)
}

/// Pack the files of the log directory `dir`, whose node has stopped, each beside its place as
/// `<file>.gz`; how many were packed. A file that could not be packed is still there as it was.
pub fn pack<S: Shell>(shell: &mut S, dir: &Path) -> Res<usize> {
    let mut files = files_of(dir, false);
    files.retain(|p| fs::metadata(p).is_ok_and(|m| m.len() > 0));
    files.retain(|p| p.extension().is_none_or(|e| e != "part"));
    if !files.is_empty() {
        on_files(shell, PACK_SCRIPT, &files)?;
    }
    Ok(files.len())
}

/// How often each marker appears in `lines`.
pub fn tally(lines: &[Line]) -> BTreeMap<Marker, usize> {
    let mut out = BTreeMap::new();
    for line in lines {
        if let Some(marker) = marker_of(&line.message) {
            *out.entry(marker).or_default() += 1;
        }
    }
    out
}

/// The first line of `marker` in `lines`.
pub fn first(lines: &[Line], marker: Marker) -> Option<&Line> {
    lines
        .iter()
        .find(|line| marker_of(&line.message) == Some(marker))
}

/// The fault markers of `lines` that fall outside every window `(start_ms, end_ms)`; a line with
/// no readable time counts as outside.
pub fn faults_outside<'a>(lines: &'a [Line], windows: &[(i64, i64)]) -> Vec<&'a Line> {
    lines
        .iter()
        .filter(|line| marker_of(&line.message).is_some_and(Marker::is_fault))
        .filter(|line| {
            line.at_ms
                .is_none_or(|at| !windows.iter().any(|(from, to)| *from <= at && at <= *to))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BAN: &str = "[2026-11-01 10:00:05.250] INFO: Banning 127.0.0.12 for 10s. Reason: slow";

    #[test]
    fn a_line_is_read_as_time_level_and_message() {
        let line = parse_line(BAN).unwrap();
        assert_eq!(line.level, "INFO");
        assert!(line.message.starts_with("Banning 127.0.0.12"));
        // 2026-11-01 10:00:05.250 UTC.
        assert_eq!(line.at_ms, Some(1_793_527_205_250));
    }

    #[test]
    fn the_civil_date_arithmetic_matches_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2026, 1, 1), 20_454);
    }

    #[test]
    fn colour_codes_and_an_empty_message_are_handled() {
        let coloured =
            "[2026-11-01 10:00:05.250] \u{1b}[32mINFO\u{1b}[39m: \u{1b}[36mBanning x\u{1b}[39m";
        assert_eq!(
            marker_of(&parse_line(coloured).unwrap().message),
            Some(Marker::Banning)
        );
        let empty = parse_line("[2026-11-01 10:00:05.250] INFO:").unwrap();
        assert_eq!(empty.message, "");
        assert_eq!(parse_line("a continuation line"), None);
        assert_eq!(parse_line(""), None);
    }

    #[test]
    fn a_marker_is_read_from_the_start_of_the_message_only() {
        // A peer's text that carries a whole known message inside its own line is no marker.
        let inside = "[2026-11-01 10:00:05.250] INFO: Peer said: Banning 127.0.0.12 for 10s";
        assert_eq!(marker_of(&parse_line(inside).unwrap().message), None);
        let at_start = parse_line(BAN).unwrap();
        assert_eq!(marker_of(&at_start.message), Some(Marker::Banning));
        let stop = "[2026-11-01 10:00:05.250] ERROR: conservation_violation at height 9: ROOT; stopping the node";
        assert_eq!(
            marker_of(&parse_line(stop).unwrap().message),
            Some(Marker::ConservationViolation)
        );
    }

    /// The Rust sources of the node's packages. The command line is left out: its doctor names the
    /// lines it looks for and writes none of them.
    fn node_sources() -> String {
        let packages = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages");
        let mut dirs: Vec<_> = fs::read_dir(packages)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name() != "cli")
            .map(|entry| entry.path().join("src"))
            .collect();
        let mut text = String::new();
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for path in entries.map(|entry| entry.unwrap().path()) {
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    text.push_str(&fs::read_to_string(path).unwrap());
                }
            }
        }
        text
    }

    #[test]
    fn every_fault_a_run_is_judged_by_is_a_line_the_node_writes() {
        let sources = node_sources();
        for marker in Marker::all().into_iter().filter(|m| m.is_fault()) {
            assert!(
                sources.contains(&format!("\"{}", marker.text())),
                "no source of the node writes a line that begins with {:?}",
                marker.text()
            );
        }
    }

    #[test]
    fn faults_are_counted_outside_the_windows_only() {
        let text = format!(
            "{BAN}\n[2026-11-01 10:05:00.000] INFO: Banning 127.0.0.13 for 10s. Reason: x\n\
             [2026-11-01 10:05:01.000] INFO: Accepted new peer 127.0.0.13:27668\n"
        );
        let lines = lines_of(&text);
        assert_eq!(tally(&lines)[&Marker::Banning], 2);
        let first_ban = lines[0].at_ms.unwrap();
        let window = (first_ban - 1_000, first_ban + 1_000);
        let outside = faults_outside(&lines, &[window]);
        assert_eq!(outside.len(), 1);
        assert!(outside[0].message.contains("127.0.0.13"));
        assert_eq!(faults_outside(&lines, &[]).len(), 2);
    }

    #[test]
    fn a_missing_log_directory_is_no_lines() {
        assert!(
            read_dir(Path::new("/nonexistent/log/dir"))
                .unwrap()
                .is_empty()
        );
    }
}
