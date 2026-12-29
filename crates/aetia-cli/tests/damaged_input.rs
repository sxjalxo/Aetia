//! The real executable over inputs damaged at random.
//!
//! A log can come from a machine an attacker controlled, and `SECURITY.md`
//! puts a crash reachable from one in scope. The hand-made files elsewhere in
//! the suite each pin a defect somebody thought of; these look for the ones
//! nobody did. It is the executable and not the library that runs, because a
//! stack overflow, a failed allocation and a bus error end the process, and
//! only another process can report that.
//!
//! What is demanded of every run: it ends within the time allowed, by exiting
//! and not by a signal, with a documented code, without a panic, and saying
//! why when it fails. A snapshot it wrote must pass its own checksums.
//!
//! Each case is damaged by its own number, so a failure names the case, and
//! its files are kept. Only a followed log also depends on timing. `AETIA_DAMAGED_CASES` sets how many cases each test
//! runs, for a longer look than the suite can afford.

mod common;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use aetia_fixtures as fixtures;
use aetia_fixtures::cdm_uuid;
use aetia_fixtures::sysmon::{write_evtx, Field, Record, SYSMON};
use apache_avro::types::Value;

/// Far beyond what any of these inputs needs, on a busy machine included.
const ALLOWED: Duration = Duration::from_secs(30);

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Below `n`, or 0 when `n` is 0.
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }
}

struct Ran {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: String,
}

fn aetia(args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_aetia"));
    c.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

/// Wait for `child`, feeding it `stdin`, and kill it when its time is up.
fn finish(mut child: Child, stdin: &[u8]) -> Result<Ran, String> {
    let deadline = Instant::now() + ALLOWED;
    let input = child.stdin.take();
    let mut out = child.stdout.take().expect("piped");
    let mut err = child.stderr.take().expect("piped");
    std::thread::scope(|s| {
        if let Some(mut pipe) = input {
            // A program that has read enough closes its end; that is its right.
            s.spawn(move || pipe.write_all(stdin));
        }
        let out = s.spawn(move || {
            let mut b = Vec::new();
            out.read_to_end(&mut b).map(|_| b)
        });
        let err = s.spawn(move || {
            let mut b = Vec::new();
            err.read_to_end(&mut b).map(|_| b)
        });
        let status = loop {
            if let Some(status) = child.try_wait().expect("wait") {
                break Some(status);
            }
            if Instant::now() > deadline {
                child.kill().expect("kill");
                child.wait().expect("wait");
                break None;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let stdout = out.join().expect("reader").expect("stdout");
        let stderr = err.join().expect("reader").expect("stderr");
        Ok(Ran {
            status: status.ok_or(format!("still running after {ALLOWED:?}"))?,
            stdout,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    })
}

/// The exit code, if the run ended the way a run is allowed to.
fn ended_well(what: &str, ran: Result<Ran, String>, codes: &[i32]) -> Result<(i32, Ran), String> {
    let ran = ran.map_err(|e| format!("{what}: {e}"))?;
    let said = ran.stderr.chars().take(400).collect::<String>();
    // No code at all is a signal on Unix. On Windows a crash has one, and it
    // is not among `codes`.
    let code = ran.status.code().filter(|c| codes.contains(c));
    let code = code.ok_or_else(|| format!("{what}: {}: {said}", ran.status))?;
    if ran.stderr.contains("panicked") {
        return Err(format!("{what}: exit {code} after a panic: {said}"));
    }
    if code == 1 && ran.stderr.trim().is_empty() {
        return Err(format!("{what}: failed without saying why"));
    }
    Ok((code, ran))
}

fn query(args: &[&str]) -> Result<(i32, Ran), String> {
    let child = aetia(args).spawn().expect("the binary runs");
    ended_well(args[0], finish(child, &[]), &[0, 1, 2, 3])
}

fn text(p: &Path) -> &str {
    p.to_str().expect("utf-8 path")
}

/// What a finished build may leave: nothing if it failed, and if it did not, a
/// snapshot that passes its checksums. The number of edges it holds.
fn built(ran: Result<Ran, String>, out: &Path) -> Result<u64, String> {
    let (code, _) = ended_well("build", ran, &[0, 1])?;
    if code == 1 {
        return match out.exists() {
            true => Err("build: failed and left a snapshot".into()),
            false => Ok(0),
        };
    }
    let (code, ran) = query(&["inspect", text(out), "--verify", "--format", "json"])?;
    if code != 0 {
        return Err(format!("its own snapshot is refused: {}", ran.stderr));
    }
    let report: serde_json::Value = serde_json::from_slice(&ran.stdout).expect("json");
    Ok(report["graph"]["edge_count"].as_u64().expect("a count"))
}

/// One test at a time: each already keeps every core busy, and the time a run
/// is allowed should not depend on the others.
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

fn case_count(default: u64) -> u64 {
    match std::env::var("AETIA_DAMAGED_CASES") {
        Ok(n) => n.parse().expect("AETIA_DAMAGED_CASES is a number"),
        Err(_) => default,
    }
}

/// Run `case` for each number below `count`, in a directory of its own, and
/// fail naming every one that went wrong. `case` returns how much came out,
/// edges or answers, and `floor` percent of the cases must have some: damage
/// that always ends in a refusal tests the first check and nothing after it.
fn every_case(
    name: &str,
    count: u64,
    floor: u64,
    case: impl Fn(&mut Rng, &Path) -> Result<u64, String> + Sync,
) {
    let root = std::env::temp_dir().join(format!("aetia-damaged-{}-{name}", std::process::id()));
    let (next, useful) = (AtomicU64::new(0), AtomicU64::new(0));
    let failures = Mutex::new(Vec::new());
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let n = next.fetch_add(1, Ordering::Relaxed);
                if n >= count {
                    return;
                }
                let dir = root.join(n.to_string());
                std::fs::create_dir_all(&dir).expect("dir");
                match case(&mut Rng(n), &dir) {
                    Ok(came_out) => {
                        useful.fetch_add(u64::from(came_out > 0), Ordering::Relaxed);
                        std::fs::remove_dir_all(&dir).expect("clean up");
                    }
                    Err(e) => failures.lock().unwrap().push(format!("case {n}: {e}")),
                }
            });
        }
    });
    let failures = failures.into_inner().unwrap();
    assert!(
        failures.is_empty(),
        "{} of {count} cases, files kept in {}:\n{}",
        failures.len(),
        root.display(),
        failures[..failures.len().min(10)].join("\n")
    );
    std::fs::remove_dir_all(&root).expect("clean up");
    let useful = useful.into_inner();
    println!("{name}: {count} cases, {useful} not refused or empty");
    assert!(
        useful * 100 >= count * floor,
        "only {useful} of {count} cases gave a graph or an answer, so little was tested"
    );
}

/// An input, and where its records are. The rest is a header, which can be
/// most of the file and which little damage gets past, so most cases are
/// damaged in the records alone.
struct Seed {
    bytes: Vec<u8>,
    records: std::ops::Range<usize>,
}

/// What a length, a count, an offset or a line might be replaced with.
const NASTY: &[&[u8]] = &[
    &[0xff; 4],
    &[0xff; 8],
    &[0; 8],
    &[0x7f, 0xff, 0xff, 0xff],
    // Avro's zigzag varint for i64::MIN and for about a thousand million.
    &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
    &[0x80, 0xa8, 0xd6, 0xb9, 0x07],
    b"9223372036854775807",
    b"18446744073709551616",
    b"-1",
    b"\n",
    b"\r\n",
    b"=",
    b"\"",
    b"\xff\xfe",
    b"type=EOE msg=audit(",
    b"../",
];

fn damage(rng: &mut Rng, seed: &Seed) -> Vec<u8> {
    let mut b = seed.bytes.clone();
    let within = match rng.below(4) {
        0 => 0..b.len(),
        _ => seed.records.clone(),
    };
    // A container's block says how long it is, and one that is not is refused
    // whole. Two cases in three keep the length, to get at the records.
    let kinds = *rng.pick(&[4, 4, 6]);
    for _ in 0..1 + rng.below(4) {
        let at = (within.start + rng.below(within.len())).min(b.len());
        let end = |n: usize| (at + n).min(b.len());
        match rng.below(kinds) {
            0 if at < b.len() => b[at] = rng.next() as u8,
            1 if at < b.len() => b[at] ^= 1 << rng.below(8),
            2 => {
                let new = *rng.pick(NASTY);
                b.splice(at..end(new.len()), new.iter().copied());
            }
            3 => {
                let n = rng.below(40).min(b.len() - at);
                let from = rng.below(b.len() - n);
                b.copy_within(from..from + n, at);
            }
            4 => {
                b.drain(at..end(rng.below(200)));
            }
            _ => {
                let from = rng.below(b.len());
                let copy = b[from..(from + rng.below(300)).min(b.len())].to_vec();
                b.splice(at..at, copy);
            }
        }
    }
    if rng.below(10) == 0 {
        b.truncate(rng.below(b.len()));
    }
    b
}

/// A container file. Its header ends with sixteen random bytes that each block
/// repeats, and so does the file; they are fixed here, for a case to be the
/// same case in every run.
fn container(path: &Path) -> Seed {
    let mut bytes = std::fs::read(path).expect("read");
    let marker = bytes[bytes.len() - 16..].to_vec();
    let mut blocks = Vec::new();
    for at in 0..=bytes.len() - 16 {
        if bytes[at..at + 16] == marker {
            bytes[at..at + 16].copy_from_slice(b"sixteen byte key");
            blocks.push(at + 16);
        }
    }
    let records = blocks[0]..bytes.len();
    Seed { bytes, records }
}

/// Build from `bytes` as a file in `dir`.
fn build(source: &str, bytes: &[u8], dir: &Path) -> Result<u64, String> {
    let (input, out) = (dir.join("input"), dir.join("out.aetia"));
    std::fs::write(&input, bytes).expect("write");
    let args = ["build", "--source", source, text(&input), "-o", text(&out)];
    built(finish(aetia(&args).spawn().expect("runs"), &[]), &out)
}

fn builds(name: &str, source: &str, count: u64, floor: u64, seeds: &[Seed]) {
    let dir = seed_dir(&format!("{name}-sound"));
    for (i, seed) in seeds.iter().enumerate() {
        let edges = build(source, &seed.bytes, &dir).expect("an undamaged seed builds");
        assert!(edges > 0, "seed {i} has no edges to damage");
    }
    std::fs::remove_dir_all(&dir).expect("clean up");
    every_case(name, case_count(count), floor, |rng, dir| {
        let seed = rng.pick(seeds);
        build(source, &damage(rng, seed), dir)
    });
}

fn seed_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aetia-damaged-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

/// Two hosts that each run a process talking to itself over a socket, a pipe
/// and a file, with the messages numbered as CADETS numbers them.
fn cdm20_trace(path: &Path) {
    const HOST: u32 = 0;
    const SUBJECT: u32 = 4;
    const FILE_OBJECT: u32 = 5;
    const IPC_OBJECT: u32 = 6;
    const EVENT: u32 = 12;
    let text = |s: &str| Value::String(s.to_string());
    let mut records = Vec::new();
    for host in [1u8, 2] {
        let id = |n: u8| cdm_uuid(host * 100 + n);
        let mut push = |index, fields| {
            let record = fixtures::cdm20_envelope(index, fields);
            records.push(fixtures::cdm20_on_host(host, record));
        };
        push(
            HOST,
            vec![
                ("uuid", cdm_uuid(host)),
                ("hostName", text(&format!("ta1-cadets-{host}"))),
            ],
        );
        for n in 1..=2 {
            push(
                SUBJECT,
                vec![
                    ("uuid", id(n)),
                    ("type", text("SUBJECT_PROCESS")),
                    ("cid", Value::Long(100 + i64::from(n))),
                    ("cmdLine", text("worker --serve")),
                ],
            );
        }
        push(FILE_OBJECT, vec![("uuid", id(3))]);
        for (n, ty) in [
            (4, "IPC_OBJECT_SOCKET_PATHNAME"),
            (5, "IPC_OBJECT_SOCKET_PATHNAME"),
            (6, "IPC_OBJECT_PIPE_UNNAMED"),
        ] {
            let mut fields = vec![("uuid", id(n)), ("type", text(ty))];
            if n == 6 {
                fields.extend([("uuid1", id(7)), ("uuid2", id(8))]);
            }
            push(IPC_OBJECT, fields);
        }
        for (i, (ty, subject, object)) in [
            ("EVENT_FORK", 1, 2),
            ("EVENT_READ", 1, 3),
            ("EVENT_SENDTO", 1, 4),
            ("EVENT_RECVFROM", 2, 5),
            ("EVENT_WRITE", 2, 6),
            ("EVENT_READ", 1, 6),
            ("EVENT_WRITE", 1, 3),
            ("EVENT_RENAME", 1, 3),
        ]
        .into_iter()
        .cycle()
        .take(32)
        .enumerate()
        {
            let number = [("ret_msgid".to_string(), text(&(i / 8).to_string()))];
            push(
                EVENT,
                vec![
                    ("uuid", id(20 + i as u8)),
                    ("type", text(ty)),
                    ("subject", id(subject)),
                    ("predicateObject", id(object)),
                    ("predicateObjectPath", text("/var/log/app.log")),
                    ("predicateObject2", id(object)),
                    ("predicateObject2Path", text("/var/log/app.log.1")),
                    ("timestampNanos", Value::Long(1_000 + i as i64)),
                    ("properties", Value::Map(number.into())),
                ],
            );
        }
    }
    aetia_cadets::write_ocf(path, &records, &fixtures::cdm20_union_schema()).expect("write");
}

fn cdm_seeds() -> [Seed; 4] {
    let dir = seed_dir("cdm-seeds");
    let own = dir.join("cdm20.bin");
    cdm20_trace(&own);
    let seeds = [
        own,
        fixtures::synthetic_trace(&dir, 200, 1).expect("trace").0,
        fixtures::envelope_trace(&dir).expect("trace"),
        fixtures::pipe_flow_trace(&dir).expect("trace"),
    ]
    .map(|p| container(&p));
    std::fs::remove_dir_all(&dir).expect("clean up");
    seeds
}

#[test]
fn a_damaged_cdm_trace_is_read_or_refused() {
    let _turn = turn();
    let seeds = cdm_seeds();
    // A trace written from an unordered map would not be the same bytes twice,
    // and the number of a failing case would then name nothing.
    let again = cdm_seeds();
    assert!(seeds.iter().zip(&again).all(|(a, b)| a.bytes == b.bytes));
    builds("cdm", "cadets", 200, 25, &seeds);
}

fn sysmon_log(path: &Path) {
    let guid = |n: u8| Field::Guid([n; 16]);
    let machines = [Some("PC1"), Some("pc1"), Some("BÜRO.corp.example"), None];
    let records: Vec<Record> = (0..36u8)
        .map(|i| {
            // The sixth process has the GUID Windows gives when it has none.
            let mut data = vec![
                ("UtcTime", Field::Text("2026-01-01 00:00:00.000")),
                ("ProcessGuid", guid((i + 1) % 6)),
                ("ProcessId", Field::U32(4000 + u32::from(i % 6))),
                ("Image", Field::Text("C:\\Windows\\System32\\cmd.exe")),
            ];
            let event_id = [1, 3, 11][usize::from(i % 3)];
            data.extend(match event_id {
                1 => vec![
                    ("CommandLine", Field::Text("cmd.exe /c \"echo é\"")),
                    ("User", Field::Text("CORP\\alice")),
                    ("ParentProcessGuid", guid(i % 6)),
                    ("ParentProcessId", Field::U32(900)),
                    ("ParentImage", Field::Text("C:\\Windows\\explorer.exe")),
                ],
                3 => vec![
                    ("Initiated", Field::Bool(i % 2 == 0)),
                    ("SourceIp", Field::Text("10.0.0.7")),
                    ("SourcePort", Field::U16(50_000)),
                    ("DestinationIp", Field::Text("10.0.0.9")),
                    ("DestinationPort", Field::U16(443)),
                ],
                _ => vec![("TargetFilename", Field::Text("C:\\Users\\alice\\x.exe"))],
            });
            Record {
                program: Some(SYSMON),
                event_id,
                system_time: 1_767_225_600 + u64::from(i),
                computer: machines[usize::from(i % 4)],
                data,
            }
        })
        .collect();
    write_evtx(path, &records).expect("write");
}

#[test]
fn a_damaged_sysmon_log_is_read_or_refused() {
    let _turn = turn();
    let dir = seed_dir("sysmon-seeds");
    let path = dir.join("log.evtx");
    sysmon_log(&path);
    let bytes = std::fs::read(&path).expect("read");
    std::fs::remove_dir_all(&dir).expect("clean up");
    // A chunk is 64 KiB however little of it is used.
    let used = bytes.iter().rposition(|&b| b != 0).expect("records") + 1;
    let records = 4096..used;
    builds("sysmon", "sysmon", 200, 50, &[Seed { bytes, records }]);
}

/// Every record type the adapter reads, plain and enriched.
fn auditd_seeds() -> Vec<Seed> {
    let dir = seed_dir("auditd-seeds");
    let seeds = [
        fixtures::auditd_clean_trace(&dir),
        fixtures::auditd_clean_enriched_trace(&dir),
        fixtures::auditd_shared_socket_trace(&dir),
        fixtures::auditd_pid_reuse_trace(&dir),
        fixtures::auditd_inode_reuse_trace(&dir),
        fixtures::auditd_deletion_trace(&dir),
        fixtures::auditd_false_dependency_trace(&dir),
        fixtures::auditd_open_directories_trace(&dir),
        fixtures::auditd_open_directories_trace(&dir)
            .and_then(|p| fixtures::auditd_on_machines(&p, &["web1", "web2"])),
        fixtures::auditd_clean_trace(&dir)
            .and_then(|p| fixtures::auditd_on_machines(&p, &["web1", "web2"])),
    ]
    .map(|p| {
        let bytes = std::fs::read(p.expect("trace")).expect("read");
        let records = 0..bytes.len();
        Seed { bytes, records }
    });
    std::fs::remove_dir_all(&dir).expect("clean up");
    seeds.into()
}

#[test]
fn a_damaged_auditd_log_is_read_or_refused() {
    let _turn = turn();
    builds("auditd", "auditd", 200, 35, &auditd_seeds());
}

#[test]
fn a_damaged_auditd_stream_is_read_or_refused() {
    let _turn = turn();
    let seeds = auditd_seeds();
    every_case("stream", case_count(150), 50, |rng, dir| {
        let out = dir.join("out.aetia");
        let seed = rng.pick(&seeds);
        let bytes = damage(rng, seed);
        std::fs::write(dir.join("input"), &bytes).expect("write");
        let mut c = aetia(&["build", "--source", "auditd", "-", "-o", text(&out)]);
        let child = c.stdin(Stdio::piped()).spawn().expect("runs");
        built(finish(child, &bytes), &out)
    });
}

/// A followed log changes under the reader, and not only by growing.
#[test]
fn a_log_damaged_while_it_is_followed_is_read_or_refused() {
    let _turn = turn();
    let seeds = auditd_seeds();
    let count = case_count(400) / 10;
    every_case("follow", count, 50, |rng, dir| {
        let (log, out) = (dir.join("input"), dir.join("out.aetia"));
        let seed = rng.pick(&seeds);
        let bytes = damage(rng, seed);
        std::fs::write(dir.join("whole"), &bytes).expect("write");
        let (first, rest) = bytes.split_at(rng.below(bytes.len()));
        std::fs::write(&log, first).expect("write");
        let args = ["build", "--source", "auditd", "--follow", "--follow-idle"];
        let child = aetia(&args)
            .args(["100", text(&log), "-o", text(&out)])
            .spawn()
            .expect("runs");
        std::thread::sleep(Duration::from_millis(rng.below(60) as u64));
        match rng.below(6) {
            0 => std::fs::write(&log, rest).expect("truncate and refill"),
            1 => {
                std::fs::rename(&log, dir.join("input.1")).expect("rename");
                std::fs::write(&log, rest).expect("recreate");
            }
            2 => std::fs::remove_file(&log).expect("remove"),
            _ => {
                let mut f = std::fs::OpenOptions::new().append(true).open(&log);
                let f = f.as_mut().expect("open");
                for part in rest.chunks(1 + rng.below(rest.len())) {
                    f.write_all(part).expect("append");
                }
            }
        }
        built(finish(child, &[]), &out)
    });
}

/// Several bytes at once, where `corrupt_snapshot.rs` flips each byte alone,
/// and with the length changed. An answer that says it was verified is the
/// answer the undamaged snapshot gives.
#[test]
fn a_damaged_snapshot_is_answered_from_or_refused() {
    let _turn = turn();
    let dir = seed_dir("snapshot-seeds");
    let (log, own) = (dir.join("log.evtx"), dir.join("own.aetia"));
    sysmon_log(&log);
    let args = ["build", "--source", "sysmon", text(&log), "-o", text(&own)];
    let edges = built(finish(aetia(&args).spawn().expect("runs"), &[]), &own);
    assert!(edges.expect("builds") > 0);
    let [hosts, renamed] = ["two-hosts", "renamed"].map(common::snapshot);
    let seeds = [own, hosts, renamed].map(|p| std::fs::read(p).expect("read"));
    std::fs::remove_dir_all(&dir).expect("clean up");

    every_case("snapshot", case_count(150), 20, |rng, dir| {
        let seed = rng.pick(&seeds);
        let mut b = seed.clone();
        let within = *rng.pick(&[b.len(), b.len().min(4096)]);
        for _ in 0..*rng.pick(&[1, 1, 2, 8]) {
            let at = rng.below(within);
            let new = match rng.below(3) {
                0 => vec![rng.next() as u8],
                1 => vec![b[at] ^ (1 << rng.below(8))],
                _ => rng.pick(&[[0xff; 4], [0; 4]]).to_vec(),
            };
            let end = (at + new.len()).min(b.len());
            b[at..end].copy_from_slice(&new[..end - at]);
        }
        if rng.below(10) == 0 {
            b.truncate(rng.below(b.len()));
        }
        let (sound, damaged) = (dir.join("sound.aetia"), dir.join("damaged.aetia"));
        std::fs::write(&sound, seed).expect("write");
        std::fs::write(&damaged, &b).expect("write");

        let node = format!("node:{}", rng.below(12));
        let format = *rng.pick(&["text", "json", "dot", "graphml"]);
        let command = *rng.pick(&["why", "impact"]);
        query(&["inspect", text(&damaged), "--format", "json"])?;
        let (unverified, _) = query(&[command, text(&damaged), &node, "--format", format])?;
        query(&["why", text(&damaged), &node, "--host", "PC1"])?;
        query(&["path", text(&damaged), &node, "node:0", "--after", "0"])?;
        let verified = |p| query(&[command, text(p), &node, "--format", format, "--verify"]);
        let (code, answer) = verified(&damaged)?;
        if code != 1 {
            let (sound_code, sound) = verified(&sound)?;
            if (code, answer.stdout) != (sound_code, sound.stdout) {
                return Err(format!("a verified {command} of {node} answered wrongly"));
            }
        }
        Ok(u64::from(unverified == 0))
    });
}
