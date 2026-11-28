// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show info desc` / `show stat desc` and the "last format word wins" rule (HAProxy 3.5-dev11).
//!
//! `desc` appends `:"<description>"` after the value of each line of `show info` (plain and
//! typed) and of every line of `show stat typed`. The CSV and JSON printers never read the
//! flag: `show stat desc` is the same CSV as `show stat`, and `show stat json desc` the same
//! JSON as `show stat json`. With several format words the last one wins (`show info json
//! typed` is typed, `show info typed json` and `show stat json typed` keep their formats
//! accordingly). `float` stays refused.
//!
//! The expected lines were measured on the oracle with the configuration of the task table
//! (frontend `f` -> backend `be` -> `s1 127.0.0.1:1`); the volatile values are masked as
//! `V`, and the field positions, names, tags, types and descriptions are the contract. Set
//! `T281_ORACLE=/path/to/haproxy` to run against `HAProxy`: it passes.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::Duration;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The CLI answers to `cmds` of a proxy with a frontend `f`, a backend `be` and a server
/// `s1 127.0.0.1:1`, the configuration of the task table.
fn answers(cmds: &[&str]) -> Vec<String> {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let id = format!("{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let sock = format!("/tmp/alcyon-showdesc-{id}.sock");
    let cfg = std::env::temp_dir().join(format!("alcyon-showdesc-{id}.cfg"));
    let fe = common::reserve_addr();
    std::fs::write(
        &cfg,
        format!(
            "global\n  stats socket {sock} level admin\ndefaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n\
             frontend f\n  bind {fe}\n  default_backend be\nbackend be\n  server s1 127.0.0.1:1\n"
        ),
    )
    .expect("write cfg");
    let mut child = common::Alcyon(Command::new(bin()).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn"));
    assert!(common::wait_listening(fe), "proxy never listened");
    let mut res = Vec::new();
    for cmd in cmds {
        let mut c = UnixStream::connect(&sock).expect("connect cli");
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        res.push(String::from_utf8_lossy(&out).into_owned());
    }
    common::stop(&mut child);
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&cfg);
    res
}

/// `head:TAGS:type:value` -> `head:TAGS:type:V`, keeping a trailing `:"desc"` if present.
fn mask_typed(l: &str) -> String {
    let (head, rest) = l.split_once(':').unwrap_or((l, ""));
    let (tags, rest) = rest.split_once(':').unwrap_or(("", rest));
    let (ty, rest) = rest.split_once(':').unwrap_or(("", rest));
    match rest.rfind(":\"") {
        Some(i) => format!("{head}:{tags}:{ty}:V{}", &rest[i..]),
        None => format!("{head}:{tags}:{ty}:V"),
    }
}

/// `Name: value` -> `Name: V`, keeping a trailing `:"desc"` if present.
fn mask_plain(l: &str) -> String {
    match l.find(": ") {
        Some(i) => {
            let (k, rest) = (l[..i].to_string(), &l[i + 2..]);
            match rest.rfind(":\"") {
                Some(j) => format!("{k}: V{}", &rest[j..]),
                None => format!("{k}: V"),
            }
        }
        None => l.to_string(),
    }
}

fn masked(s: &str, mask: fn(&str) -> String) -> Vec<String> {
    s.trim_end_matches('\n')
        .split('\n')
        .map(mask)
        .filter(|l| !l.is_empty() && !l.starts_with(">>> "))
        .collect()
}

fn assert_masked(out: &str, expected: &[&str], mask: fn(&str) -> String, what: &str) {
    let got = masked(out, mask);
    assert_eq!(got.len(), expected.len(), "{what}: {} lines, expected {}", got.len(), expected.len());
    for (i, (g, e)) in got.iter().zip(expected.iter()).enumerate() {
        if g != e {
            panic!("{what}: line {i}\n got: {g}\nwant: {e}");
        }
    }
}

/// `HAProxy`'s `show info` has a `FipsMode` field Alcyon does not print; the expectations
/// leave it out, so against the oracle the line is dropped before comparing.
fn lines_without_fipsmode(s: &str) -> String {
    if std::env::var("T281_ORACLE").is_err() {
        return s.to_string();
    }
    s.lines().filter(|l| !l.contains("FipsMode")).collect::<Vec<_>>().join("\n")
}

/// The JSON twin: the `FipsMode` array element is dropped against the oracle.
fn json_without_fipsmode(s: &str) -> String {
    if std::env::var("T281_ORACLE").is_err() {
        return s.to_string();
    }
    let Some(i) = s.find("\"name\":\"FipsMode\"") else {
        return s.to_string();
    };
    let start = s[..i].rfind("{\"field\":").expect("the FipsMode element");
    let bytes = s.as_bytes();
    let (mut depth, mut end) = (0, start);
    while end < bytes.len() {
        match bytes[end] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        end += 1;
    }
    let mut out = s[..start].to_string();
    if out.ends_with(',') {
        out.pop();
    }
    out.push_str(&s[end + 1..]);
    out
}

/// Every scalar `"value":<x>` (not the `"value":{"type"...` object) becomes `"value":V`.
fn strip_json(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("\"value\":") {
        let (head, tail) = rest.split_at(i + 8);
        out.push_str(head);
        if tail.starts_with('{') {
            rest = tail;
            continue;
        }
        let end = if tail.starts_with('"') {
            tail[1..].find('"').map_or(tail.len(), |j| j + 2)
        } else {
            tail.find('}').unwrap_or(tail.len())
        };
        out.push('V');
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// A `show stat` answer without `desc`: the header and three rows, no descriptions.
fn csv_data_cols(out: &str) -> Vec<(String, String, String)> {
    let mut rows = Vec::new();
    for l in out.lines() {
        if l.is_empty() || l.starts_with('#') || l.starts_with(">>> ") {
            continue;
        }
        assert!(!l.contains(":\""), "a CSV row must not carry a description: {l}");
        let c: Vec<&str> = l.split(',').collect();
        rows.push((c[0].to_string(), c[1].to_string(), c[32].to_string()));
    }
    rows
}

#[test]
fn show_info_desc_appends_the_description_of_each_field() {
    let out = answers(&["show info desc"]);
    assert_masked(&lines_without_fipsmode(&out[0]), EXP_INFO_DESC_PLAIN, mask_plain, "show info desc");
}

#[test]
fn show_info_typed_desc_and_the_word_orders() {
    let out = answers(&["show info typed desc", "show info desc typed", "show info json typed", "show info typed json"]);
    let typed = lines_without_fipsmode(&out[0]);
    let typed2 = lines_without_fipsmode(&out[1]);
    assert_masked(&typed, EXP_INFO_TYPED_DESC, mask_typed, "show info typed desc");
    assert_eq!(masked(&typed, mask_typed), masked(&typed2, mask_typed), "show info desc typed must equal show info typed desc");
    // The last format word wins: `json typed` is typed, without descriptions.
    assert_masked(&lines_without_fipsmode(&out[2]), EXP_INFO_TYPED, mask_typed, "show info json typed (last format word wins)");
    // and `typed json` is JSON. Trailing newlines are trimmed: Alcyon ends every CLI
    // answer with an empty line, the oracle does not (see cli_show_typed_json.rs).
    assert_eq!(
        json_without_fipsmode(&strip_json(&out[3])).trim_end_matches('\n'),
        json_without_fipsmode(EXP_INFO_JSON).trim_end_matches('\n'),
        "show info typed json (last format word wins)",
    );
}

#[test]
fn show_stat_typed_desc_prints_descriptions_on_every_row() {
    let out = answers(&["show stat typed desc"]);
    assert_masked(&out[0], EXP_STAT_TYPED_DESC, mask_typed, "show stat typed desc");
}

#[test]
fn show_stat_desc_and_json_ignore_desc_and_the_last_format_word_wins() {
    let a = answers(&["show stat", "show stat desc", "show stat json", "show stat json desc", "show stat json typed"]);
    let header = a[0].lines().find(|l| !l.starts_with(">>> ")).expect("header");
    assert_eq!(header, EXP_STAT_HEADER, "show stat header");
    // `desc` does not change the CSV.
    assert_eq!(a[0].lines().filter(|l| !l.is_empty()).count(), 4, "show stat: header + 3 rows");
    assert_eq!(csv_data_cols(&a[0]), csv_data_cols(&a[1]), "show stat desc must be the same CSV as show stat");
    // and not the JSON either. Trailing newlines are trimmed on both sides: Alcyon ends
    // every CLI answer with an empty line, the oracle does not.
    let sj = strip_json(&a[2]).trim_end_matches('\n').to_string();
    assert_eq!(sj, EXP_STAT_JSON.trim_end_matches('\n'), "show stat json");
    assert_eq!(strip_json(&a[3]).trim_end_matches('\n'), sj, "show stat json desc must be the same JSON as show stat json");
    // The last format word wins: `json typed` is typed, without descriptions.
    assert_masked(&a[4], EXP_STAT_TYPED, mask_typed, "show stat json typed (last format word wins)");
}

#[test]
fn float_stays_refused_and_desc_never_reaches_the_filters() {
    let a = answers(&["show info float", "show stat float", "show stat typed desc desc typed"]);
    if std::env::var("T281_ORACLE").is_err() {
        // The oracle accepts `float` (it prints float values); Alcyon does not implement it
        // and refuses the word for `show info`. For `show stat`, `float` is not a known word
        // either: the base behaviour is that it is taken as the filter, so the table is not
        // printed (the oracle instead skips unknown words and dumps the whole table).
        assert!(a[0].contains("not supported by Alcyon"), "show info float: {}", a[0].trim());
        assert!(!a[1].starts_with(EXP_STAT_HEADER), "show stat float must not print the CSV table: {}", a[1].trim());
    }
    // Extra words are filters: `desc` is not a proxy name. The oracle answers the same.
    assert!(a[2].contains("No such proxy"), "show stat typed desc desc typed: {}", a[2].trim());
}

const EXP_INFO_DESC_PLAIN: &[&str] = &[
    "Name: V:\"Product name\"",
    "Version: V:\"Product version\"",
    "Release_date: V:\"Date of latest source code update\"",
    "Nbthread: V:\"Number of started threads (global.nbthread)\"",
    "Nbproc: V:\"Number of started worker processes (historical, always 1)\"",
    "Process_num: V:\"Relative worker process number (1)\"",
    "Pid: V:\"This worker process identifier for the system\"",
    "Uptime: V:\"How long ago this worker process was started (days+hours+minutes+seconds)\"",
    "Uptime_sec: V:\"How long ago this worker process was started (seconds)\"",
    "Memmax_MB: V:\"Worker process's hard limit on memory usage in MB (-m on command line)\"",
    "PoolAlloc_MB: V:\"Amount of memory allocated in pools (in MB)\"",
    "PoolUsed_MB: V:\"Amount of pool memory currently used (in MB)\"",
    "PoolFailed: V:\"Number of failed pool allocations since this worker was started\"",
    "Ulimit-n: V:\"Hard limit on the number of per-process file descriptors\"",
    "Maxsock: V:\"Hard limit on the number of per-process sockets\"",
    "Maxconn: V:\"Hard limit on the number of per-process connections (configured or imposed by Ulimit-n)\"",
    "Hard_maxconn: V:\"Hard limit on the number of per-process connections (imposed by Memmax_MB or Ulimit-n)\"",
    "CurrConns: V:\"Current number of connections on this worker process\"",
    "CumConns: V:\"Total number of connections on this worker process since started\"",
    "CumReq: V:\"Total number of requests on this worker process since started\"",
    "MaxSslConns: V:\"Hard limit on the number of per-process SSL endpoints (front+back), 0=unlimited\"",
    "CurrSslConns: V:\"Current number of SSL endpoints on this worker process (front+back)\"",
    "CumSslConns: V:\"Total number of SSL endpoints on this worker process since started (front+back)\"",
    "Maxpipes: V:\"Hard limit on the number of pipes for splicing, 0=unlimited\"",
    "PipesUsed: V:\"Current number of pipes in use in this worker process\"",
    "PipesFree: V:\"Current number of allocated and available pipes in this worker process\"",
    "ConnRate: V:\"Number of front connections created on this worker process over the last second\"",
    "ConnRateLimit: V:\"Hard limit for ConnRate (global.maxconnrate)\"",
    "MaxConnRate: V:\"Highest ConnRate reached on this worker process since started (in connections per second)\"",
    "SessRate: V:\"Number of sessions created on this worker process over the last second\"",
    "SessRateLimit: V:\"Hard limit for SessRate (global.maxsessrate)\"",
    "MaxSessRate: V:\"Highest SessRate reached on this worker process since started (in sessions per second)\"",
    "SslRate: V:\"Number of SSL connections created on this worker process over the last second\"",
    "SslRateLimit: V:\"Hard limit for SslRate (global.maxsslrate)\"",
    "MaxSslRate: V:\"Highest SslRate reached on this worker process since started (in connections per second)\"",
    "SslFrontendKeyRate: V:\"Number of SSL keys created on frontends in this worker process over the last second\"",
    "SslFrontendMaxKeyRate: V:\"Highest SslFrontendKeyRate reached on this worker process since started (in SSL keys per second)\"",
    "SslFrontendSessionReuse_pct: V:\"Percent of frontend SSL connections which did not require a new key\"",
    "SslBackendKeyRate: V:\"Number of SSL keys created on backends in this worker process over the last second\"",
    "SslBackendMaxKeyRate: V:\"Highest SslBackendKeyRate reached on this worker process since started (in SSL keys per second)\"",
    "SslCacheLookups: V:\"Total number of SSL session ID lookups in the SSL session cache on this worker since started\"",
    "SslCacheMisses: V:\"Total number of SSL session ID lookups that didn't find a session in the SSL session cache on this worker since started\"",
    "CompressBpsIn: V:\"Number of bytes submitted to the HTTP compressor in this worker process over the last second\"",
    "CompressBpsOut: V:\"Number of bytes emitted by the HTTP compressor in this worker process over the last second\"",
    "CompressBpsRateLim: V:\"Limit of CompressBpsOut beyond which HTTP compression is automatically disabled\"",
    "ZlibMemUsage: V:\"Amount of memory currently used by HTTP compression on the current worker process (in bytes)\"",
    "MaxZlibMemUsage: V:\"Limit on the amount of memory used by HTTP compression above which it is automatically disabled (in bytes, see global.maxzlibmem)\"",
    "Tasks: V:\"Total number of tasks in the current worker process (active + sleeping)\"",
    "Run_queue: V:\"Total number of active tasks+tasklets in the current worker process\"",
    "Idle_pct: V:\"Percentage of last second spent waiting in the current worker thread\"",
    "node: V:\"Node name (global.node)\"",
    "Stopping: V:\"1 if the worker process is currently stopping, otherwise zero\"",
    "Jobs: V:\"Current number of active jobs on the current worker process (frontend connections, master connections, listeners)\"",
    "Unstoppable Jobs: V:\"Current number of unstoppable jobs on the current worker process (master connections)\"",
    "Listeners: V:\"Current number of active listeners on the current worker process\"",
    "ActivePeers: V:\"Current number of verified active peers connections on the current worker process\"",
    "ConnectedPeers: V:\"Current number of peers having passed the connection step on the current worker process\"",
    "DroppedLogs: V:\"Total number of dropped logs for current worker process since started\"",
    "BusyPolling: V:\"1 if busy-polling is currently in use on the worker process, otherwise zero (config.busy-polling)\"",
    "FailedResolutions: V:\"Total number of failed DNS resolutions in current worker process since started\"",
    "TotalBytesOut: V:\"Total number of bytes emitted by current worker process since started\"",
    "TotalSplicedBytesOut: V:\"Total number of bytes emitted by current worker process through a kernel pipe since started\"",
    "BytesOutRate: V:\"Number of bytes emitted by current worker process over the last second\"",
    "DebugCommandsIssued: V:\"Number of debug commands issued on this process (anything > 0 is unsafe)\"",
    "CumRecvLogs: V:\"Total number of log messages received by log-forwarding listeners on this worker process since started\"",
    "Build info: V:\"Build info\"",
    "Memmax_bytes: V:\"Worker process's hard limit on memory usage in bytes (-m on command line)\"",
    "PoolAlloc_bytes: V:\"Amount of memory allocated in pools (in bytes)\"",
    "PoolUsed_bytes: V:\"Amount of pool memory currently used (in bytes)\"",
    "Start_time_sec: V:\"Start time in seconds\"",
    "Tainted: V:\"Experimental features used\"",
    "TotalWarnings: V:\"Total warnings issued\"",
    "MaxconnReached: V:\"Number of times an accepted connection resulted in Maxconn being reached\"",
    "BootTime_ms: V:\"How long ago it took to parse and process the config before being ready (milliseconds)\"",
    "Niced_tasks: V:\"Total number of active tasks+tasklets in the current worker process (Run_queue) that are niced\"",
    "CurrStreams: V:\"Current number of streams on this worker process\"",
    "CumStreams: V:\"Total number of streams created on this worker process since started\"",
    "BlockedTrafficWarnings: V:\"Total number of warnings issued about traffic being blocked by too slow a task\"",
    "PatternsAdded: V:\"Total number of patterns added (acl/map entries)\"",
    "PatternsFreed: V:\"Total number of patterns freed (acl/map entries)\"",
    "NbThreadGroups: V:\"Number of started thread groups (global.thread-groups)\"",
    "Worker_id: V:\"Unique identifier of this worker process, renewed on each reload unless set with global 'worker-id'\""
];

const EXP_INFO_TYPED_DESC: &[&str] = &[
    "0.Name.1:POSV:str:V:\"Product name\"",
    "1.Version.1:POSV:str:V:\"Product version\"",
    "2.Release_date.1:POSV:str:V:\"Date of latest source code update\"",
    "3.Nbthread.1:CGSV:u32:V:\"Number of started threads (global.nbthread)\"",
    "4.Nbproc.1:CGSV:u32:V:\"Number of started worker processes (historical, always 1)\"",
    "5.Process_num.1:KGPV:u32:V:\"Relative worker process number (1)\"",
    "6.Pid.1:SGPV:u32:V:\"This worker process identifier for the system\"",
    "7.Uptime.1:MDPV:str:V:\"How long ago this worker process was started (days+hours+minutes+seconds)\"",
    "8.Uptime_sec.1:MDPV:u32:V:\"How long ago this worker process was started (seconds)\"",
    "9.Memmax_MB.1:CLPV:u32:V:\"Worker process's hard limit on memory usage in MB (-m on command line)\"",
    "10.PoolAlloc_MB.1:MGPV:u32:V:\"Amount of memory allocated in pools (in MB)\"",
    "11.PoolUsed_MB.1:MGPV:u32:V:\"Amount of pool memory currently used (in MB)\"",
    "12.PoolFailed.1:MCPV:u32:V:\"Number of failed pool allocations since this worker was started\"",
    "13.Ulimit-n.1:CLPV:u32:V:\"Hard limit on the number of per-process file descriptors\"",
    "14.Maxsock.1:CLPV:u32:V:\"Hard limit on the number of per-process sockets\"",
    "15.Maxconn.1:CLPV:u32:V:\"Hard limit on the number of per-process connections (configured or imposed by Ulimit-n)\"",
    "16.Hard_maxconn.1:CLPV:u32:V:\"Hard limit on the number of per-process connections (imposed by Memmax_MB or Ulimit-n)\"",
    "17.CurrConns.1:MGPV:u32:V:\"Current number of connections on this worker process\"",
    "18.CumConns.1:MCPV:u32:V:\"Total number of connections on this worker process since started\"",
    "19.CumReq.1:MCPV:u32:V:\"Total number of requests on this worker process since started\"",
    "20.MaxSslConns.1:MMPV:u32:V:\"Hard limit on the number of per-process SSL endpoints (front+back), 0=unlimited\"",
    "21.CurrSslConns.1:MGPV:u32:V:\"Current number of SSL endpoints on this worker process (front+back)\"",
    "22.CumSslConns.1:MCPV:u32:V:\"Total number of SSL endpoints on this worker process since started (front+back)\"",
    "23.Maxpipes.1:CLPV:u32:V:\"Hard limit on the number of pipes for splicing, 0=unlimited\"",
    "24.PipesUsed.1:MGPV:u32:V:\"Current number of pipes in use in this worker process\"",
    "25.PipesFree.1:MGPV:u32:V:\"Current number of allocated and available pipes in this worker process\"",
    "26.ConnRate.1:MRPV:u32:V:\"Number of front connections created on this worker process over the last second\"",
    "27.ConnRateLimit.1:CLPV:u32:V:\"Hard limit for ConnRate (global.maxconnrate)\"",
    "28.MaxConnRate.1:MMPV:u32:V:\"Highest ConnRate reached on this worker process since started (in connections per second)\"",
    "29.SessRate.1:MRPV:u32:V:\"Number of sessions created on this worker process over the last second\"",
    "30.SessRateLimit.1:CLPV:u32:V:\"Hard limit for SessRate (global.maxsessrate)\"",
    "31.MaxSessRate.1:MRPV:u32:V:\"Highest SessRate reached on this worker process since started (in sessions per second)\"",
    "32.SslRate.1:MRPV:u32:V:\"Number of SSL connections created on this worker process over the last second\"",
    "33.SslRateLimit.1:CLPV:u32:V:\"Hard limit for SslRate (global.maxsslrate)\"",
    "34.MaxSslRate.1:MMPV:u32:V:\"Highest SslRate reached on this worker process since started (in connections per second)\"",
    "35.SslFrontendKeyRate.1:MGPV:u32:V:\"Number of SSL keys created on frontends in this worker process over the last second\"",
    "36.SslFrontendMaxKeyRate.1:MMPV:u32:V:\"Highest SslFrontendKeyRate reached on this worker process since started (in SSL keys per second)\"",
    "37.SslFrontendSessionReuse_pct.1:MGPV:u32:V:\"Percent of frontend SSL connections which did not require a new key\"",
    "38.SslBackendKeyRate.1:MRPV:u32:V:\"Number of SSL keys created on backends in this worker process over the last second\"",
    "39.SslBackendMaxKeyRate.1:MMPV:u32:V:\"Highest SslBackendKeyRate reached on this worker process since started (in SSL keys per second)\"",
    "40.SslCacheLookups.1:MCPV:u32:V:\"Total number of SSL session ID lookups in the SSL session cache on this worker since started\"",
    "41.SslCacheMisses.1:MCPV:u32:V:\"Total number of SSL session ID lookups that didn't find a session in the SSL session cache on this worker since started\"",
    "42.CompressBpsIn.1:MRPV:u32:V:\"Number of bytes submitted to the HTTP compressor in this worker process over the last second\"",
    "43.CompressBpsOut.1:MRPV:u32:V:\"Number of bytes emitted by the HTTP compressor in this worker process over the last second\"",
    "44.CompressBpsRateLim.1:CLPV:u32:V:\"Limit of CompressBpsOut beyond which HTTP compression is automatically disabled\"",
    "45.ZlibMemUsage.1:MGPV:u32:V:\"Amount of memory currently used by HTTP compression on the current worker process (in bytes)\"",
    "46.MaxZlibMemUsage.1:CLPV:u32:V:\"Limit on the amount of memory used by HTTP compression above which it is automatically disabled (in bytes, see global.maxzlibmem)\"",
    "47.Tasks.1:MGPV:u32:V:\"Total number of tasks in the current worker process (active + sleeping)\"",
    "48.Run_queue.1:MGPV:u32:V:\"Total number of active tasks+tasklets in the current worker process\"",
    "49.Idle_pct.1:MaPV:u32:V:\"Percentage of last second spent waiting in the current worker thread\"",
    "50.node.1:COSV:str:V:\"Node name (global.node)\"",
    "52.Stopping.1:MGPV:u32:V:\"1 if the worker process is currently stopping, otherwise zero\"",
    "53.Jobs.1:MGPV:u32:V:\"Current number of active jobs on the current worker process (frontend connections, master connections, listeners)\"",
    "54.Unstoppable Jobs.1:MGPV:u32:V:\"Current number of unstoppable jobs on the current worker process (master connections)\"",
    "55.Listeners.1:MGPV:u32:V:\"Current number of active listeners on the current worker process\"",
    "56.ActivePeers.1:MGPV:u32:V:\"Current number of verified active peers connections on the current worker process\"",
    "57.ConnectedPeers.1:MGPV:u32:V:\"Current number of peers having passed the connection step on the current worker process\"",
    "58.DroppedLogs.1:MGPV:u32:V:\"Total number of dropped logs for current worker process since started\"",
    "59.BusyPolling.1:MGPV:u32:V:\"1 if busy-polling is currently in use on the worker process, otherwise zero (config.busy-polling)\"",
    "60.FailedResolutions.1:MGPV:u32:V:\"Total number of failed DNS resolutions in current worker process since started\"",
    "61.TotalBytesOut.1:MGPV:u64:V:\"Total number of bytes emitted by current worker process since started\"",
    "62.TotalSplicedBytesOut.1:MGPV:u64:V:\"Total number of bytes emitted by current worker process through a kernel pipe since started\"",
    "63.BytesOutRate.1:MRPV:u64:V:\"Number of bytes emitted by current worker process over the last second\"",
    "64.DebugCommandsIssued.1:MGPV:u32:V:\"Number of debug commands issued on this process (anything > 0 is unsafe)\"",
    "65.CumRecvLogs.1:MCPV:u32:V:\"Total number of log messages received by log-forwarding listeners on this worker process since started\"",
    "66.Build info.1:POSV:str:V:\"Build info\"",
    "67.Memmax_bytes.1:CLPV:u32:V:\"Worker process's hard limit on memory usage in bytes (-m on command line)\"",
    "68.PoolAlloc_bytes.1:MGPV:u64:V:\"Amount of memory allocated in pools (in bytes)\"",
    "69.PoolUsed_bytes.1:MGPV:u64:V:\"Amount of pool memory currently used (in bytes)\"",
    "70.Start_time_sec.1:MDPV:u32:V:\"Start time in seconds\"",
    "71.Tainted.1:SGPV:str:V:\"Experimental features used\"",
    "72.TotalWarnings.1:MCPV:u32:V:\"Total warnings issued\"",
    "73.MaxconnReached.1:MCPV:u32:V:\"Number of times an accepted connection resulted in Maxconn being reached\"",
    "74.BootTime_ms.1:MDPV:u32:V:\"How long ago it took to parse and process the config before being ready (milliseconds)\"",
    "75.Niced_tasks.1:MGPV:u32:V:\"Total number of active tasks+tasklets in the current worker process (Run_queue) that are niced\"",
    "76.CurrStreams.1:MGPV:u64:V:\"Current number of streams on this worker process\"",
    "77.CumStreams.1:MGPV:u64:V:\"Total number of streams created on this worker process since started\"",
    "78.BlockedTrafficWarnings.1:MGPV:u32:V:\"Total number of warnings issued about traffic being blocked by too slow a task\"",
    "79.PatternsAdded.1:MGPV:u64:V:\"Total number of patterns added (acl/map entries)\"",
    "80.PatternsFreed.1:MGPV:u64:V:\"Total number of patterns freed (acl/map entries)\"",
    "81.NbThreadGroups.1:CGSV:u32:V:\"Number of started thread groups (global.thread-groups)\"",
    "83.Worker_id.1:COSV:str:V:\"Unique identifier of this worker process, renewed on each reload unless set with global 'worker-id'\""
];

const EXP_INFO_TYPED: &[&str] = &[
    "0.Name.1:POSV:str:V",
    "1.Version.1:POSV:str:V",
    "2.Release_date.1:POSV:str:V",
    "3.Nbthread.1:CGSV:u32:V",
    "4.Nbproc.1:CGSV:u32:V",
    "5.Process_num.1:KGPV:u32:V",
    "6.Pid.1:SGPV:u32:V",
    "7.Uptime.1:MDPV:str:V",
    "8.Uptime_sec.1:MDPV:u32:V",
    "9.Memmax_MB.1:CLPV:u32:V",
    "10.PoolAlloc_MB.1:MGPV:u32:V",
    "11.PoolUsed_MB.1:MGPV:u32:V",
    "12.PoolFailed.1:MCPV:u32:V",
    "13.Ulimit-n.1:CLPV:u32:V",
    "14.Maxsock.1:CLPV:u32:V",
    "15.Maxconn.1:CLPV:u32:V",
    "16.Hard_maxconn.1:CLPV:u32:V",
    "17.CurrConns.1:MGPV:u32:V",
    "18.CumConns.1:MCPV:u32:V",
    "19.CumReq.1:MCPV:u32:V",
    "20.MaxSslConns.1:MMPV:u32:V",
    "21.CurrSslConns.1:MGPV:u32:V",
    "22.CumSslConns.1:MCPV:u32:V",
    "23.Maxpipes.1:CLPV:u32:V",
    "24.PipesUsed.1:MGPV:u32:V",
    "25.PipesFree.1:MGPV:u32:V",
    "26.ConnRate.1:MRPV:u32:V",
    "27.ConnRateLimit.1:CLPV:u32:V",
    "28.MaxConnRate.1:MMPV:u32:V",
    "29.SessRate.1:MRPV:u32:V",
    "30.SessRateLimit.1:CLPV:u32:V",
    "31.MaxSessRate.1:MRPV:u32:V",
    "32.SslRate.1:MRPV:u32:V",
    "33.SslRateLimit.1:CLPV:u32:V",
    "34.MaxSslRate.1:MMPV:u32:V",
    "35.SslFrontendKeyRate.1:MGPV:u32:V",
    "36.SslFrontendMaxKeyRate.1:MMPV:u32:V",
    "37.SslFrontendSessionReuse_pct.1:MGPV:u32:V",
    "38.SslBackendKeyRate.1:MRPV:u32:V",
    "39.SslBackendMaxKeyRate.1:MMPV:u32:V",
    "40.SslCacheLookups.1:MCPV:u32:V",
    "41.SslCacheMisses.1:MCPV:u32:V",
    "42.CompressBpsIn.1:MRPV:u32:V",
    "43.CompressBpsOut.1:MRPV:u32:V",
    "44.CompressBpsRateLim.1:CLPV:u32:V",
    "45.ZlibMemUsage.1:MGPV:u32:V",
    "46.MaxZlibMemUsage.1:CLPV:u32:V",
    "47.Tasks.1:MGPV:u32:V",
    "48.Run_queue.1:MGPV:u32:V",
    "49.Idle_pct.1:MaPV:u32:V",
    "50.node.1:COSV:str:V",
    "52.Stopping.1:MGPV:u32:V",
    "53.Jobs.1:MGPV:u32:V",
    "54.Unstoppable Jobs.1:MGPV:u32:V",
    "55.Listeners.1:MGPV:u32:V",
    "56.ActivePeers.1:MGPV:u32:V",
    "57.ConnectedPeers.1:MGPV:u32:V",
    "58.DroppedLogs.1:MGPV:u32:V",
    "59.BusyPolling.1:MGPV:u32:V",
    "60.FailedResolutions.1:MGPV:u32:V",
    "61.TotalBytesOut.1:MGPV:u64:V",
    "62.TotalSplicedBytesOut.1:MGPV:u64:V",
    "63.BytesOutRate.1:MRPV:u64:V",
    "64.DebugCommandsIssued.1:MGPV:u32:V",
    "65.CumRecvLogs.1:MCPV:u32:V",
    "66.Build info.1:POSV:str:V",
    "67.Memmax_bytes.1:CLPV:u32:V",
    "68.PoolAlloc_bytes.1:MGPV:u64:V",
    "69.PoolUsed_bytes.1:MGPV:u64:V",
    "70.Start_time_sec.1:MDPV:u32:V",
    "71.Tainted.1:SGPV:str:V",
    "72.TotalWarnings.1:MCPV:u32:V",
    "73.MaxconnReached.1:MCPV:u32:V",
    "74.BootTime_ms.1:MDPV:u32:V",
    "75.Niced_tasks.1:MGPV:u32:V",
    "76.CurrStreams.1:MGPV:u64:V",
    "77.CumStreams.1:MGPV:u64:V",
    "78.BlockedTrafficWarnings.1:MGPV:u32:V",
    "79.PatternsAdded.1:MGPV:u64:V",
    "80.PatternsFreed.1:MGPV:u64:V",
    "81.NbThreadGroups.1:CGSV:u32:V",
    "83.Worker_id.1:COSV:str:V"
];

const EXP_STAT_TYPED_DESC: &[&str] = &[
    "F.2.0.0.pxname.1:KNSV:str:V:\"Proxy name\"",
    "F.2.0.1.svname.1:KNSV:str:V:\"Server name\"",
    "F.2.0.4.scur.1:MGPV:u32:V:\"Number of current sessions on the frontend, backend or server\"",
    "F.2.0.5.smax.1:MMPV:u32:V:\"Highest value of current sessions encountered since process started\"",
    "F.2.0.6.slim.1:CLPV:u32:V:\"Frontend/listener/server's maxconn, backend's fullconn\"",
    "F.2.0.7.stot.1:MCPP:u64:V:\"Total number of sessions since process started\"",
    "F.2.0.8.bin.1:MCPP:u64:V:\"Total number of request bytes since process started\"",
    "F.2.0.9.bout.1:MCPP:u64:V:\"Total number of response bytes since process started\"",
    "F.2.0.10.dreq.1:MCPP:u64:V:\"Total number of denied requests since process started\"",
    "F.2.0.11.dresp.1:MCPP:u64:V:\"Total number of denied responses since process started\"",
    "F.2.0.12.ereq.1:MCPP:u64:V:\"Total number of invalid requests since process started\"",
    "F.2.0.17.status.1:SGPV:str:V:\"Frontend/listen status: OPEN/WAITING/FULL/STOP; backend: UP/DOWN; server: last check status\"",
    "F.2.0.26.pid.1:KGPV:u32:V:\"Relative worker process number (1)\"",
    "F.2.0.27.iid.1:KGSV:u32:V:\"Frontend or Backend numeric identifier ('id' setting)\"",
    "F.2.0.28.sid.1:KGSV:u32:V:\"Server numeric identifier ('id' setting)\"",
    "F.2.0.32.type.1:CGSV:u32:V:\"Type of the object (Listener, Frontend, Backend, Server)\"",
    "F.2.0.33.rate.1:MRPP:u32:V:\"Total number of sessions processed by this object over the last second (sessions for listeners/frontends, requests for backends/servers)\"",
    "F.2.0.34.rate_lim.1:CLPV:u32:V:\"Limit on the number of sessions accepted in a second (frontend only, 'rate-limit sessions' setting)\"",
    "F.2.0.35.rate_max.1:MMPV:u32:V:\"Highest value of sessions per second observed since the worker process started\"",
    "F.2.0.39.hrsp_1xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 100-199 returned by this object since the worker process started\"",
    "F.2.0.40.hrsp_2xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 200-299 returned by this object since the worker process started\"",
    "F.2.0.41.hrsp_3xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 300-399 returned by this object since the worker process started\"",
    "F.2.0.42.hrsp_4xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 400-499 returned by this object since the worker process started\"",
    "F.2.0.43.hrsp_5xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 500-599 returned by this object since the worker process started\"",
    "F.2.0.44.hrsp_other.1:MCPP:u64:V:\"Total number of HTTP responses with status <100, >599 returned by this object since the worker process started (error -1 included)\"",
    "F.2.0.46.req_rate.1:MRPP:u32:V:\"Number of HTTP requests processed over the last second on this object\"",
    "F.2.0.47.req_rate_max.1:MMPV:u32:V:\"Highest value of http requests observed since the worker process started\"",
    "F.2.0.48.req_tot.1:MCPP:u64:V:\"Total number of HTTP requests processed by this object since the worker process started\"",
    "F.2.0.51.comp_in.1:MCPP:u64:V:\"Total number of bytes submitted to the HTTP compressor for this object since the worker process started\"",
    "F.2.0.52.comp_out.1:MCPP:u64:V:\"Total number of bytes emitted by the HTTP compressor for this object since the worker process started\"",
    "F.2.0.53.comp_byp.1:MCPP:u64:V:\"Total number of bytes that bypassed HTTP compression for this object since the worker process started (CPU/memory/bandwidth limitation)\"",
    "F.2.0.54.comp_rsp.1:MCPP:u64:V:\"Total number of HTTP responses that were compressed for this object since the worker process started\"",
    "F.2.0.75.mode.1:CGSV:str:V:\"'mode' setting (tcp/http/health/cli/spop)\"",
    "F.2.0.77.conn_rate.1:MRPP:u32:V:\"Number of new connections accepted over the last second on the frontend for this worker process\"",
    "F.2.0.78.conn_rate_max.1:MMPV:u32:V:\"Highest value of connections per second observed since the worker process started\"",
    "F.2.0.79.conn_tot.1:MCPP:u64:V:\"Total number of new connections accepted on this frontend since the worker process started\"",
    "F.2.0.80.intercepted.1:MCPP:u64:V:\"Total number of HTTP requests intercepted on the frontend (redirects/stats/services) since the worker process started\"",
    "F.2.0.81.dcon.1:MCPP:u64:V:\"Total number of incoming connections blocked on a listener/frontend by a tcp-request connection rule since the worker process started\"",
    "F.2.0.82.dses.1:MCPP:u64:V:\"Total number of incoming sessions blocked on a listener/frontend by a tcp-request connection rule since the worker process started\"",
    "F.2.0.83.wrew.1:MCPP:u64:V:\"Total number of failed HTTP header rewrites since the worker process started\"",
    "F.2.0.86.cache_lookups.1:MCPP:u64:V:\"Total number of HTTP requests looked up in the cache on this frontend/backend since the worker process started\"",
    "F.2.0.87.cache_hits.1:MCPP:u64:V:\"Total number of HTTP requests not found in the cache on this frontend/backend since the worker process started\"",
    "F.2.0.94.eint.1:MCPP:u64:V:\"Total number of internal errors since process started\"",
    "F.2.0.104.sess_other.1:MCPV:u64:V:\"Total number of sessions other than HTTP since process started\"",
    "F.2.0.105.h1sess.1:MCPP:u64:V:\"Total number of HTTP/1 sessions since process started\"",
    "F.2.0.106.h2sess.1:MCPP:u64:V:\"Total number of HTTP/2 sessions since process started\"",
    "F.2.0.107.h3sess.1:MCPP:u64:V:\"Total number of HTTP/3 sessions since process started\"",
    "F.2.0.108.req_other.1:MCPP:u64:V:\"Total number of sessions other than HTTP processed by this object since the worker process started\"",
    "F.2.0.109.h1req.1:MCPP:u64:V:\"Total number of HTTP/1 sessions processed by this object since the worker process started\"",
    "F.2.0.110.h2req.1:MCPP:u64:V:\"Total number of hTTP/2 sessions processed by this object since the worker process started\"",
    "F.2.0.111.h3req.1:MCPP:u64:V:\"Total number of HTTP/3 sessions processed by this object since the worker process started\"",
    "F.2.0.114.reqbin.1:MCPP:u64:V:\"Total number of request bytes received since process started\"",
    "F.2.0.115.reqbout.1:MCPP:u64:V:\"Total number of request bytes sent since process started\"",
    "F.2.0.116.resbin.1:MCPP:u64:V:\"Total number of response bytes received since process started\"",
    "F.2.0.117.resbout.1:MCPP:u64:V:\"Total number of response bytes sent since process started\"",
    "F.2.0.118.cache_hint_hits.1:MCPP:u64:V:\"Total number of HTTP requests for which a 103 Early Hints response was emitted from the cache on this frontend/backend since the worker process started\"",
    "F.2.0.119.h2_headers_rcvd.1:MCPV:u64:V:\"Total number of received HEADERS frames\"",
    "F.2.0.120.h2_data_rcvd.1:MCPV:u64:V:\"Total number of received DATA frames\"",
    "F.2.0.121.h2_settings_rcvd.1:MCPV:u64:V:\"Total number of received SETTINGS frames\"",
    "F.2.0.122.h2_rst_stream_rcvd.1:MCPV:u64:V:\"Total number of received RST_STREAM frames\"",
    "F.2.0.123.h2_goaway_rcvd.1:MCPV:u64:V:\"Total number of received GOAWAY frames\"",
    "F.2.0.124.h2_detected_conn_protocol_errors.1:MCPV:u64:V:\"Total number of connection protocol errors\"",
    "F.2.0.125.h2_detected_strm_protocol_errors.1:MCPV:u64:V:\"Total number of stream protocol errors\"",
    "F.2.0.126.h2_rst_stream_resp.1:MCPV:u64:V:\"Total number of RST_STREAM sent on detected error\"",
    "F.2.0.127.h2_goaway_resp.1:MCPV:u64:V:\"Total number of GOAWAY sent on detected error\"",
    "F.2.0.128.h2_open_connections.1:MGPV:u64:V:\"Count of currently open connections\"",
    "F.2.0.129.h2_backend_open_streams.1:MGPV:u64:V:\"Count of currently open streams\"",
    "F.2.0.130.h2_total_connections.1:MCPV:u64:V:\"Total number of connections\"",
    "F.2.0.131.h2_backend_total_streams.1:MCPV:u64:V:\"Total number of streams\"",
    "F.2.0.132.ssl_sess.1:MCPV:u64:V:\"Total number of ssl sessions established\"",
    "F.2.0.133.ssl_reused_sess.1:MCPV:u64:V:\"Total number of ssl sessions reused\"",
    "F.2.0.134.ssl_failed_handshake.1:MCPV:u64:V:\"Total number of failed handshake\"",
    "F.2.0.135.ssl_ocsp_staple.1:MCPV:u64:V:\"Total number of stapled OCSP responses\"",
    "F.2.0.136.ssl_failed_ocsp_staple.1:MCPV:u64:V:\"Total number of failed OCSP stapling (expired or error)\"",
    "F.2.0.137.h1_open_connections.1:MGPV:u64:V:\"Count of currently open connections\"",
    "F.2.0.138.h1_open_streams.1:MGPV:u64:V:\"Count of currently open streams\"",
    "F.2.0.139.h1_total_connections.1:MCPV:u64:V:\"Total number of connections\"",
    "F.2.0.140.h1_total_streams.1:MCPV:u64:V:\"Total number of streams\"",
    "F.2.0.141.h1_bytes_in.1:MCPV:u64:V:\"Total number of bytes received\"",
    "F.2.0.142.h1_bytes_out.1:MCPV:u64:V:\"Total number of bytes send\"",
    "F.2.0.143.h1_spliced_bytes_in.1:MCPV:u64:V:\"Total number of bytes received using kernel splicing\"",
    "F.2.0.144.h1_spliced_bytes_out.1:MCPV:u64:V:\"Total number of bytes sendusing kernel splicing\"",
    "S.3.1.0.pxname.1:KNSV:str:V:\"Proxy name\"",
    "S.3.1.1.svname.1:KNSV:str:V:\"Server name\"",
    "S.3.1.2.qcur.1:MGPV:u32:V:\"Number of current queued connections\"",
    "S.3.1.3.qmax.1:MMPV:u32:V:\"Highest value of queued connections encountered since process started\"",
    "S.3.1.4.scur.1:MGPV:u32:V:\"Number of current sessions on the frontend, backend or server\"",
    "S.3.1.5.smax.1:MMPV:u32:V:\"Highest value of current sessions encountered since process started\"",
    "S.3.1.7.stot.1:MCPP:u64:V:\"Total number of sessions since process started\"",
    "S.3.1.8.bin.1:MCPP:u64:V:\"Total number of request bytes since process started\"",
    "S.3.1.9.bout.1:MCPP:u64:V:\"Total number of response bytes since process started\"",
    "S.3.1.11.dresp.1:MCPP:u64:V:\"Total number of denied responses since process started\"",
    "S.3.1.13.econ.1:MCPP:u64:V:\"Total number of failed connections to server since the worker process started\"",
    "S.3.1.14.eresp.1:MCPP:u64:V:\"Total number of invalid responses since the worker process started\"",
    "S.3.1.15.wretr.1:MCPP:u64:V:\"Total number of server connection retries since the worker process started\"",
    "S.3.1.16.wredis.1:MCPP:u64:V:\"Total number of server redispatches due to connection failures since the worker process started\"",
    "S.3.1.17.status.1:SGPV:str:V:\"Frontend/listen status: OPEN/WAITING/FULL/STOP; backend: UP/DOWN; server: last check status\"",
    "S.3.1.18.weight.1:MaPV:u32:V:\"Server's effective weight, or sum of active servers' effective weights for a backend\"",
    "S.3.1.19.act.1:SGPV:u32:V:\"Total number of active UP servers with a non-zero weight\"",
    "S.3.1.20.bck.1:SGPV:u32:V:\"Total number of backup UP servers with a non-zero weight\"",
    "S.3.1.23.lastchg.1:MAPP:u32:V:\"How long ago the last server state changed, in seconds\"",
    "S.3.1.26.pid.1:KGPV:u32:V:\"Relative worker process number (1)\"",
    "S.3.1.27.iid.1:KGSV:u32:V:\"Frontend or Backend numeric identifier ('id' setting)\"",
    "S.3.1.28.sid.1:KGSV:u32:V:\"Server numeric identifier ('id' setting)\"",
    "S.3.1.30.lbtot.1:MCPP:u64:V:\"Total number of requests routed by load balancing since the worker process started (ignores queue pop and stickiness)\"",
    "S.3.1.32.type.1:CGSV:u32:V:\"Type of the object (Listener, Frontend, Backend, Server)\"",
    "S.3.1.33.rate.1:MRPP:u32:V:\"Total number of sessions processed by this object over the last second (sessions for listeners/frontends, requests for backends/servers)\"",
    "S.3.1.35.rate_max.1:MMPV:u32:V:\"Highest value of sessions per second observed since the worker process started\"",
    "S.3.1.39.hrsp_1xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 100-199 returned by this object since the worker process started\"",
    "S.3.1.40.hrsp_2xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 200-299 returned by this object since the worker process started\"",
    "S.3.1.41.hrsp_3xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 300-399 returned by this object since the worker process started\"",
    "S.3.1.42.hrsp_4xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 400-499 returned by this object since the worker process started\"",
    "S.3.1.43.hrsp_5xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 500-599 returned by this object since the worker process started\"",
    "S.3.1.44.hrsp_other.1:MCPP:u64:V:\"Total number of HTTP responses with status <100, >599 returned by this object since the worker process started (error -1 included)\"",
    "S.3.1.48.req_tot.1:MCPP:u64:V:\"Total number of HTTP requests processed by this object since the worker process started\"",
    "S.3.1.49.cli_abrt.1:MCPP:u64:V:\"Total number of requests or connections aborted by the client since the worker process started\"",
    "S.3.1.50.srv_abrt.1:MCPP:u64:V:\"Total number of requests or connections aborted by the server since the worker process started\"",
    "S.3.1.55.lastsess.1:MAPP:s32:V:\"How long ago some traffic was seen on this object on this worker process, in seconds\"",
    "S.3.1.58.qtime.1:MaPV:u32:V:\"Time spent in the queue, in milliseconds, averaged over the 1024 last requests (backend/server)\"",
    "S.3.1.59.ctime.1:MaPV:u32:V:\"Time spent waiting for a connection to complete, in milliseconds, averaged over the 1024 last requests (backend/server)\"",
    "S.3.1.60.rtime.1:MaPV:u32:V:\"Time spent waiting for a server response, in milliseconds, averaged over the 1024 last requests (backend/server)\"",
    "S.3.1.61.ttime.1:MaPV:u32:V:\"Total request+response time (request+queue+connect+response+processing), in milliseconds, averaged over the 1024 last requests (backend/server)\"",
    "S.3.1.73.addr.1:CGSV:str:V:\"Server's address:port, shown only if show-legends is set, or at levels oper/admin for the CLI\"",
    "S.3.1.75.mode.1:CGSV:str:V:\"'mode' setting (tcp/http/health/cli/spop)\"",
    "S.3.1.83.wrew.1:MCPP:u64:V:\"Total number of failed HTTP header rewrites since the worker process started\"",
    "S.3.1.84.connect.1:MCPP:u64:V:\"Total number of outgoing connection attempts on this backend/server since the worker process started\"",
    "S.3.1.85.reuse.1:MCPP:u64:V:\"Total number of reused connection on this backend/server since the worker process started\"",
    "S.3.1.88.srv_icur.1:MGPV:u32:V:\"Current number of idle connections available for reuse on this server\"",
    "S.3.1.90.qtime_max.1:MMPV:u32:V:\"Maximum observed time spent in the queue, in milliseconds (backend/server)\"",
    "S.3.1.91.ctime_max.1:MMPV:u32:V:\"Maximum observed time spent waiting for a connection to complete, in milliseconds (backend/server)\"",
    "S.3.1.92.rtime_max.1:MMPV:u32:V:\"Maximum observed time spent waiting for a server response, in milliseconds (backend/server)\"",
    "S.3.1.93.ttime_max.1:MMPV:u32:V:\"Maximum observed total request+response time (request+queue+connect+response+processing), in milliseconds (backend/server)\"",
    "S.3.1.94.eint.1:MCPP:u64:V:\"Total number of internal errors since process started\"",
    "S.3.1.95.idle_conn_cur.1:MGPV:u32:V:\"Current number of unsafe idle connections\"",
    "S.3.1.96.safe_conn_cur.1:MGPV:u32:V:\"Current number of safe idle connections\"",
    "S.3.1.97.used_conn_cur.1:MGPV:u32:V:\"Current number of connections in use\"",
    "S.3.1.98.need_conn_est.1:MGPV:u32:V:\"Estimated needed number of connections\"",
    "S.3.1.99.uweight.1:MaPV:u32:V:\"Server's user weight, or sum of active servers' user weights for a backend\"",
    "S.3.1.103.srid.1:MCPV:u32:V:\"Server id revision, to prevent server id reuse mixups\"",
    "S.3.1.113.priv_idle_cur.1:MGPV:u32:V:\"Current number of private idle connections\"",
    "S.3.1.114.reqbin.1:MCPP:u64:V:\"Total number of request bytes received since process started\"",
    "S.3.1.115.reqbout.1:MCPP:u64:V:\"Total number of request bytes sent since process started\"",
    "S.3.1.116.resbin.1:MCPP:u64:V:\"Total number of response bytes received since process started\"",
    "S.3.1.117.resbout.1:MCPP:u64:V:\"Total number of response bytes sent since process started\"",
    "S.3.1.132.ssl_sess.1:MCPV:u64:V:\"Total number of ssl sessions established\"",
    "S.3.1.133.ssl_reused_sess.1:MCPV:u64:V:\"Total number of ssl sessions reused\"",
    "S.3.1.134.ssl_failed_handshake.1:MCPV:u64:V:\"Total number of failed handshake\"",
    "S.3.1.135.ssl_ocsp_staple.1:MCPV:u64:V:\"Total number of stapled OCSP responses\"",
    "S.3.1.136.ssl_failed_ocsp_staple.1:MCPV:u64:V:\"Total number of failed OCSP stapling (expired or error)\"",
    "B.3.0.0.pxname.1:KNSV:str:V:\"Proxy name\"",
    "B.3.0.1.svname.1:KNSV:str:V:\"Server name\"",
    "B.3.0.2.qcur.1:MGPV:u32:V:\"Number of current queued connections\"",
    "B.3.0.3.qmax.1:MMPV:u32:V:\"Highest value of queued connections encountered since process started\"",
    "B.3.0.4.scur.1:MGPV:u32:V:\"Number of current sessions on the frontend, backend or server\"",
    "B.3.0.5.smax.1:MMPV:u32:V:\"Highest value of current sessions encountered since process started\"",
    "B.3.0.6.slim.1:CLPV:u32:V:\"Frontend/listener/server's maxconn, backend's fullconn\"",
    "B.3.0.7.stot.1:MCPP:u64:V:\"Total number of sessions since process started\"",
    "B.3.0.8.bin.1:MCPP:u64:V:\"Total number of request bytes since process started\"",
    "B.3.0.9.bout.1:MCPP:u64:V:\"Total number of response bytes since process started\"",
    "B.3.0.10.dreq.1:MCPP:u64:V:\"Total number of denied requests since process started\"",
    "B.3.0.11.dresp.1:MCPP:u64:V:\"Total number of denied responses since process started\"",
    "B.3.0.13.econ.1:MCPP:u64:V:\"Total number of failed connections to server since the worker process started\"",
    "B.3.0.14.eresp.1:MCPP:u64:V:\"Total number of invalid responses since the worker process started\"",
    "B.3.0.15.wretr.1:MCPP:u64:V:\"Total number of server connection retries since the worker process started\"",
    "B.3.0.16.wredis.1:MCPP:u64:V:\"Total number of server redispatches due to connection failures since the worker process started\"",
    "B.3.0.17.status.1:SGPV:str:V:\"Frontend/listen status: OPEN/WAITING/FULL/STOP; backend: UP/DOWN; server: last check status\"",
    "B.3.0.18.weight.1:MaPV:u32:V:\"Server's effective weight, or sum of active servers' effective weights for a backend\"",
    "B.3.0.19.act.1:MGPV:u32:V:\"Total number of active UP servers with a non-zero weight\"",
    "B.3.0.20.bck.1:MGPV:u32:V:\"Total number of backup UP servers with a non-zero weight\"",
    "B.3.0.22.chkdown.1:MCPP:u64:V:\"Total number of failed checks causing UP to DOWN server transitions, per server/backend, since the worker process started\"",
    "B.3.0.23.lastchg.1:MAPP:u32:V:\"How long ago the last server state changed, in seconds\"",
    "B.3.0.24.downtime.1:MCPV:u32:V:\"Total time spent in DOWN state, for server or backend\"",
    "B.3.0.26.pid.1:KGPV:u32:V:\"Relative worker process number (1)\"",
    "B.3.0.27.iid.1:KGSV:u32:V:\"Frontend or Backend numeric identifier ('id' setting)\"",
    "B.3.0.28.sid.1:KGSV:u32:V:\"Server numeric identifier ('id' setting)\"",
    "B.3.0.30.lbtot.1:MCPP:u64:V:\"Total number of requests routed by load balancing since the worker process started (ignores queue pop and stickiness)\"",
    "B.3.0.32.type.1:CGSV:u32:V:\"Type of the object (Listener, Frontend, Backend, Server)\"",
    "B.3.0.33.rate.1:MRPP:u32:V:\"Total number of sessions processed by this object over the last second (sessions for listeners/frontends, requests for backends/servers)\"",
    "B.3.0.35.rate_max.1:MGPV:u32:V:\"Highest value of sessions per second observed since the worker process started\"",
    "B.3.0.39.hrsp_1xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 100-199 returned by this object since the worker process started\"",
    "B.3.0.40.hrsp_2xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 200-299 returned by this object since the worker process started\"",
    "B.3.0.41.hrsp_3xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 300-399 returned by this object since the worker process started\"",
    "B.3.0.42.hrsp_4xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 400-499 returned by this object since the worker process started\"",
    "B.3.0.43.hrsp_5xx.1:MCPP:u64:V:\"Total number of HTTP responses with status 500-599 returned by this object since the worker process started\"",
    "B.3.0.44.hrsp_other.1:MCPP:u64:V:\"Total number of HTTP responses with status <100, >599 returned by this object since the worker process started (error -1 included)\"",
    "B.3.0.48.req_tot.1:MCPP:u64:V:\"Total number of HTTP requests processed by this object since the worker process started\"",
    "B.3.0.49.cli_abrt.1:MCPP:u64:V:\"Total number of requests or connections aborted by the client since the worker process started\"",
    "B.3.0.50.srv_abrt.1:MCPP:u64:V:\"Total number of requests or connections aborted by the server since the worker process started\"",
    "B.3.0.51.comp_in.1:MCPP:u64:V:\"Total number of bytes submitted to the HTTP compressor for this object since the worker process started\"",
    "B.3.0.52.comp_out.1:MCPP:u64:V:\"Total number of bytes emitted by the HTTP compressor for this object since the worker process started\"",
    "B.3.0.53.comp_byp.1:MCPP:u64:V:\"Total number of bytes that bypassed HTTP compression for this object since the worker process started (CPU/memory/bandwidth limitation)\"",
    "B.3.0.54.comp_rsp.1:MCPP:u64:V:\"Total number of HTTP responses that were compressed for this object since the worker process started\"",
    "B.3.0.55.lastsess.1:MAPP:s32:V:\"How long ago some traffic was seen on this object on this worker process, in seconds\"",
    "B.3.0.58.qtime.1:MaPV:u32:V:\"Time spent in the queue, in milliseconds, averaged over the 1024 last requests (backend/server)\"",
    "B.3.0.59.ctime.1:MaPV:u32:V:\"Time spent waiting for a connection to complete, in milliseconds, averaged over the 1024 last requests (backend/server)\"",
    "B.3.0.60.rtime.1:MaPV:u32:V:\"Time spent waiting for a server response, in milliseconds, averaged over the 1024 last requests (backend/server)\"",
    "B.3.0.61.ttime.1:MaPV:u32:V:\"Total request+response time (request+queue+connect+response+processing), in milliseconds, averaged over the 1024 last requests (backend/server)\"",
    "B.3.0.75.mode.1:CGSV:str:V:\"'mode' setting (tcp/http/health/cli/spop)\"",
    "B.3.0.76.algo.1:CGSV:str:V:\"Backend's load balancing algorithm, shown only if show-legends is set, or at levels oper/admin for the CLI\"",
    "B.3.0.83.wrew.1:MCPP:u64:V:\"Total number of failed HTTP header rewrites since the worker process started\"",
    "B.3.0.84.connect.1:MCPP:u64:V:\"Total number of outgoing connection attempts on this backend/server since the worker process started\"",
    "B.3.0.85.reuse.1:MCPP:u64:V:\"Total number of reused connection on this backend/server since the worker process started\"",
    "B.3.0.86.cache_lookups.1:MCPP:u64:V:\"Total number of HTTP requests looked up in the cache on this frontend/backend since the worker process started\"",
    "B.3.0.87.cache_hits.1:MCPP:u64:V:\"Total number of HTTP requests not found in the cache on this frontend/backend since the worker process started\"",
    "B.3.0.90.qtime_max.1:MMPV:u32:V:\"Maximum observed time spent in the queue, in milliseconds (backend/server)\"",
    "B.3.0.91.ctime_max.1:MMPV:u32:V:\"Maximum observed time spent waiting for a connection to complete, in milliseconds (backend/server)\"",
    "B.3.0.92.rtime_max.1:MMPV:u32:V:\"Maximum observed time spent waiting for a server response, in milliseconds (backend/server)\"",
    "B.3.0.93.ttime_max.1:MMPV:u32:V:\"Maximum observed total request+response time (request+queue+connect+response+processing), in milliseconds (backend/server)\"",
    "B.3.0.94.eint.1:MCPP:u64:V:\"Total number of internal errors since process started\"",
    "B.3.0.99.uweight.1:MaPV:u32:V:\"Server's user weight, or sum of active servers' user weights for a backend\"",
    "B.3.0.100.agg_server_status.1:MGPV:u32:V:\"Backend's aggregated gauge of servers' status\"",
    "B.3.0.101.agg_server_check_status.1:MGPV:u32:V:\"[DEPRECATED] Backend's aggregated gauge of servers' status\"",
    "B.3.0.102.agg_check_status.1:MGPV:u32:V:\"Backend's aggregated gauge of servers' state check status\"",
    "B.3.0.114.reqbin.1:MCPP:u64:V:\"Total number of request bytes received since process started\"",
    "B.3.0.115.reqbout.1:MCPP:u64:V:\"Total number of request bytes sent since process started\"",
    "B.3.0.116.resbin.1:MCPP:u64:V:\"Total number of response bytes received since process started\"",
    "B.3.0.117.resbout.1:MCPP:u64:V:\"Total number of response bytes sent since process started\"",
    "B.3.0.118.cache_hint_hits.1:MCPP:u64:V:\"Total number of HTTP requests for which a 103 Early Hints response was emitted from the cache on this frontend/backend since the worker process started\"",
    "B.3.0.119.h2_headers_rcvd.1:MCPV:u64:V:\"Total number of received HEADERS frames\"",
    "B.3.0.120.h2_data_rcvd.1:MCPV:u64:V:\"Total number of received DATA frames\"",
    "B.3.0.121.h2_settings_rcvd.1:MCPV:u64:V:\"Total number of received SETTINGS frames\"",
    "B.3.0.122.h2_rst_stream_rcvd.1:MCPV:u64:V:\"Total number of received RST_STREAM frames\"",
    "B.3.0.123.h2_goaway_rcvd.1:MCPV:u64:V:\"Total number of received GOAWAY frames\"",
    "B.3.0.124.h2_detected_conn_protocol_errors.1:MCPV:u64:V:\"Total number of connection protocol errors\"",
    "B.3.0.125.h2_detected_strm_protocol_errors.1:MCPV:u64:V:\"Total number of stream protocol errors\"",
    "B.3.0.126.h2_rst_stream_resp.1:MCPV:u64:V:\"Total number of RST_STREAM sent on detected error\"",
    "B.3.0.127.h2_goaway_resp.1:MCPV:u64:V:\"Total number of GOAWAY sent on detected error\"",
    "B.3.0.128.h2_open_connections.1:MGPV:u64:V:\"Count of currently open connections\"",
    "B.3.0.129.h2_backend_open_streams.1:MGPV:u64:V:\"Count of currently open streams\"",
    "B.3.0.130.h2_total_connections.1:MCPV:u64:V:\"Total number of connections\"",
    "B.3.0.131.h2_backend_total_streams.1:MCPV:u64:V:\"Total number of streams\"",
    "B.3.0.132.ssl_sess.1:MCPV:u64:V:\"Total number of ssl sessions established\"",
    "B.3.0.133.ssl_reused_sess.1:MCPV:u64:V:\"Total number of ssl sessions reused\"",
    "B.3.0.134.ssl_failed_handshake.1:MCPV:u64:V:\"Total number of failed handshake\"",
    "B.3.0.135.ssl_ocsp_staple.1:MCPV:u64:V:\"Total number of stapled OCSP responses\"",
    "B.3.0.136.ssl_failed_ocsp_staple.1:MCPV:u64:V:\"Total number of failed OCSP stapling (expired or error)\"",
    "B.3.0.137.h1_open_connections.1:MGPV:u64:V:\"Count of currently open connections\"",
    "B.3.0.138.h1_open_streams.1:MGPV:u64:V:\"Count of currently open streams\"",
    "B.3.0.139.h1_total_connections.1:MCPV:u64:V:\"Total number of connections\"",
    "B.3.0.140.h1_total_streams.1:MCPV:u64:V:\"Total number of streams\"",
    "B.3.0.141.h1_bytes_in.1:MCPV:u64:V:\"Total number of bytes received\"",
    "B.3.0.142.h1_bytes_out.1:MCPV:u64:V:\"Total number of bytes send\"",
    "B.3.0.143.h1_spliced_bytes_in.1:MCPV:u64:V:\"Total number of bytes received using kernel splicing\"",
    "B.3.0.144.h1_spliced_bytes_out.1:MCPV:u64:V:\"Total number of bytes sendusing kernel splicing\""
];

const EXP_STAT_TYPED: &[&str] = &[
    "F.2.0.0.pxname.1:KNSV:str:V",
    "F.2.0.1.svname.1:KNSV:str:V",
    "F.2.0.4.scur.1:MGPV:u32:V",
    "F.2.0.5.smax.1:MMPV:u32:V",
    "F.2.0.6.slim.1:CLPV:u32:V",
    "F.2.0.7.stot.1:MCPP:u64:V",
    "F.2.0.8.bin.1:MCPP:u64:V",
    "F.2.0.9.bout.1:MCPP:u64:V",
    "F.2.0.10.dreq.1:MCPP:u64:V",
    "F.2.0.11.dresp.1:MCPP:u64:V",
    "F.2.0.12.ereq.1:MCPP:u64:V",
    "F.2.0.17.status.1:SGPV:str:V",
    "F.2.0.26.pid.1:KGPV:u32:V",
    "F.2.0.27.iid.1:KGSV:u32:V",
    "F.2.0.28.sid.1:KGSV:u32:V",
    "F.2.0.32.type.1:CGSV:u32:V",
    "F.2.0.33.rate.1:MRPP:u32:V",
    "F.2.0.34.rate_lim.1:CLPV:u32:V",
    "F.2.0.35.rate_max.1:MMPV:u32:V",
    "F.2.0.39.hrsp_1xx.1:MCPP:u64:V",
    "F.2.0.40.hrsp_2xx.1:MCPP:u64:V",
    "F.2.0.41.hrsp_3xx.1:MCPP:u64:V",
    "F.2.0.42.hrsp_4xx.1:MCPP:u64:V",
    "F.2.0.43.hrsp_5xx.1:MCPP:u64:V",
    "F.2.0.44.hrsp_other.1:MCPP:u64:V",
    "F.2.0.46.req_rate.1:MRPP:u32:V",
    "F.2.0.47.req_rate_max.1:MMPV:u32:V",
    "F.2.0.48.req_tot.1:MCPP:u64:V",
    "F.2.0.51.comp_in.1:MCPP:u64:V",
    "F.2.0.52.comp_out.1:MCPP:u64:V",
    "F.2.0.53.comp_byp.1:MCPP:u64:V",
    "F.2.0.54.comp_rsp.1:MCPP:u64:V",
    "F.2.0.75.mode.1:CGSV:str:V",
    "F.2.0.77.conn_rate.1:MRPP:u32:V",
    "F.2.0.78.conn_rate_max.1:MMPV:u32:V",
    "F.2.0.79.conn_tot.1:MCPP:u64:V",
    "F.2.0.80.intercepted.1:MCPP:u64:V",
    "F.2.0.81.dcon.1:MCPP:u64:V",
    "F.2.0.82.dses.1:MCPP:u64:V",
    "F.2.0.83.wrew.1:MCPP:u64:V",
    "F.2.0.86.cache_lookups.1:MCPP:u64:V",
    "F.2.0.87.cache_hits.1:MCPP:u64:V",
    "F.2.0.94.eint.1:MCPP:u64:V",
    "F.2.0.104.sess_other.1:MCPV:u64:V",
    "F.2.0.105.h1sess.1:MCPP:u64:V",
    "F.2.0.106.h2sess.1:MCPP:u64:V",
    "F.2.0.107.h3sess.1:MCPP:u64:V",
    "F.2.0.108.req_other.1:MCPP:u64:V",
    "F.2.0.109.h1req.1:MCPP:u64:V",
    "F.2.0.110.h2req.1:MCPP:u64:V",
    "F.2.0.111.h3req.1:MCPP:u64:V",
    "F.2.0.114.reqbin.1:MCPP:u64:V",
    "F.2.0.115.reqbout.1:MCPP:u64:V",
    "F.2.0.116.resbin.1:MCPP:u64:V",
    "F.2.0.117.resbout.1:MCPP:u64:V",
    "F.2.0.118.cache_hint_hits.1:MCPP:u64:V",
    "F.2.0.119.h2_headers_rcvd.1:MCPV:u64:V",
    "F.2.0.120.h2_data_rcvd.1:MCPV:u64:V",
    "F.2.0.121.h2_settings_rcvd.1:MCPV:u64:V",
    "F.2.0.122.h2_rst_stream_rcvd.1:MCPV:u64:V",
    "F.2.0.123.h2_goaway_rcvd.1:MCPV:u64:V",
    "F.2.0.124.h2_detected_conn_protocol_errors.1:MCPV:u64:V",
    "F.2.0.125.h2_detected_strm_protocol_errors.1:MCPV:u64:V",
    "F.2.0.126.h2_rst_stream_resp.1:MCPV:u64:V",
    "F.2.0.127.h2_goaway_resp.1:MCPV:u64:V",
    "F.2.0.128.h2_open_connections.1:MGPV:u64:V",
    "F.2.0.129.h2_backend_open_streams.1:MGPV:u64:V",
    "F.2.0.130.h2_total_connections.1:MCPV:u64:V",
    "F.2.0.131.h2_backend_total_streams.1:MCPV:u64:V",
    "F.2.0.132.ssl_sess.1:MCPV:u64:V",
    "F.2.0.133.ssl_reused_sess.1:MCPV:u64:V",
    "F.2.0.134.ssl_failed_handshake.1:MCPV:u64:V",
    "F.2.0.135.ssl_ocsp_staple.1:MCPV:u64:V",
    "F.2.0.136.ssl_failed_ocsp_staple.1:MCPV:u64:V",
    "F.2.0.137.h1_open_connections.1:MGPV:u64:V",
    "F.2.0.138.h1_open_streams.1:MGPV:u64:V",
    "F.2.0.139.h1_total_connections.1:MCPV:u64:V",
    "F.2.0.140.h1_total_streams.1:MCPV:u64:V",
    "F.2.0.141.h1_bytes_in.1:MCPV:u64:V",
    "F.2.0.142.h1_bytes_out.1:MCPV:u64:V",
    "F.2.0.143.h1_spliced_bytes_in.1:MCPV:u64:V",
    "F.2.0.144.h1_spliced_bytes_out.1:MCPV:u64:V",
    "S.3.1.0.pxname.1:KNSV:str:V",
    "S.3.1.1.svname.1:KNSV:str:V",
    "S.3.1.2.qcur.1:MGPV:u32:V",
    "S.3.1.3.qmax.1:MMPV:u32:V",
    "S.3.1.4.scur.1:MGPV:u32:V",
    "S.3.1.5.smax.1:MMPV:u32:V",
    "S.3.1.7.stot.1:MCPP:u64:V",
    "S.3.1.8.bin.1:MCPP:u64:V",
    "S.3.1.9.bout.1:MCPP:u64:V",
    "S.3.1.11.dresp.1:MCPP:u64:V",
    "S.3.1.13.econ.1:MCPP:u64:V",
    "S.3.1.14.eresp.1:MCPP:u64:V",
    "S.3.1.15.wretr.1:MCPP:u64:V",
    "S.3.1.16.wredis.1:MCPP:u64:V",
    "S.3.1.17.status.1:SGPV:str:V",
    "S.3.1.18.weight.1:MaPV:u32:V",
    "S.3.1.19.act.1:SGPV:u32:V",
    "S.3.1.20.bck.1:SGPV:u32:V",
    "S.3.1.23.lastchg.1:MAPP:u32:V",
    "S.3.1.26.pid.1:KGPV:u32:V",
    "S.3.1.27.iid.1:KGSV:u32:V",
    "S.3.1.28.sid.1:KGSV:u32:V",
    "S.3.1.30.lbtot.1:MCPP:u64:V",
    "S.3.1.32.type.1:CGSV:u32:V",
    "S.3.1.33.rate.1:MRPP:u32:V",
    "S.3.1.35.rate_max.1:MMPV:u32:V",
    "S.3.1.39.hrsp_1xx.1:MCPP:u64:V",
    "S.3.1.40.hrsp_2xx.1:MCPP:u64:V",
    "S.3.1.41.hrsp_3xx.1:MCPP:u64:V",
    "S.3.1.42.hrsp_4xx.1:MCPP:u64:V",
    "S.3.1.43.hrsp_5xx.1:MCPP:u64:V",
    "S.3.1.44.hrsp_other.1:MCPP:u64:V",
    "S.3.1.48.req_tot.1:MCPP:u64:V",
    "S.3.1.49.cli_abrt.1:MCPP:u64:V",
    "S.3.1.50.srv_abrt.1:MCPP:u64:V",
    "S.3.1.55.lastsess.1:MAPP:s32:V",
    "S.3.1.58.qtime.1:MaPV:u32:V",
    "S.3.1.59.ctime.1:MaPV:u32:V",
    "S.3.1.60.rtime.1:MaPV:u32:V",
    "S.3.1.61.ttime.1:MaPV:u32:V",
    "S.3.1.73.addr.1:CGSV:str:V",
    "S.3.1.75.mode.1:CGSV:str:V",
    "S.3.1.83.wrew.1:MCPP:u64:V",
    "S.3.1.84.connect.1:MCPP:u64:V",
    "S.3.1.85.reuse.1:MCPP:u64:V",
    "S.3.1.88.srv_icur.1:MGPV:u32:V",
    "S.3.1.90.qtime_max.1:MMPV:u32:V",
    "S.3.1.91.ctime_max.1:MMPV:u32:V",
    "S.3.1.92.rtime_max.1:MMPV:u32:V",
    "S.3.1.93.ttime_max.1:MMPV:u32:V",
    "S.3.1.94.eint.1:MCPP:u64:V",
    "S.3.1.95.idle_conn_cur.1:MGPV:u32:V",
    "S.3.1.96.safe_conn_cur.1:MGPV:u32:V",
    "S.3.1.97.used_conn_cur.1:MGPV:u32:V",
    "S.3.1.98.need_conn_est.1:MGPV:u32:V",
    "S.3.1.99.uweight.1:MaPV:u32:V",
    "S.3.1.103.srid.1:MCPV:u32:V",
    "S.3.1.113.priv_idle_cur.1:MGPV:u32:V",
    "S.3.1.114.reqbin.1:MCPP:u64:V",
    "S.3.1.115.reqbout.1:MCPP:u64:V",
    "S.3.1.116.resbin.1:MCPP:u64:V",
    "S.3.1.117.resbout.1:MCPP:u64:V",
    "S.3.1.132.ssl_sess.1:MCPV:u64:V",
    "S.3.1.133.ssl_reused_sess.1:MCPV:u64:V",
    "S.3.1.134.ssl_failed_handshake.1:MCPV:u64:V",
    "S.3.1.135.ssl_ocsp_staple.1:MCPV:u64:V",
    "S.3.1.136.ssl_failed_ocsp_staple.1:MCPV:u64:V",
    "B.3.0.0.pxname.1:KNSV:str:V",
    "B.3.0.1.svname.1:KNSV:str:V",
    "B.3.0.2.qcur.1:MGPV:u32:V",
    "B.3.0.3.qmax.1:MMPV:u32:V",
    "B.3.0.4.scur.1:MGPV:u32:V",
    "B.3.0.5.smax.1:MMPV:u32:V",
    "B.3.0.6.slim.1:CLPV:u32:V",
    "B.3.0.7.stot.1:MCPP:u64:V",
    "B.3.0.8.bin.1:MCPP:u64:V",
    "B.3.0.9.bout.1:MCPP:u64:V",
    "B.3.0.10.dreq.1:MCPP:u64:V",
    "B.3.0.11.dresp.1:MCPP:u64:V",
    "B.3.0.13.econ.1:MCPP:u64:V",
    "B.3.0.14.eresp.1:MCPP:u64:V",
    "B.3.0.15.wretr.1:MCPP:u64:V",
    "B.3.0.16.wredis.1:MCPP:u64:V",
    "B.3.0.17.status.1:SGPV:str:V",
    "B.3.0.18.weight.1:MaPV:u32:V",
    "B.3.0.19.act.1:MGPV:u32:V",
    "B.3.0.20.bck.1:MGPV:u32:V",
    "B.3.0.22.chkdown.1:MCPP:u64:V",
    "B.3.0.23.lastchg.1:MAPP:u32:V",
    "B.3.0.24.downtime.1:MCPV:u32:V",
    "B.3.0.26.pid.1:KGPV:u32:V",
    "B.3.0.27.iid.1:KGSV:u32:V",
    "B.3.0.28.sid.1:KGSV:u32:V",
    "B.3.0.30.lbtot.1:MCPP:u64:V",
    "B.3.0.32.type.1:CGSV:u32:V",
    "B.3.0.33.rate.1:MRPP:u32:V",
    "B.3.0.35.rate_max.1:MGPV:u32:V",
    "B.3.0.39.hrsp_1xx.1:MCPP:u64:V",
    "B.3.0.40.hrsp_2xx.1:MCPP:u64:V",
    "B.3.0.41.hrsp_3xx.1:MCPP:u64:V",
    "B.3.0.42.hrsp_4xx.1:MCPP:u64:V",
    "B.3.0.43.hrsp_5xx.1:MCPP:u64:V",
    "B.3.0.44.hrsp_other.1:MCPP:u64:V",
    "B.3.0.48.req_tot.1:MCPP:u64:V",
    "B.3.0.49.cli_abrt.1:MCPP:u64:V",
    "B.3.0.50.srv_abrt.1:MCPP:u64:V",
    "B.3.0.51.comp_in.1:MCPP:u64:V",
    "B.3.0.52.comp_out.1:MCPP:u64:V",
    "B.3.0.53.comp_byp.1:MCPP:u64:V",
    "B.3.0.54.comp_rsp.1:MCPP:u64:V",
    "B.3.0.55.lastsess.1:MAPP:s32:V",
    "B.3.0.58.qtime.1:MaPV:u32:V",
    "B.3.0.59.ctime.1:MaPV:u32:V",
    "B.3.0.60.rtime.1:MaPV:u32:V",
    "B.3.0.61.ttime.1:MaPV:u32:V",
    "B.3.0.75.mode.1:CGSV:str:V",
    "B.3.0.76.algo.1:CGSV:str:V",
    "B.3.0.83.wrew.1:MCPP:u64:V",
    "B.3.0.84.connect.1:MCPP:u64:V",
    "B.3.0.85.reuse.1:MCPP:u64:V",
    "B.3.0.86.cache_lookups.1:MCPP:u64:V",
    "B.3.0.87.cache_hits.1:MCPP:u64:V",
    "B.3.0.90.qtime_max.1:MMPV:u32:V",
    "B.3.0.91.ctime_max.1:MMPV:u32:V",
    "B.3.0.92.rtime_max.1:MMPV:u32:V",
    "B.3.0.93.ttime_max.1:MMPV:u32:V",
    "B.3.0.94.eint.1:MCPP:u64:V",
    "B.3.0.99.uweight.1:MaPV:u32:V",
    "B.3.0.100.agg_server_status.1:MGPV:u32:V",
    "B.3.0.101.agg_server_check_status.1:MGPV:u32:V",
    "B.3.0.102.agg_check_status.1:MGPV:u32:V",
    "B.3.0.114.reqbin.1:MCPP:u64:V",
    "B.3.0.115.reqbout.1:MCPP:u64:V",
    "B.3.0.116.resbin.1:MCPP:u64:V",
    "B.3.0.117.resbout.1:MCPP:u64:V",
    "B.3.0.118.cache_hint_hits.1:MCPP:u64:V",
    "B.3.0.119.h2_headers_rcvd.1:MCPV:u64:V",
    "B.3.0.120.h2_data_rcvd.1:MCPV:u64:V",
    "B.3.0.121.h2_settings_rcvd.1:MCPV:u64:V",
    "B.3.0.122.h2_rst_stream_rcvd.1:MCPV:u64:V",
    "B.3.0.123.h2_goaway_rcvd.1:MCPV:u64:V",
    "B.3.0.124.h2_detected_conn_protocol_errors.1:MCPV:u64:V",
    "B.3.0.125.h2_detected_strm_protocol_errors.1:MCPV:u64:V",
    "B.3.0.126.h2_rst_stream_resp.1:MCPV:u64:V",
    "B.3.0.127.h2_goaway_resp.1:MCPV:u64:V",
    "B.3.0.128.h2_open_connections.1:MGPV:u64:V",
    "B.3.0.129.h2_backend_open_streams.1:MGPV:u64:V",
    "B.3.0.130.h2_total_connections.1:MCPV:u64:V",
    "B.3.0.131.h2_backend_total_streams.1:MCPV:u64:V",
    "B.3.0.132.ssl_sess.1:MCPV:u64:V",
    "B.3.0.133.ssl_reused_sess.1:MCPV:u64:V",
    "B.3.0.134.ssl_failed_handshake.1:MCPV:u64:V",
    "B.3.0.135.ssl_ocsp_staple.1:MCPV:u64:V",
    "B.3.0.136.ssl_failed_ocsp_staple.1:MCPV:u64:V",
    "B.3.0.137.h1_open_connections.1:MGPV:u64:V",
    "B.3.0.138.h1_open_streams.1:MGPV:u64:V",
    "B.3.0.139.h1_total_connections.1:MCPV:u64:V",
    "B.3.0.140.h1_total_streams.1:MCPV:u64:V",
    "B.3.0.141.h1_bytes_in.1:MCPV:u64:V",
    "B.3.0.142.h1_bytes_out.1:MCPV:u64:V",
    "B.3.0.143.h1_spliced_bytes_in.1:MCPV:u64:V",
    "B.3.0.144.h1_spliced_bytes_out.1:MCPV:u64:V"
];


const EXP_STAT_HEADER: &str = r#"# pxname,svname,qcur,qmax,scur,smax,slim,stot,bin,bout,dreq,dresp,ereq,econ,eresp,wretr,wredis,status,weight,act,bck,chkfail,chkdown,lastchg,downtime,qlimit,pid,iid,sid,throttle,lbtot,tracked,type,rate,rate_lim,rate_max,check_status,check_code,check_duration,hrsp_1xx,hrsp_2xx,hrsp_3xx,hrsp_4xx,hrsp_5xx,hrsp_other,hanafail,req_rate,req_rate_max,req_tot,cli_abrt,srv_abrt,comp_in,comp_out,comp_byp,comp_rsp,lastsess,last_chk,last_agt,qtime,ctime,rtime,ttime,agent_status,agent_code,agent_duration,check_desc,agent_desc,check_rise,check_fall,check_health,agent_rise,agent_fall,agent_health,addr,cookie,mode,algo,conn_rate,conn_rate_max,conn_tot,intercepted,dcon,dses,wrew,connect,reuse,cache_lookups,cache_hits,srv_icur,src_ilim,qtime_max,ctime_max,rtime_max,ttime_max,eint,idle_conn_cur,safe_conn_cur,used_conn_cur,need_conn_est,uweight,agg_server_status,agg_server_check_status,agg_check_status,srid,sess_other,h1sess,h2sess,h3sess,req_other,h1req,h2req,h3req,proto,priv_idle_cur,reqbin,reqbout,resbin,resbout,cache_hint_hits,-,h2_headers_rcvd,h2_data_rcvd,h2_settings_rcvd,h2_rst_stream_rcvd,h2_goaway_rcvd,h2_detected_conn_protocol_errors,h2_detected_strm_protocol_errors,h2_rst_stream_resp,h2_goaway_resp,h2_open_connections,h2_backend_open_streams,h2_total_connections,h2_backend_total_streams,ssl_sess,ssl_reused_sess,ssl_failed_handshake,ssl_ocsp_staple,ssl_failed_ocsp_staple,h1_open_connections,h1_open_streams,h1_total_connections,h1_total_streams,h1_bytes_in,h1_bytes_out,h1_spliced_bytes_in,h1_spliced_bytes_out,"#;
const EXP_INFO_JSON: &str = r#"[{"field":{"pos":0,"name":"Name"},"processNum":1,"tags":{"origin":"Product","nature":"Output","scope":"Service"},"value":{"type":"str","value":V}},{"field":{"pos":1,"name":"Version"},"processNum":1,"tags":{"origin":"Product","nature":"Output","scope":"Service"},"value":{"type":"str","value":V}},{"field":{"pos":2,"name":"Release_date"},"processNum":1,"tags":{"origin":"Product","nature":"Output","scope":"Service"},"value":{"type":"str","value":V}},{"field":{"pos":3,"name":"Nbthread"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"field":{"pos":4,"name":"Nbproc"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"field":{"pos":5,"name":"Process_num"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":6,"name":"Pid"},"processNum":1,"tags":{"origin":"Status","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":7,"name":"Uptime"},"processNum":1,"tags":{"origin":"Metric","nature":"Duration","scope":"Process"},"value":{"type":"str","value":V}},{"field":{"pos":8,"name":"Uptime_sec"},"processNum":1,"tags":{"origin":"Metric","nature":"Duration","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":9,"name":"Memmax_MB"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":10,"name":"PoolAlloc_MB"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":11,"name":"PoolUsed_MB"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":12,"name":"PoolFailed"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":13,"name":"Ulimit-n"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":14,"name":"Maxsock"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":15,"name":"Maxconn"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":16,"name":"Hard_maxconn"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":17,"name":"CurrConns"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":18,"name":"CumConns"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":19,"name":"CumReq"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":20,"name":"MaxSslConns"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":21,"name":"CurrSslConns"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":22,"name":"CumSslConns"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":23,"name":"Maxpipes"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":24,"name":"PipesUsed"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":25,"name":"PipesFree"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":26,"name":"ConnRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":27,"name":"ConnRateLimit"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":28,"name":"MaxConnRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":29,"name":"SessRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":30,"name":"SessRateLimit"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":31,"name":"MaxSessRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":32,"name":"SslRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":33,"name":"SslRateLimit"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":34,"name":"MaxSslRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":35,"name":"SslFrontendKeyRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":36,"name":"SslFrontendMaxKeyRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":37,"name":"SslFrontendSessionReuse_pct"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":38,"name":"SslBackendKeyRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":39,"name":"SslBackendMaxKeyRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":40,"name":"SslCacheLookups"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":41,"name":"SslCacheMisses"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":42,"name":"CompressBpsIn"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":43,"name":"CompressBpsOut"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":44,"name":"CompressBpsRateLim"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":45,"name":"ZlibMemUsage"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":46,"name":"MaxZlibMemUsage"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":47,"name":"Tasks"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":48,"name":"Run_queue"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":49,"name":"Idle_pct"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":50,"name":"node"},"processNum":1,"tags":{"origin":"Config","nature":"Output","scope":"Service"},"value":{"type":"str","value":V}},{"field":{"pos":52,"name":"Stopping"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":53,"name":"Jobs"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":54,"name":"Unstoppable Jobs"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":55,"name":"Listeners"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":56,"name":"ActivePeers"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":57,"name":"ConnectedPeers"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":58,"name":"DroppedLogs"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":59,"name":"BusyPolling"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":60,"name":"FailedResolutions"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":61,"name":"TotalBytesOut"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"field":{"pos":62,"name":"TotalSplicedBytesOut"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"field":{"pos":63,"name":"BytesOutRate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u64","value":V}},{"field":{"pos":64,"name":"DebugCommandsIssued"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":65,"name":"CumRecvLogs"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":66,"name":"Build info"},"processNum":1,"tags":{"origin":"Product","nature":"Output","scope":"Service"},"value":{"type":"str","value":V}},{"field":{"pos":67,"name":"Memmax_bytes"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":68,"name":"PoolAlloc_bytes"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"field":{"pos":69,"name":"PoolUsed_bytes"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"field":{"pos":70,"name":"Start_time_sec"},"processNum":1,"tags":{"origin":"Metric","nature":"Duration","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":71,"name":"Tainted"},"processNum":1,"tags":{"origin":"Status","nature":"Gauge","scope":"Process"},"value":{"type":"str","value":V}},{"field":{"pos":72,"name":"TotalWarnings"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":73,"name":"MaxconnReached"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":74,"name":"BootTime_ms"},"processNum":1,"tags":{"origin":"Metric","nature":"Duration","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":75,"name":"Niced_tasks"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":76,"name":"CurrStreams"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"field":{"pos":77,"name":"CumStreams"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"field":{"pos":78,"name":"BlockedTrafficWarnings"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"field":{"pos":79,"name":"PatternsAdded"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"field":{"pos":80,"name":"PatternsFreed"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"field":{"pos":81,"name":"NbThreadGroups"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"field":{"pos":83,"name":"Worker_id"},"processNum":1,"tags":{"origin":"Config","nature":"Output","scope":"Service"},"value":{"type":"str","value":V}}]
"#;
const EXP_STAT_JSON: &str = r#"[[{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":0,"name":"pxname"},"processNum":1,"tags":{"origin":"Key","nature":"Name","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":1,"name":"svname"},"processNum":1,"tags":{"origin":"Key","nature":"Name","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":4,"name":"scur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":5,"name":"smax"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":6,"name":"slim"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":7,"name":"stot"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":8,"name":"bin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":9,"name":"bout"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":10,"name":"dreq"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":11,"name":"dresp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":12,"name":"ereq"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":17,"name":"status"},"processNum":1,"tags":{"origin":"Status","nature":"Gauge","scope":"Process"},"value":{"type":"str","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":26,"name":"pid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":27,"name":"iid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":28,"name":"sid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":32,"name":"type"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":33,"name":"rate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":34,"name":"rate_lim"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":35,"name":"rate_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":39,"name":"hrsp_1xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":40,"name":"hrsp_2xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":41,"name":"hrsp_3xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":42,"name":"hrsp_4xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":43,"name":"hrsp_5xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":44,"name":"hrsp_other"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":46,"name":"req_rate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":47,"name":"req_rate_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":48,"name":"req_tot"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":51,"name":"comp_in"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":52,"name":"comp_out"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":53,"name":"comp_byp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":54,"name":"comp_rsp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":75,"name":"mode"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":77,"name":"conn_rate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":78,"name":"conn_rate_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":79,"name":"conn_tot"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":80,"name":"intercepted"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":81,"name":"dcon"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":82,"name":"dses"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":83,"name":"wrew"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":86,"name":"cache_lookups"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":87,"name":"cache_hits"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":94,"name":"eint"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":104,"name":"sess_other"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":105,"name":"h1sess"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":106,"name":"h2sess"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":107,"name":"h3sess"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":108,"name":"req_other"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":109,"name":"h1req"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":110,"name":"h2req"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":111,"name":"h3req"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":114,"name":"reqbin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":115,"name":"reqbout"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":116,"name":"resbin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":117,"name":"resbout"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":118,"name":"cache_hint_hits"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":119,"name":"h2_headers_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":120,"name":"h2_data_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":121,"name":"h2_settings_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":122,"name":"h2_rst_stream_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":123,"name":"h2_goaway_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":124,"name":"h2_detected_conn_protocol_errors"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":125,"name":"h2_detected_strm_protocol_errors"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":126,"name":"h2_rst_stream_resp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":127,"name":"h2_goaway_resp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":128,"name":"h2_open_connections"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":129,"name":"h2_backend_open_streams"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":130,"name":"h2_total_connections"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":131,"name":"h2_backend_total_streams"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":132,"name":"ssl_sess"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":133,"name":"ssl_reused_sess"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":134,"name":"ssl_failed_handshake"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":135,"name":"ssl_ocsp_staple"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":136,"name":"ssl_failed_ocsp_staple"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":137,"name":"h1_open_connections"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":138,"name":"h1_open_streams"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":139,"name":"h1_total_connections"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":140,"name":"h1_total_streams"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":141,"name":"h1_bytes_in"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":142,"name":"h1_bytes_out"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":143,"name":"h1_spliced_bytes_in"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Frontend","proxyId":2,"id":0,"field":{"pos":144,"name":"h1_spliced_bytes_out"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}}],[{"objType":"Server","proxyId":3,"id":1,"field":{"pos":0,"name":"pxname"},"processNum":1,"tags":{"origin":"Key","nature":"Name","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":1,"name":"svname"},"processNum":1,"tags":{"origin":"Key","nature":"Name","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":2,"name":"qcur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":3,"name":"qmax"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":4,"name":"scur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":5,"name":"smax"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":7,"name":"stot"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":8,"name":"bin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":9,"name":"bout"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":11,"name":"dresp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":13,"name":"econ"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":14,"name":"eresp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":15,"name":"wretr"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":16,"name":"wredis"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":17,"name":"status"},"processNum":1,"tags":{"origin":"Status","nature":"Gauge","scope":"Process"},"value":{"type":"str","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":18,"name":"weight"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":19,"name":"act"},"processNum":1,"tags":{"origin":"Status","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":20,"name":"bck"},"processNum":1,"tags":{"origin":"Status","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":23,"name":"lastchg"},"processNum":1,"tags":{"origin":"Metric","nature":"Age","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":26,"name":"pid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":27,"name":"iid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":28,"name":"sid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":30,"name":"lbtot"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":32,"name":"type"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":33,"name":"rate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":35,"name":"rate_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":39,"name":"hrsp_1xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":40,"name":"hrsp_2xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":41,"name":"hrsp_3xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":42,"name":"hrsp_4xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":43,"name":"hrsp_5xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":44,"name":"hrsp_other"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":48,"name":"req_tot"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":49,"name":"cli_abrt"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":50,"name":"srv_abrt"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":55,"name":"lastsess"},"processNum":1,"tags":{"origin":"Metric","nature":"Age","scope":"Process"},"value":{"type":"s32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":58,"name":"qtime"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":59,"name":"ctime"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":60,"name":"rtime"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":61,"name":"ttime"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":73,"name":"addr"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":75,"name":"mode"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":83,"name":"wrew"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":84,"name":"connect"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":85,"name":"reuse"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":88,"name":"srv_icur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":90,"name":"qtime_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":91,"name":"ctime_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":92,"name":"rtime_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":93,"name":"ttime_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":94,"name":"eint"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":95,"name":"idle_conn_cur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":96,"name":"safe_conn_cur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":97,"name":"used_conn_cur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":98,"name":"need_conn_est"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":99,"name":"uweight"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":103,"name":"srid"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":113,"name":"priv_idle_cur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":114,"name":"reqbin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":115,"name":"reqbout"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":116,"name":"resbin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":117,"name":"resbout"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":132,"name":"ssl_sess"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":133,"name":"ssl_reused_sess"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":134,"name":"ssl_failed_handshake"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":135,"name":"ssl_ocsp_staple"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Server","proxyId":3,"id":1,"field":{"pos":136,"name":"ssl_failed_ocsp_staple"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}}],[{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":0,"name":"pxname"},"processNum":1,"tags":{"origin":"Key","nature":"Name","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":1,"name":"svname"},"processNum":1,"tags":{"origin":"Key","nature":"Name","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":2,"name":"qcur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":3,"name":"qmax"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":4,"name":"scur"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":5,"name":"smax"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":6,"name":"slim"},"processNum":1,"tags":{"origin":"Config","nature":"Limit","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":7,"name":"stot"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":8,"name":"bin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":9,"name":"bout"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":10,"name":"dreq"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":11,"name":"dresp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":13,"name":"econ"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":14,"name":"eresp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":15,"name":"wretr"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":16,"name":"wredis"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":17,"name":"status"},"processNum":1,"tags":{"origin":"Status","nature":"Gauge","scope":"Process"},"value":{"type":"str","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":18,"name":"weight"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":19,"name":"act"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":20,"name":"bck"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":22,"name":"chkdown"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":23,"name":"lastchg"},"processNum":1,"tags":{"origin":"Metric","nature":"Age","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":24,"name":"downtime"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":26,"name":"pid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":27,"name":"iid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":28,"name":"sid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":30,"name":"lbtot"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":32,"name":"type"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":33,"name":"rate"},"processNum":1,"tags":{"origin":"Metric","nature":"Rate","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":35,"name":"rate_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":39,"name":"hrsp_1xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":40,"name":"hrsp_2xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":41,"name":"hrsp_3xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":42,"name":"hrsp_4xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":43,"name":"hrsp_5xx"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":44,"name":"hrsp_other"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":48,"name":"req_tot"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":49,"name":"cli_abrt"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":50,"name":"srv_abrt"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":51,"name":"comp_in"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":52,"name":"comp_out"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":53,"name":"comp_byp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":54,"name":"comp_rsp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":55,"name":"lastsess"},"processNum":1,"tags":{"origin":"Metric","nature":"Age","scope":"Process"},"value":{"type":"s32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":58,"name":"qtime"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":59,"name":"ctime"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":60,"name":"rtime"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":61,"name":"ttime"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":75,"name":"mode"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":76,"name":"algo"},"processNum":1,"tags":{"origin":"Config","nature":"Gauge","scope":"Service"},"value":{"type":"str","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":83,"name":"wrew"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":84,"name":"connect"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":85,"name":"reuse"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":86,"name":"cache_lookups"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":87,"name":"cache_hits"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":90,"name":"qtime_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":91,"name":"ctime_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":92,"name":"rtime_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":93,"name":"ttime_max"},"processNum":1,"tags":{"origin":"Metric","nature":"Max","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":94,"name":"eint"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":99,"name":"uweight"},"processNum":1,"tags":{"origin":"Metric","nature":"Avg","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":100,"name":"agg_server_status"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":101,"name":"agg_server_check_status"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":102,"name":"agg_check_status"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u32","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":114,"name":"reqbin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":115,"name":"reqbout"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":116,"name":"resbin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":117,"name":"resbout"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":118,"name":"cache_hint_hits"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":119,"name":"h2_headers_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":120,"name":"h2_data_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":121,"name":"h2_settings_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":122,"name":"h2_rst_stream_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":123,"name":"h2_goaway_rcvd"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":124,"name":"h2_detected_conn_protocol_errors"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":125,"name":"h2_detected_strm_protocol_errors"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":126,"name":"h2_rst_stream_resp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":127,"name":"h2_goaway_resp"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":128,"name":"h2_open_connections"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":129,"name":"h2_backend_open_streams"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":130,"name":"h2_total_connections"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":131,"name":"h2_backend_total_streams"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":132,"name":"ssl_sess"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":133,"name":"ssl_reused_sess"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":134,"name":"ssl_failed_handshake"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":135,"name":"ssl_ocsp_staple"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":136,"name":"ssl_failed_ocsp_staple"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":137,"name":"h1_open_connections"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":138,"name":"h1_open_streams"},"processNum":1,"tags":{"origin":"Metric","nature":"Gauge","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":139,"name":"h1_total_connections"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":140,"name":"h1_total_streams"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":141,"name":"h1_bytes_in"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":142,"name":"h1_bytes_out"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":143,"name":"h1_spliced_bytes_in"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}},{"objType":"Backend","proxyId":3,"id":0,"field":{"pos":144,"name":"h1_spliced_bytes_out"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":V}}]]

"#;
