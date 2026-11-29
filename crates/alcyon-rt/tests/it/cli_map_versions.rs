// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Versioned map/ACL updates over the stats socket (reg-test
//! `http-rules/cli_acl_map.vtc`): `prepare`, `add/show/clear` with `@<ver>`,
//! `commit`, and `get acl`.
//!
//! Both lists are empty at start. Entries added to a prepared version are
//! invisible to requests until `commit`, which makes the version current
//! *atomically* and replaces (does not merge) the previous contents, purges
//! the older generations, and leaves the committed generation's node in place
//! (a later `show @<ver>` still lists it). `clear` purges only the reference's
//! *oldest* generation node (`pat_ref_purge_range` walks the nodes in order and
//! stops at the first one outside its range), an emptied node still counting.
//! The measured error answers are inlined: a commit of an unknown or already
//! committed version, an add of a future version, the identifier-missing and
//! usage answers, and the `@<ver>` token on `get`/`set`/`del`, which do not
//! parse it (it is an unknown identifier).
//!
//! All expected values were measured on `HAProxy 3.5-dev11` (2026-11-21). Set
//! `T281_ORACLE=/path/to/haproxy` to run these against `HAProxy`: it passes all.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Stdio};
use std::time::Duration;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct P {
    child: Child,
    fe: SocketAddr,
    sock: std::path::PathBuf,
    cfg: std::path::PathBuf,
    err: std::path::PathBuf,
}

impl Drop for P {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
        let _ = std::fs::remove_file(&self.err);
    }
}

fn start() -> P {
    let tag = format!("alcyon_cli_map_versions_{:x}_{}", std::process::id(), common::reserve_port());
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("{tag}.sock"));
    let cfg = std::env::temp_dir().join(format!("{tag}.cfg"));
    let err = std::env::temp_dir().join(format!("{tag}.err"));
    // Lines 10 and 12 below are the `-f virt@cliacl` and `map(virt@climap)`
    // lines, named by the listing answers.
    let text = format!(
        "global\n\
         \x20 stats socket {sock} mode 600 level admin\n\
         defaults\n\
         \x20 mode http\n\
         \x20 timeout connect 5s\n\
         \x20 timeout client  5s\n\
         \x20 timeout server  5s\n\
         frontend fe\n\
         \x20 bind {fe}\n\
         \x20 acl known url_param(q) -f virt@cliacl\n\
         \x20 http-request set-var(txn.acl) str(yes) if known\n\
         \x20 http-request set-var(txn.map) url_param(q),map(virt@climap)\n\
         \x20 http-request return status 200\n\
         \x20 http-after-response set-header x-acl \"%[var(txn.acl)]\"\n\
         \x20 http-after-response set-header x-map \"%[var(txn.map)]\"\n",
        sock = sock.display(),
        fe = fe,
    );
    std::fs::write(&cfg, &text).expect("write config");
    let mut errf = std::fs::File::create(&err).expect("err file");
    let child = common::alcyon_command(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::from(errf))
        .spawn()
        .expect("spawn proxy");
    assert!(
        common::wait_listening(fe),
        "proxy never listened (config:\n{text}\nstderr:\n{})",
        std::fs::read_to_string(&err).unwrap_or_default()
    );
    P { child, fe, sock, cfg, err }
}

fn cli(p: &P, cmd: &str) -> String {
    let mut s = UnixStream::connect(&p.sock).expect("connect to stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("read timeout");
    let _ = s.write_all(format!("{cmd}\n").as_bytes());
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// The `key [value]` lines of a `show map|acl <ref>` answer, entry ids dropped.
fn entries(p: &P, cmd: &str) -> Vec<String> {
    let out = cli(p, cmd);
    out.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (id, rest) = l.split_once(' ').unwrap_or((l, ""));
            assert!(
                id.starts_with("0x") && id[2..].chars().all(|c| c.is_ascii_hexdigit()),
                "entry id in {l:?}"
            );
            rest.to_string()
        })
        .collect()
}

/// The `(x-acl, x-map)` header pair of `GET /?q=<q>` (present, possibly empty).
fn hit(p: &P, q: &str) -> (Option<String>, Option<String>) {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    let _ = c.write_all(
        format!("GET /?q={q} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    let text = String::from_utf8_lossy(&got);
    let h = |n: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(n).map(|v| v.trim_start_matches(':').trim().to_string()))
    };
    (h("x-acl"), h("x-map"))
}

#[test]
fn the_reg_test_sequence_and_the_measured_errors() {
    let p = start();
    let cfg = p.cfg.display().to_string();

    // Both lists are empty at start.
    assert_eq!(
        cli(&p, "show map"),
        format!(
            "# id (file) description\n\
             2 (virt@climap) pattern loaded from file 'virt@climap' \
             used by map at file '{cfg}' line 12. curr_ver=0 next_ver=0 entry_cnt=0\n\n"
        )
    );
    let show_acl = cli(&p, "show acl");
    assert!(
        show_acl.lines().any(|l| l == &format!(
            "0 (virt@cliacl) pattern loaded from file 'virt@cliacl' \
             used by acl at file '{cfg}' line 10. curr_ver=0 next_ver=0 entry_cnt=0"
        )),
        "{show_acl:?}"
    );
    assert_eq!(hit(&p, "one"), (Some(String::new()), Some(String::new())));

    assert_eq!(cli(&p, "add map virt@climap one first"), "\n");
    assert_eq!(cli(&p, "add acl virt@cliacl one"), "\n");
    assert_eq!(entries(&p, "show map virt@climap"), ["one first"]);
    assert_eq!(entries(&p, "show acl virt@cliacl"), ["one"]);
    assert_eq!(
        cli(&p, "get map virt@climap one"),
        "type=str, case=sensitive, found=yes, idx=tree, key=\"one\", value=\"first\", type=\"str\"\n\n"
    );
    assert_eq!(
        cli(&p, "get acl virt@cliacl one"),
        "type=str, case=sensitive, match=yes, idx=tree, pattern=\"one\"\n\n"
    );
    assert_eq!(cli(&p, "get map virt@climap two"), "type=str, case=sensitive, found=no\n\n");
    assert_eq!(cli(&p, "get acl virt@cliacl two"), "type=str, case=sensitive, match=no\n\n");
    assert_eq!(hit(&p, "one"), (Some("yes".into()), Some("first".into())));

    assert_eq!(cli(&p, "set map virt@climap one second"), "\n");
    assert_eq!(
        cli(&p, "get map virt@climap one"),
        "type=str, case=sensitive, found=yes, idx=tree, key=\"one\", value=\"second\", type=\"str\"\n\n"
    );

    assert_eq!(cli(&p, "prepare map virt@climap"), "New version created: 1\n\n");
    assert_eq!(cli(&p, "add map @1 virt@climap two third"), "\n");
    assert_eq!(entries(&p, "show map @1 virt@climap"), ["two third"]);
    assert_eq!(entries(&p, "show map virt@climap"), ["one second"]);
    // The list form counts the entries of every generation, not only the current one.
    assert!(
        cli(&p, "show map").contains("curr_ver=0 next_ver=1 entry_cnt=2"),
        "prepared entries count in the list form: {:?}",
        cli(&p, "show map")
    );

    assert_eq!(cli(&p, "prepare acl virt@cliacl"), "New version created: 1\n\n");
    assert_eq!(cli(&p, "add acl @1 virt@cliacl two"), "\n");
    assert_eq!(entries(&p, "show acl @1 virt@cliacl"), ["two"]);
    assert_eq!(entries(&p, "show acl virt@cliacl"), ["one"]);

    // Not committed yet: requests still see the old contents.
    assert_eq!(hit(&p, "two"), (Some(String::new()), Some(String::new())));
    assert_eq!(hit(&p, "one"), (Some("yes".into()), Some("second".into())));

    assert_eq!(cli(&p, "commit map @1 virt@climap"), "\n");
    assert_eq!(cli(&p, "commit acl @1 virt@cliacl"), "\n");
    assert_eq!(entries(&p, "show map virt@climap"), ["two third"]);
    assert_eq!(entries(&p, "show acl virt@cliacl"), ["two"]);
    // The committed version's node survives its commit.
    assert_eq!(entries(&p, "show map @1 virt@climap"), ["two third"]);
    assert_eq!(entries(&p, "show acl @1 virt@cliacl"), ["two"]);

    // The commit replaced the contents, it did not merge them.
    assert_eq!(hit(&p, "one"), (Some(String::new()), Some(String::new())));
    assert_eq!(hit(&p, "two"), (Some("yes".into()), Some("third".into())));

    assert_eq!(cli(&p, "del map virt@climap two"), "\n");
    assert_eq!(cli(&p, "get map virt@climap two"), "type=str, case=sensitive, found=no\n\n");
    assert_eq!(cli(&p, "add acl virt@cliacl three"), "\n");
    assert_eq!(cli(&p, "del acl virt@cliacl two"), "\n");
    assert_eq!(entries(&p, "show acl virt@cliacl"), ["three"]);
    assert_eq!(cli(&p, "clear acl virt@cliacl"), "\n");
    assert_eq!(cli(&p, "show acl virt@cliacl"), "\n");
    assert_eq!(cli(&p, "del map virt@climap nosuchkey"), "Key not found.\n\n");
    assert_eq!(hit(&p, "two"), (Some(String::new()), Some(String::new())));

    // The error answers, measured on the oracle.
    assert_eq!(cli(&p, "commit map @1 virt@climap"), "Version number out of range.\n\n");
    assert_eq!(cli(&p, "prepare map virt@climap"), "New version created: 2\n\n");
    assert_eq!(cli(&p, "prepare map virt@climap"), "New version created: 3\n\n");
    assert_eq!(cli(&p, "commit map @2 virt@climap"), "\n");
    assert!(
        cli(&p, "show map").contains("curr_ver=2 next_ver=3 entry_cnt=0"),
        "prepared version 3 must still be listed after committing 2: {:?}",
        cli(&p, "show map")
    );
    assert_eq!(cli(&p, "commit map @99 virt@climap"), "Version number out of range.\n\n");
    assert_eq!(cli(&p, "commit map @0 virt@climap"), "Version number out of range.\n\n");
    assert_eq!(
        cli(&p, "add map @99 virt@climap x y"),
        "Version number in the future, please use 'prepare map' before.\n\n"
    );
    assert_eq!(cli(&p, "clear map @99 virt@climap"), "\n");
    assert_eq!(cli(&p, "show map @99 virt@climap"), "\n");
    assert_eq!(
        cli(&p, "get map @1 virt@climap one"),
        "Unknown map identifier. Please use #<id> or <file>.\n\n"
    );
    assert_eq!(
        cli(&p, "del map @1 virt@climap one"),
        "Unknown map identifier. Please use #<id> or <file>.\n\n"
    );
    assert_eq!(
        cli(&p, "set map @1 virt@climap one x"),
        "Unknown map identifier. Please use #<id> or <file>.\n\n"
    );
    assert_eq!(cli(&p, "commit map virt@climap"), "Missing version number.\n\n");
    assert_eq!(
        cli(&p, "commit map @1 nosuchmap"),
        "Unknown map identifier. Please use #<id> or <file>.\n\n"
    );
    assert_eq!(
        cli(&p, "prepare map nosuchmap"),
        "Unknown map identifier. Please use #<id> or <file>.\n\n"
    );
    assert_eq!(
        cli(&p, "show map @1"),
        "Unknown map identifier. Please use #<id> or <file>.\n\n"
    );
    assert_eq!(
        cli(&p, "commit acl @1 virt@climap"),
        "Unknown ACL identifier. Please use #<id> or <file>.\n\n"
    );
    // `clear` purges only the reference's oldest generation node: a resurrected
    // older node makes a plain `clear` a no-op for the current table...
    assert_eq!(cli(&p, "add map virt@climap curk curv"), "\n");
    assert_eq!(
        cli(&p, "get map virt@climap curk"),
        "type=str, case=sensitive, found=yes, idx=tree, key=\"curk\", value=\"curv\", type=\"str\"\n\n"
    );
    assert_eq!(cli(&p, "add map @0 virt@climap old1 v"), "\n");
    assert_eq!(entries(&p, "show map @0 virt@climap"), ["old1 v"]);
    assert_eq!(cli(&p, "clear map virt@climap"), "\n");
    // ...the current table keeps its entries, and only the oldest node is cleared.
    assert_eq!(
        cli(&p, "get map virt@climap curk"),
        "type=str, case=sensitive, found=yes, idx=tree, key=\"curk\", value=\"curv\", type=\"str\"\n\n"
    );
    assert_eq!(entries(&p, "show map virt@climap"), ["curk curv"]);
    assert_eq!(cli(&p, "clear map @0 virt@climap"), "\n");
    assert_eq!(cli(&p, "show map @0 virt@climap"), "\n");
    assert_eq!(cli(&p, "commit map @3 virt@climap"), "\n");
    assert!(cli(&p, "show map").contains("curr_ver=3 next_ver=3 entry_cnt=0"));
    assert_eq!(hit(&p, "one"), (Some(String::new()), Some(String::new())));
    assert_eq!(cli(&p, "get map virt@climap curk"), "type=str, case=sensitive, found=no\n\n");

    // An emptied node still blocks the purge of the newer ones: `add` + `del` leaves
    // generation 1's node in place (the ACL's current table was cleared above), so a
    // `clear` of generation 2 is a no-op until the oldest node is cleared itself.
    assert_eq!(cli(&p, "add acl virt@cliacl x"), "\n");
    assert_eq!(cli(&p, "del acl virt@cliacl x"), "\n");
    assert_eq!(cli(&p, "prepare acl virt@cliacl"), "New version created: 2\n\n");
    assert_eq!(cli(&p, "add acl @2 virt@cliacl t"), "\n");
    assert_eq!(cli(&p, "clear acl @2 virt@cliacl"), "\n");
    assert_eq!(entries(&p, "show acl @2 virt@cliacl"), ["t"]);
    assert_eq!(cli(&p, "clear acl virt@cliacl"), "\n");
    assert_eq!(cli(&p, "show acl virt@cliacl"), "\n");
    assert_eq!(cli(&p, "get acl virt@cliacl t"), "type=str, case=sensitive, match=no\n\n");
    assert_eq!(entries(&p, "show acl @2 virt@cliacl"), ["t"]);
    assert_eq!(cli(&p, "commit acl @2 virt@cliacl"), "\n");
    assert_eq!(
        cli(&p, "get acl virt@cliacl t"),
        "type=str, case=sensitive, match=yes, idx=tree, pattern=\"t\"\n\n"
    );
    assert_eq!(entries(&p, "show acl virt@cliacl"), ["t"]);

    // The identifier-missing and usage errors, word for word.
    assert_eq!(cli(&p, "clear acl"), "Missing ACL identifier.\n\n");
    assert_eq!(cli(&p, "clear map"), "Missing map identifier.\n\n");
    assert_eq!(cli(&p, "clear acl @3"), "Missing ACL identifier.\n\n");
    assert_eq!(cli(&p, "clear map @3"), "Missing map identifier.\n\n");
    assert_eq!(cli(&p, "prepare acl"), "Unknown ACL identifier. Please use #<id> or <file>.\n\n");
    assert_eq!(cli(&p, "prepare map"), "Unknown map identifier. Please use #<id> or <file>.\n\n");
    assert_eq!(cli(&p, "commit acl @5"), "Missing ACL identifier.\n\n");
    assert_eq!(cli(&p, "commit map @5"), "Missing map identifier.\n\n");
    assert_eq!(cli(&p, "get acl"), "Missing ACL identifier and/or key.\n\n");
    assert_eq!(cli(&p, "get map"), "Missing map identifier and/or key.\n\n");
    assert_eq!(cli(&p, "del acl"), "This command expects two parameters: ACL identifier and key.\n\n");
    assert_eq!(cli(&p, "del map"), "This command expects two parameters: map identifier and key.\n\n");

    // An `@<ver>` that names the current generation is a plain add to it.
    assert_eq!(cli(&p, "add acl @2 virt@cliacl x2"), "\n");
    assert_eq!(
        cli(&p, "get acl virt@cliacl x2"),
        "type=str, case=sensitive, match=yes, idx=tree, pattern=\"x2\"\n\n"
    );

    // A `commit` of a version whose entries were `clear`ed makes its (now empty)
    // generation the current one, and drops nothing else.
    assert_eq!(cli(&p, "prepare map virt@climap"), "New version created: 4\n\n");
    assert_eq!(cli(&p, "add map @4 virt@climap a b"), "\n");
    assert_eq!(cli(&p, "prepare map virt@climap"), "New version created: 5\n\n");
    assert_eq!(cli(&p, "clear map @4 virt@climap"), "\n");
    assert_eq!(cli(&p, "commit map @4 virt@climap"), "\n");
    assert_eq!(cli(&p, "get map virt@climap a"), "type=str, case=sensitive, found=no\n\n");
    assert_eq!(cli(&p, "get map virt@climap curk"), "type=str, case=sensitive, found=no\n\n");
    assert!(
        cli(&p, "show map").contains("curr_ver=4 next_ver=5 entry_cnt=0"),
        "{:?}",
        cli(&p, "show map")
    );

    // A payload into a prepared version applies to that version only; a future
    // version refuses before any of it is applied.
    assert_eq!(cli(&p, "add map @5 virt@climap <<\npk pv\n\n"), "\n");
    assert_eq!(entries(&p, "show map @5 virt@climap"), ["pk pv"]);
    assert_eq!(cli(&p, "get map virt@climap pk"), "type=str, case=sensitive, found=no\n\n");
    assert_eq!(
        cli(&p, "add map @9 virt@climap <<\nqk qv\n\n"),
        "Version number in the future, please use 'prepare map' before.\n\n"
    );

    // A non-number after `@` parses to zero, as `HAProxy`'s `str2uic` does.
    assert_eq!(cli(&p, "show map @x virt@climap"), "\n");
    assert_eq!(
        cli(&p, "get acl nosuchacl one"),
        "Unknown ACL identifier. Please use #<id> or <file>.\n\n"
    );
}
