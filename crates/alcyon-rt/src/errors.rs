// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The last invalid request and response of each proxy, for `show errors`
//! (`proxy_capture_error`, `h1_capture_bad_message`, `cli_parse_show_errors`
//! in HAProxy; case C0233).
//!
//! A refusal takes one snapshot per proxy and direction, at most one
//! buffer's size, and only on the error path: the request side stashes a
//! [`RawCapture`] in a thread-local from `TcpSession::fail_request` and
//! [`capture_request`] drains it in the engine's `advance_entry` pass, which
//! has the route; the response side captures directly in the engine, which
//! has the route there. Nothing is allocated per connection or per request
//! on the good path, and the slots themselves are made on the first error
//! (in `ProxyIdInfo::errors`, like the transaction counters).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// The number of snapshots captured so far (`error_snapshot_id`): also the
/// `event #` of the next one, 0-based. The header prints the value after
/// the increment, as HAProxy does.
static SNAPSHOT_ID: AtomicU32 = AtomicU32::new(0);

/// A refused message, before the engine knows which proxy it belongs to.
pub struct RawCapture {
    pub buf: Box<[u8]>,
    pub buf_size: usize,
    pub buf_err: usize,
    pub state_name: &'static str,
    pub state_num: u8,
    pub src: Option<SocketAddr>,
}

/// The last invalid request or response of one proxy.
#[derive(Debug)]
pub struct ErrorSnapshot {
    pub when: SystemTime,
    pub ev_id: u32,
    pub proxy: Box<str>,
    pub proxy_iid: u32,
    /// The other end: the backend for a request, the frontend for a
    /// response. `None` when the connection was not running yet (HAProxy
    /// prints `<NONE> (#-1)`).
    pub other: Option<(Box<str>, u32)>,
    /// The server the response came from. `None` for requests.
    pub server: Option<(Box<str>, u32)>,
    pub src: Option<SocketAddr>,
    pub buf: Box<[u8]>,
    pub buf_size: usize,
    pub buf_err: usize,
    pub state_name: &'static str,
    pub state_num: u8,
}

/// One snapshot per direction; made on the first refusal.
#[derive(Debug, Default)]
pub struct ErrorSlots {
    pub req: Option<ErrorSnapshot>,
    pub rep: Option<ErrorSnapshot>,
}

thread_local! {
    static PENDING: std::cell::RefCell<Option<RawCapture>> = const { std::cell::RefCell::new(None) };
    /// Whether `PENDING` holds one: all a pass that refused nothing reads.
    static STASHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Stashes a request capture until the engine's `advance_entry` pass drains
/// it with the route. Error path only.
#[cold]
#[inline(never)]
pub(crate) fn stash(raw: RawCapture) {
    PENDING.with(|p| *p.borrow_mut() = Some(raw));
    STASHED.set(true);
}

/// Drains a request capture stashed by `TcpSession::fail_request` and stores
/// it on the frontend of `proxy_idx`. One thread-local flag is read per pass when
/// nothing was refused.
#[inline]
pub fn capture_request(proxies: &crate::table::Table, proxy_idx: usize) {
    if STASHED.get() {
        publish_stashed(proxies, proxy_idx);
    }
}

#[cold]
#[inline(never)]
fn publish_stashed(proxies: &crate::table::Table, proxy_idx: usize) {
    STASHED.set(false);
    let Some(raw) = PENDING.with(|p| p.borrow_mut().take()) else { return };
    let Some(proxy) = proxies.get(proxy_idx) else { return };
    publish(proxy, raw, None, None, false);
}

/// Captures an invalid response on the backend `be_idx`, from the frontend
/// `fe_idx` and the server `route` picked. Error path only.
#[cold]
#[inline(never)]
pub fn capture_response(proxies: &crate::table::Table, be_idx: usize, fe_idx: usize, route: &crate::engine::Route, raw: RawCapture) {
    let Some(be) = proxies.get(be_idx) else { return };
    let other = proxies.get(fe_idx).map(|p| (p.name.clone().into_boxed_str(), p.ids.iid));
    let server = route.target_server_idx.and_then(|i| {
        proxies.get(route.srv_backend_idx).map(|p| {
            let name = p
                .srv_set()
                .name_at(i)
                .map(Box::from)
                .unwrap_or_else(|| p.srv_set().addr_at(i).to_string().into_boxed_str());  // covercheck: waived C-BATCH1221-challenge-defensive-residue
            (name, p.server_puid(i))
        })
    });
    publish(be, raw, other, server, true);
}

fn publish(proxy: &crate::engine::Proxy, raw: RawCapture, other: Option<(Box<str>, u32)>, server: Option<(Box<str>, u32)>, response: bool) {
    let snap = ErrorSnapshot {
        when: SystemTime::now(),
        ev_id: SNAPSHOT_ID.fetch_add(1, Ordering::Relaxed),
        proxy: proxy.name.clone().into_boxed_str(),
        proxy_iid: proxy.ids.iid,
        other,
        server,
        src: raw.src,
        buf: raw.buf,
        buf_size: raw.buf_size,
        buf_err: raw.buf_err,
        state_name: raw.state_name,
        state_num: raw.state_num,
    };
    let slots = proxy
        .ids
        .errors
        .get_or_init(|| Mutex::new(ErrorSlots::default()));
    if let Ok(mut g) = slots.lock() {
        if response {
            g.rep = Some(snap);
        } else {
            g.req = Some(snap);
        }
    }
}

/// Which direction(s) `show errors` prints.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Only {
    Both,
    Request,
    Response,
}

/// The `show errors` output (without the terminating blank line the applet
/// appends): the header with the number captured, then one entry per
/// snapshot, in declaration order, request before response. `filter` is an
/// `iid` (`< 0` for all proxies); `None` is all proxies.
#[must_use]
pub fn show(proxies: &crate::table::Table, filter: Option<i32>, only: Only) -> String {
    let mut out = format!(
        "Total events captured on [{}] : {}\n",
        stamp(SystemTime::now()),
        SNAPSHOT_ID.load(Ordering::Relaxed)
    );
    for proxy in proxies.iter() {
        if !filter.map_or(true, |iid| iid < 0 || proxy.ids.iid as i32 == iid) {
            continue;
        }
        let Some(slots) = proxy.ids.errors.get() else { continue };
        let Ok(g) = slots.lock() else { continue };
        if only != Only::Response {
            if let Some(snap) = &g.req {
                render_entry(&mut out, snap, false);
            }
        }
        if only != Only::Request {
            if let Some(snap) = &g.rep {
                render_entry(&mut out, snap, true);
            }
        }
    }
    out
}

fn render_entry(out: &mut String, snap: &ErrorSnapshot, response: bool) {
    let (head, other_label) = if response {
        (format!("backend {} (#{})", snap.proxy, snap.proxy_iid), "frontend")
    } else {
        (format!("frontend {} (#{})", snap.proxy, snap.proxy_iid), "backend")
    };
    let kind = if response { "invalid response" } else { "invalid request" };
    out.push_str(&format!(
        " \n[{}] {}: {}\n",
        stamp(snap.when),
        head,
        kind
    ));
    let (other, other_id) = snap.other.as_ref().map_or(("<NONE>", -1), |(n, id)| (n.as_ref(), *id as i32));
    let (server, server_id) = snap.server.as_ref().map_or(("<NONE>", -1), |(n, id)| (n.as_ref(), *id as i32));
    let src = snap.src.map_or_else(|| "<NONE>".to_string(), |a| a.to_string());
    out.push_str(&format!(
        "  {} {other} (#{other_id}), server {server} (#{server_id}), event #{}, src {src}\n",
        other_label,
        snap.ev_id
    ));
    let free = snap.buf_size.saturating_sub(snap.buf.len());
    out.push_str(&format!(
        "  buffer starts at 0 (including 0 out), {free} free,\n  len {}, wraps at {}, error at position {}\n",
        snap.buf.len(),
        snap.buf_size.saturating_sub(40),
        snap.buf_err
    ));
    out.push_str("  H1 connection flags 0x00000000, H1 stream flags 0x00000000\n");
    out.push_str(&format!("  H1 msg state {}({}), H1 msg flags 0x00000000\n", snap.state_name, snap.state_num));
    out.push_str("  H1 chunk len 0 bytes, H1 body len 0 bytes :\n");
    out.push_str("  \n");
    dump_text(out, &snap.buf);
}

/// `dd/Mon/yyyy:HH:MM:SS.mmm`, local time (`cli_io_handler_show_errors`).
fn stamp(when: SystemTime) -> String {
    let d = when.duration_since(UNIX_EPOCH).unwrap_or_default();
    let c = crate::localtime::Civil::local(d.as_secs() as i64);
    format!(
        "{:02}/{}/{:04}:{:02}:{:02}:{:02}.{:03}",
        c.day,
        c.month_name(),
        c.year,
        c.hour,
        c.minute,
        c.second,
        d.subsec_millis()
    )
}

/// The buffer dump of `dump_text_line` (tools.c): one output line per source
/// line, `  %05d%c ` prefixed, 80 display bytes per output line, a `+` on
/// the wrapped lines. Printable ASCII as-is (except `\`); `\t`, `\n`,
/// `\r`, `\e` escaped as two characters; everything else `\xHH`.
fn dump_text(out: &mut String, buf: &[u8]) {
    let mut at = 0usize;
    let mut col = 0usize;
    let mut first = true;
    while at < buf.len() {
        if col >= 80 {
            out.push('\n');
            col = 0;
            first = false;
        }
        if col == 0 {
            out.push_str(&format!("  {:05}{} ", at, if first { ' ' } else { '+' }));
        }
        let b = buf[at];
        at += 1;
        match b {
            b'\n' => {
                out.push_str("\\n");
                out.push('\n');
                col = 0;
                first = true;
            }
            b'\t' => {
                out.push_str("\\t");
                col += 2;
            }
            b'\r' => {
                out.push_str("\\r");
                col += 2;
            }
            0x1b => {
                out.push_str("\\e");
                col += 2;
            }
            b'\\' => {
                out.push_str("\\\\");
                col += 2;
            }
            0x20..=0x7e => {
                out.push(b as char);
                col += 1;
            }
            _ => {
                out.push_str(&format!("\\x{:02X}", b));
                col += 4;
            }
        }
    }
    if col > 0 {
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::dump_text;

    #[test]
    fn dump_matches_the_oracle_shape() {
        let mut out = String::new();
        dump_text(&mut out, b"GET /a b HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(out, "  00000  GET /a b HTTP/1.1\\r\\n\n  00019  Host: x\\r\\n\n  00028  \\r\\n\n");
    }

    #[test]
    fn dump_escapes_and_wraps() {
        let mut out = String::new();
        dump_text(&mut out, &[b'A'; 81]);
        assert!(out.starts_with("  00000  AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"));
        assert!(out.contains("  00080+ A\n"), "{out:?}");
        let mut out = String::new();
        dump_text(&mut out, b"a\t\x01\x1b\\\xff");
        assert_eq!(out, "  00000  a\\t\\x01\\e\\\\\\xFF\n");
    }
}
