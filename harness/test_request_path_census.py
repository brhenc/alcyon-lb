#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""Tests of harness/request_path_census.py: what it counts, what it leaves, how the ratchet
judges. They do not compare the repository with data/request_path_census.tsv: that is the
tripwire itself, and wiring it into tools/checkin.sh is the user's decision."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import request_path_census as census  # noqa: E402

# The shape of the SRVNAME control arm (f7f922c1): a lock per server name, read per response.
SRVNAME = """
pub struct ServerNames(Arc<[RwLock<&'static str>]>);
impl ServerNames {
    pub fn get(&self, i: usize) -> &'static str {
        *self.0[i].read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub fn set(&self, i: usize, name: &'static str) {
        *self.0[i].write().unwrap_or_else(std::sync::PoisonError::into_inner) = name;
    }
}
"""


def kinds(text):
    return sorted((func, kind) for _, func, kind in census.scan_text(text))


class Counts(unittest.TestCase):
    def test_the_srvname_lock_is_seen_in_the_type_and_in_both_functions(self):
        self.assertEqual(kinds(SRVNAME), [("<types>", "decl"), ("get", "lock"), ("set", "lock")])

    def test_atomic_read_modify_writes_are_counted_and_plain_loads_are_not(self):
        text = """fn pick(p: &P) -> usize {
            let g = p.generation.load(Ordering::Acquire);
            p.next.fetch_add(1, Ordering::Relaxed) + p.flag.swap(true, Ordering::AcqRel) as usize
                + p.cur.compare_exchange_weak(g, g + 1, Ordering::Relaxed, Ordering::Relaxed).is_ok() as usize
                + p.n.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| Some(c + 1)).is_ok() as usize
        }"""
        self.assertEqual(kinds(text), [("pick", "rmw")] * 4)

    def test_what_only_looks_like_one_is_not_counted(self):
        text = """fn io(s: &mut TcpStream, v: &mut Vec<u8>, r: &Registry) {
            let _ = s.read(&mut [0u8; 4]);   // io::Read::read takes a buffer
            let _ = s.write(b"x");
            v.swap(0, 1);
            let _ = r.fetch_all("name");     // a sample fetch, not an atomic
            let _ = "m.lock() and n.fetch_add(1, Ordering::Relaxed)";
            /* m.lock() */
        }"""
        self.assertEqual(kinds(text), [])

    def test_unit_test_modules_are_cut_and_the_code_after_them_is_kept(self):
        text = """fn a(m: &Mutex<u8>) { m.lock(); }
        #[cfg(test)]
        mod tests { fn t(m: &std::sync::Mutex<u8>) { m.lock(); m.lock(); } }
        fn b(m: &Mutex<u8>) { m.lock(); }"""
        self.assertEqual(kinds(text), [("a", "lock"), ("b", "lock")])

    def test_a_token_belongs_to_the_innermost_function_and_a_signature_may_hold_a_semicolon(self):
        text = """trait T { fn decl(&self); }
        fn outer(key: [u8; 4], m: &M) {
            fn inner(m: &M) { m.q.lock(); }
            let f = |x: &M| { x.q.try_lock() };
            m.n.fetch_sub(1, Ordering::Relaxed);
        }"""
        self.assertEqual(kinds(text), [("inner", "lock"), ("outer", "lock"), ("outer", "rmw")])

    def test_a_lock_in_a_signature_is_not_a_declaration(self):
        self.assertEqual(kinds("fn f(m: &Mutex<u8>) -> u8 { 0 }\nstatic S: Mutex<u8> = Mutex::new(0);"), [("<types>", "decl")])


class Ratchet(unittest.TestCase):
    KEY = ("crates/x/src/a.rs", "pick", "lock")

    def test_more_than_the_row_fails_and_names_the_line(self):
        bad, low = census.compare({self.KEY: [10, 20]}, {self.KEY: (1, "pick", "the ring")})
        self.assertEqual(bad, [(self.KEY, 2, 1, [10, 20])])
        self.assertEqual(low, [])

    def test_a_function_with_no_row_fails(self):
        bad, _ = census.compare({self.KEY: [10]}, {})
        self.assertEqual([b[0] for b in bad], [self.KEY])

    def test_fewer_than_the_row_passes_and_is_reported(self):
        gone = ("crates/x/src/a.rs", "old", "rmw")
        bad, low = census.compare({self.KEY: [10]}, {self.KEY: (2, "pick", ""), gone: (1, "request", "")})
        self.assertEqual(bad, [])
        self.assertEqual(low, [(self.KEY, 1, 2), (gone, 0, 1)])


if __name__ == "__main__":
    unittest.main()
