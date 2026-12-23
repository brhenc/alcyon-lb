// SPDX-License-Identifier: LGPL-2.1-only
// Copyright (C) 2002-2011 Willy Tarreau <w@1wt.eu>. See LICENSE.

//! `EbMbTree` against a `BTreeMap`: inserts, equal keys among them, and deletes in any order.

use ebtree::EbMbTree;
use proptest::collection::vec;
use proptest::prelude::*;
use std::collections::BTreeMap;

/// Few letters, so that keys share prefixes, are prefixes of one another and are equal; two of the
/// letters differ in the last bit only. None ends with a zero, which the tree cannot tell from
/// the end of the key.
fn key() -> impl Strategy<Value = Vec<u8>> {
    vec(prop_oneof![Just(b'a'), Just(b'`'), Just(0xff), Just(1)], 0..5)
}

type Model = BTreeMap<Vec<u8>, Vec<u32>>;

fn check(t: &EbMbTree, model: &Model) -> Result<(), TestCaseError> {
    t.check_invariants().map_err(TestCaseError::fail)?;
    let got: Vec<_> = t.iter().map(|n| (t.key_of(n).to_vec(), t.data_of(n))).collect();
    let want: Vec<_> = model.iter().flat_map(|(k, d)| d.iter().map(|&d| (k.clone(), d))).collect();
    prop_assert_eq!(got, want);
    for k in model.keys() {
        prop_assert!(t.lookup_node(k).is_some_and(|n| t.key_of(n) == k.as_slice()), "{:?} is not found", k);
    }
    Ok(())
}

/// `Some` inserts a key, `None` deletes the entry of that number.
fn run(mut t: EbMbTree, unique: bool, ops: Vec<(Vec<u8>, Option<usize>)>) -> Result<(), TestCaseError> {
    let (mut model, mut live) = (Model::new(), Vec::new());
    for (data, (key, delete)) in (0u32..).zip(ops) {
        match delete {
            Some(n) if !live.is_empty() => {
                let node = live.swap_remove(n % live.len());
                let (key, data) = (t.key_of(node).to_vec(), t.data_of(node));
                prop_assert!(t.delete(node));
                let same = model.get_mut(&key).expect("in the model");
                same.retain(|&d| d != data);
                if same.is_empty() {
                    model.remove(&key);
                }
            }
            _ => {
                let there = model.get(&key).map(|d| d[0]);
                // With unique keys, every other time by the call that says so.
                let node = if unique && data % 2 == 0 { t.insert_new(&key, data).unwrap_or_else(|there| there) } else { t.insert(&key, data) };
                if let (true, Some(there)) = (unique, there) {
                    prop_assert_eq!(t.data_of(node), there);
                } else {
                    prop_assert_eq!(t.data_of(node), data);
                    live.push(node);
                    model.entry(key).or_default().push(data);
                }
            }
        }
        check(&t, &model)?;
    }
    Ok(())
}

proptest! {
    #[test]
    fn any_order_of_inserts_and_deletes(ops in vec((key(), proptest::option::weighted(0.3, any::<usize>())), 0..80)) {
        run(EbMbTree::new(), false, ops.clone())?;
        run(EbMbTree::new_unique(), true, ops)?;
    }
}

/// The first of two equal keys was not the last key of its subtree.
#[test]
fn a_key_that_comes_again_stays_with_its_equal() {
    let mut t = EbMbTree::new();
    for (key, data) in [(b"b", 0), (b"a", 1), (b"a", 2)] {
        t.insert(key, data);
    }
    let got: Vec<_> = t.iter().map(|n| (t.key_of(n)[0], t.data_of(n))).collect();
    assert_eq!(got, [(b'a', 1), (b'a', 2), (b'b', 0)]);
}
