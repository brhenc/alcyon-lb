// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy include/haproxy/sample.h, sample-t.h and src/sample.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The Sample / Converter / Matcher Lattice.
//!
//! Implements `HAProxy`'s typed sample fetch, converter, and matching engine
//! as designed in `design/007-sample-lattice.md`.

#![forbid(unsafe_code)]

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
pub mod acl_types;
pub mod acls;
pub mod argspec;
pub mod aes;
pub mod auth;
pub mod capture_write;
pub mod cast;
pub mod curve;
mod cookie_names;
pub mod expr;
pub mod fix;
mod h1_clean;
pub mod hash;
pub mod ja4;
mod jwe;
pub mod localtime;
pub mod matcher;
pub mod patref;
pub mod pattable;
pub mod rawpayload;
pub mod rfc7239;
pub mod registry;
pub mod sample;
pub mod spare;
mod tr;
pub mod vars;
pub mod work;

pub use acls::Acls;

/// The shared state of this crate that a panic left half-changed, if any: a lock a panicking
/// thread held is poisoned (T447). A stream's panic is contained only when this is `None`.
#[must_use]
pub fn shared_state_poisoned() -> Option<&'static str> {
    patref::poisoned().then_some("pattern references")
        .or_else(|| registry::map_refs_poisoned().then_some("map references"))
        .or_else(|| vars::poisoned().then_some("variables"))
        .or_else(|| auth::poisoned().then_some("userlists"))
}
pub use h1_clean::drop_items as h1_drop_items;
pub use argspec::check_typed_expr;
pub use jwe::{set_jwe_allowed, set_jwt_certs};
pub use auth::{set_userlists, AuthUser, AuthUserlist};
pub use alcyon_crypt::CryptHash;
pub use cast::{can_cast, cast};
pub use expr::Expr;
pub use matcher::{IntOp, IntRange, Matcher};
pub use registry::{raw_http_head, raw_http_head_may_come, RawHttpHead, map_ref_lookups_on_this_thread, name_lookups_on_this_thread, set_debug_sink, take_debug_destinations, DebugSinkFn,
    enter_owner_proxy_tlvs, leave_owner_proxy_tlvs, with_owner_proxy_tlvs,
    check_converter_args, check_dump_all_vars_args, get_proc_var, needs_keylog, not_implemented, not_implemented_message, sample_registry, set_proc_var, unset_proc_var, var_conds_hold, ConvDesc,
    ConvFn, CtxConvDesc, CtxConvFn, FetchDesc, FetchFn, FrontConnState, FrontendCounter, ProxyState, Registry,
    ServerState, SampleContext, PhaseCtx, WaitEntity, LiveReq, RequestEntity, ConnErr, QuicAckFacts, SslFacts, StickData, StickGpc, StickOp, StickState, StreamFacts, StreamTimeouts, TimeoutKind, CURRENT_VARS, CPU_USAGE_SOURCE, STOPPING, THREAD_ID, GLOBAL_PROC_VARS, SAMPLE_REGISTRY,
};
pub use rawpayload::{check_args as check_raw_fetch_args, raw_may_change};
pub use vars::{Scope as VarScope, VarStore};
pub use sample::{Sample, SampleType, Smp, TypeSpec, SAMPLE_TYPES_COUNT};
