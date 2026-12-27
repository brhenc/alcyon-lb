// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

#![allow(clippy::disallowed_macros)] // tests print with eprintln!; see /clippy.toml

//! alcyon-config's integration tests, one binary (T260). Each former `tests/<name>.rs` is the
//! module `<name>` here, unchanged: run one file's tests with
//! `cargo test -p alcyon-config --test it <name>::`.
//!
//! A new test file is a module listed below, not a new binary, unless it needs its own
//! process (a `#[global_allocator]`, allocation/RSS counting, rlimits, signal handlers, cwd,
//! or environment changes that C code could race); then it gets its own `[[test]]` in
//! Cargo.toml and says why in its header.
//!
//! `address_forms` calls `std::env::set_var` and stays here: the variable it sets is read by
//! no other test, every environment read in alcyon-config goes through `std::env` (which
//! serialises with `set_var` under std's lock, as does `Command::spawn`), and nothing in this
//! binary calls C code that reads the environment (no `getaddrinfo`, no OpenSSL).

#[path = "../../../alcyon-rt/tests/common/ports.rs"]
mod ports;

mod acl_condition_syntax;
mod acl_must_exist;
mod after_res_sc_actions;
mod address_forms;
mod config_edges_1221;
mod setvars_map_rest;
mod address_prefixes;
mod balance_options;
mod be_unpublished;
mod bind_keywords;
mod bind_threads;
mod check_pool_conn_name;
mod check_rules_parse;
mod spop_check;
mod cond_enabled;
mod http_check_expect_status_code;
mod cond_expected_message;
mod connection_limits;
mod cookie_config;
mod counters_mode;
mod crypto_provider;
mod default_resolvers;
mod differential;
mod env_expansion;
mod global_identity;
mod h2_max_concurrent_streams;
mod h2_settings_tunables;
mod global_sections;
mod gpc_array_actions;
mod tune_stick_counters;
mod global_ssl_defaults;
mod ssl_session_cache;
mod http_codes;
mod http_reject_silent_drop;
mod rst_ttl;
mod txn_log_actions_parse;
mod rule_trailing_words;
mod http_rule_keywords;
mod ocsp_action;
mod if_conditions;
mod if_error_position;
mod monitor_fail;
mod monitor_in_backend;
mod lexer_hex_escape;
mod master_worker_keyword;
mod log_format_config;
mod log_tag_sample;
mod log_send_hostname;
mod m1_scope_refusals;
mod max_keep_alive_queue;
mod no_memory_trimming;
mod zero_buffers;
mod zero_on_free;
mod h3_path;
mod quic_ack_frequency;
mod ssl_zero_buffers;
mod zero_spares;
mod fail_alloc_keywords;
mod tune_loop;
mod hot_size;
mod normalize_uri_experimental;
mod node_description;
mod pause_rule;
mod peers_section;
mod preproc;
mod proxy_enabled;
mod defaults_proxy_kw;
mod proxy_ids;
mod proxy_options;
mod quic_bind;
mod quic_bind_mode;
mod redispatch_option;
mod reference;
mod response_deny;
mod response_redirect;
mod retry_on;
mod resolvers_config;
mod ring_sections;
mod sc_set_gpt0_default;
mod sc_value_missing;
mod tcp_req_sched;
mod server_cc_tcp_ut;
mod server_keywords;
mod server_slowstart;
mod source_config;
mod server_state_file;
mod server_tls;
mod set_dst_port_retries;
mod set_timeout_rule;
mod use_service_prometheus;
mod ssl_capture_size;
mod ssl_maxrecord;
mod ssl_server_verify;
mod stats_show_desc_node;
mod spread_checks;
mod stats_show_node_validation;
mod stats_unknown_words;
mod stick_table_keywords;
mod bwlim;
mod tcp_response_content;
mod timeout_keywords;
mod timer_overflow;
mod tls_versions;
mod tune_maxaccept;
mod tune_misc;
mod tune_buffer_keywords;
mod unix_bind;
mod keyupdate_rate;
mod quic_retry;
mod quic_tune;
mod userlist_hashes;
mod wait_for_body;
mod wait_body_large;
mod memory_prealloc;
mod rv_d_scanner;
mod rv_tracksc_defaults;
mod guid_prefix;
mod cli_max_payload;
mod spoe_core;
mod send_spoe_group;
mod thread_keywords;
mod reject_privileged_ports;
