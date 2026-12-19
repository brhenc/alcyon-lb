// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.

//! The `tls-ticket-keys <file>` bind keyword: the file format and its validation, as
//! `bind_parse_tls_ticket_keys` does it in HAProxy.

use super::super::ConfigError;

/// The number of keys in the ring (`TLS_TICKETS_NO`).
pub const TLS_TICKETS_NO: usize = 3;

/// One key in the ring: 48 bytes (AES-128-GCM) or 80 bytes (AES-256-GCM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketKey(pub Vec<u8>);

/// Reads and validates the `tls-ticket-keys` file. Returns the keys in file order.
pub fn load_ticket_key_file(
    path: &str,
    prefix: &str,
    line: usize,
    col: usize,
) -> Result<Vec<TicketKey>, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        ConfigError::new(
            line,
            col,
            format!("{prefix} : 'tls-ticket-keys' : unable to open file '{path}' : {e}"),
        )
    })?;
    let mut keys = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line_no = n + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(bytes) = super::decode_pem_base64(trimmed) else {
            return Err(ConfigError::new(
                line,
                col,
                format!("{prefix} : 'tls-ticket-keys' : line {line_no} : invalid base64 key"),
            ));
        };
        if bytes.len() != 48 && bytes.len() != 80 {
            return Err(ConfigError::new(
                line,
                col,
                format!(
                    "{prefix} : 'tls-ticket-keys' : line {line_no} : key size {} is not 48 or 80 bytes",
                    bytes.len()
                ),
            ));
        }
        keys.push(TicketKey(bytes));
    }
    if keys.len() < TLS_TICKETS_NO {
        return Err(ConfigError::new(
            line,
            col,
            format!(
                "{prefix} : 'tls-ticket-keys' : please supply at least {TLS_TICKETS_NO} keys in the tls-tickets-file"
            ),
        ));
    }
    Ok(keys)
}

/// Validates the file (the caller stores the path; the ring is re-read at bind-build).
pub fn validate_ticket_key_file(path: &str, prefix: &str, line: usize, col: usize) -> Result<(), ConfigError> {
    load_ticket_key_file(path, prefix, line, col).map(|_| ())
}
