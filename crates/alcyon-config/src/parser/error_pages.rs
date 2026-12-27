// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// `errorfile`, `errorfiles`, `http-errors` and `http-error`: operator-supplied
// replacements for the pages Alcyon (like HAProxy) generates itself for a denied request,
// a `http-request return`, or a request HAProxy could not otherwise satisfy.

use std::collections::HashMap;

use alcyon_proto::fuzzy::closest_keyword;

use super::*;

thread_local! {
    /// `tune.bufsize` as the parse has read it so far (`global` comes first): what a reply
    /// file or an errorfile is measured against.
    static BUFSIZE: std::cell::Cell<usize> = const { std::cell::Cell::new(16384) };
}

/// Starts a parse with `HAProxy`'s default buffer size.
pub(crate) fn reset_bufsize() {
    BUFSIZE.with(|c| c.set(16384));
}

/// `tune.bufsize` was set (already rounded).
pub(crate) fn set_bufsize(n: usize) {
    BUFSIZE.with(|c| c.set(n));
}

fn bufsize() -> usize {
    BUFSIZE.with(std::cell::Cell::get)
}

/// The body of a `file`/`lf-file` argument of `return`/`deny`/`http-error`
/// (`http_load_file`/`http_parse_http_reply`): it must open, and fit the buffer.
fn load_reply_file(tok: &Token) -> Result<String, ConfigError> {
    let path = &tok.text;
    // Resolve the path against the current `default-path` base; the errors keep the path as
    // given in the configuration.
    let resolved = crate::default_path::resolve_path(path, tok.line);
    let bytes = std::fs::read(&resolved)
        .map_err(|_| ConfigError::new(tok.line, tok.col, format!("error opening file '{path}'")))?;
    if bytes.len() > bufsize() {
        return Err(ConfigError::new(
            tok.line,
            tok.col,
            format!("file '{path}' exceeds the buffer size ({} > {})", bytes.len(), bufsize()),
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// A file's bytes, or which step failed, as `HAProxy`'s messages tell the two apart: a
/// directory opens and cannot be read.
fn read_file(path: impl AsRef<std::path::Path>) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    let mut file = std::fs::File::open(path).map_err(|_| "opening")?;
    std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|_| "reading")?;
    Ok(bytes)
}

/// Reads the full contents of an `errorfile <code> <file>`-style file argument, exactly as
/// `HAProxy` does: the file must exist and be readable at config time (files are read before
/// any chroot), and its bytes are kept verbatim -- an empty file (`/dev/null` is the
/// documented idiom) is a valid, deliberately empty response. The messages are bare: the
/// directive puts its name in front, a rule its place.
pub(crate) fn load_errorfile_bytes(path_tok: &Token) -> Result<Vec<u8>, ConfigError> {
    // Resolve the path against the current `default-path` base; the errors keep the path as
    // given in the configuration.
    let resolved = crate::default_path::resolve_path(&path_tok.text, path_tok.line);
    let err = |msg| ConfigError::new(path_tok.line, path_tok.col, msg);
    let bytes = read_file(&resolved).map_err(|what| err(format!("error {what} file '{}'.", path_tok.text)))?;
    check_errorfile(&bytes).map_err(|msg| err(format!("'{}': {msg}", path_tok.text)))?;
    Ok(bytes)
}

/// What `http_str_to_htx` (`src/http_htx.c`) refuses in an errorfile: anything but an
/// HTTP response head -- a status line of an 8-character version and a 3-digit status,
/// header lines, the blank line -- and an interim status. The messages are `HAProxy`'s,
/// without the parser's error offset. Alcyon loaded such a file and sent its bytes as the
/// reply, a status line no client can read.
const HTX_OVERHEAD: usize = 78;

fn check_errorfile(bytes: &[u8]) -> Result<(), String> {
    const UNPARSABLE: &str = "unable to parse headers";
    if bytes.is_empty() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(bytes);
    // `http_str_to_htx` parses what fits the buffer (a longer file is cut at it) into an
    // HTX message, whose own bookkeeping takes the first 78 bytes of it (measured: with the
    // default 16384, a `HTTP/1.0 400 Bad` file of 16306 bytes is refused, 16305 accepted;
    // 1970 and 1969 at `tune.bufsize 2048`).
    let fits = bytes.len() + HTX_OVERHEAD < bufsize();
    let end = [text.find("\r\n\r\n"), text.find("\n\n")].into_iter().flatten().min().ok_or(UNPARSABLE)?;
    let mut lines = text[..end].split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let mut status_line = lines.next().unwrap_or_default().splitn(3, ' ');
    let version = status_line.next().unwrap_or_default();
    let code = status_line.next().unwrap_or_default();
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UNPARSABLE.to_string());
    }
    let is_token = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b));
    if !lines.all(|l| l.split_once(':').is_some_and(|(name, _)| is_token(name))) {
        return Err(UNPARSABLE.to_string());
    }
    if version.len() != 8 {
        return Err(format!("invalid http version ({version})"));
    }
    let status: u16 = code.parse().unwrap_or(0);
    if status == 100 || (102..200).contains(&status) {
        return Err(format!("invalid http status code for an error message ({status})"));
    }
    if !fits {
        let head = end + if text[end..].starts_with("\r\n\r\n") { 4 } else { 2 };
        let what = if head + HTX_OVERHEAD >= bufsize() { "headers" } else { "payload" };
        return Err(format!("unable to add {what} into the HTX message"));
    }
    Ok(())
}

/// Parses `errorfile <code> <file>` (in `defaults`/`frontend`/`backend`/`listen`, or inside
/// an `http-errors` section, where `files` is that section's own table).
pub(crate) fn parse_errorfile_directive(
    files: &mut HashMap<u16, Vec<u8>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 3 {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<errorfile> expects <code> and <file>",
        ));
    }
    let status = super::server_keywords::atol(&tokens[1].text);
    let code = page_code(status).ok_or_else(|| ConfigError::new(tokens[1].line, tokens[1].col, format!("errorfile : status code '{status}' not handled.")))?;
    let bytes = load_errorfile_bytes(&tokens[2]).map_err(|e| e.prefixed("errorfile : "))?;
    files.insert(code, bytes);
    Ok(())
}

/// Parses `errorloc[302|303] <code> <url>`: like `HAProxy`, it builds the redirect as a
/// canned errorfile (302 `Found` for `errorloc`/`errorloc302`, 303 `See Other` for
/// `errorloc303`), so it reaches the data path the way an `errorfile` does.
pub(crate) fn parse_errorloc_directive(
    files: &mut HashMap<u16, Vec<u8>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let name = &kw.text;
    if tokens.len() < 3 {
        return Err(ConfigError::new(kw.line, kw.col, format!("{name} : expects <status_code> and <url> as arguments.")));
    }
    if tokens.len() > 3 {
        return Err(ConfigError::new(kw.line, kw.col, format!("{name} : expects exactly two arguments.")));
    }
    let code = tokens[1].text.parse::<u16>().unwrap_or(0);
    if !DEFAULT_PAGE_CODES.contains(&code) {
        return Err(ConfigError::new(
            tokens[1].line,
            tokens[1].col,
            format!("{name} : status code '{code}' not handled."),
        ));
    }
    let (status, reason) = if name == "errorloc303" { (303, "See Other") } else { (302, "Found") };
    let page = format!(
        "HTTP/1.1 {status} {reason}\r\ncache-control: no-cache\r\ncontent-length: 0\r\nlocation: {}\r\n\r\n",
        tokens[2].text
    );
    files.insert(code, page.into_bytes());
    Ok(())
}

/// Parses `errorfiles <name> [<code> ...]`: imports some or all of the error pages
/// declared in the `http-errors <name>` section named `name` into `files`, overriding any
/// entry already present for the same code, exactly as `errorfile` would.
pub(crate) fn parse_errorfiles_directive(
    files: &mut HashMap<u16, Vec<u8>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<errorfiles> expects an http-errors section name",
        ));
    }
    let name = &tokens[1].text;
    let section = http_errors_section(name).ok_or_else(|| {
        ConfigError::new(
            tokens[1].line,
            tokens[1].col,
            format!("unknown http-errors section '{name}'"),
        )
    })?;
    if tokens.len() > 2 {
        for tok in &tokens[2..] {
            let code = parse_u16(tok, "errorfiles code")?;
            if let Some(bytes) = section.get(&code) {
                files.insert(code, bytes.clone());
            }
        }
    } else {
        for (code, bytes) in section {
            files.insert(code, bytes);
        }
    }
    Ok(())
}

/// The codes `HAProxy` has a built-in page for (`http_err_codes`, `src/http.c`).
const DEFAULT_PAGE_CODES: [u16; 22] =
    [200, 400, 401, 403, 404, 405, 407, 408, 410, 411, 413, 414, 421, 422, 425, 429, 431, 500, 501, 502, 503, 504];

/// `status` as one an error page can be set for (`http_get_status_idx`): one of the above.
fn page_code(status: i64) -> Option<u16> {
    u16::try_from(status).ok().filter(|c| DEFAULT_PAGE_CODES.contains(c))
}

/// `default-errorfiles` -- written, or implied by a `deny` with no body -- or `errorfiles
/// <name>`, for a status with no built-in page. `HAProxy` (`http_parse_http_reply`) refuses
/// the rule ("status code '418' not handled by default with 'default-errorfiles'
/// argument"); `errorfile <file>` is exempt, as the file brings its own status.
pub(crate) fn check_default_errorfiles(status: u16, at: &Token, keyword: &str) -> Result<(), ConfigError> {
    if DEFAULT_PAGE_CODES.contains(&status) {
        Ok(())
    } else {
        Err(ConfigError::new(
            at.line,
            at.col,
            format!("status code '{status}' not handled by default with '{keyword}' argument."),
        ))
    }
}

/// Parses a proxy's (or `defaults`') `errorfile`, `errorfiles` or `http-error` line.
///
/// The three fill what `HAProxy` keeps as one table per proxy, so for a given code the
/// last declaration wins whichever keyword made it: an `errorfile 403` after an
/// `http-error status 403` replaces it, and the reverse; `http-error ... default-errorfiles`
/// clears the code altogether. Alcyon keeps the two kinds in two maps (`error_files`,
/// `error_replies`, the second consulted first), so each declaration removes the code
/// from the other map.
pub(crate) fn parse_proxy_error_page(
    files: &mut HashMap<u16, Vec<u8>>,
    replies: &mut HashMap<u16, ErrorPageSource>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let mut set = HashMap::new();
    match kw.text.as_str() {
        "errorfile" => parse_errorfile_directive(&mut set, tokens, kw)?,
        "errorfiles" => parse_errorfiles_directive(&mut set, tokens, kw)?,
        "errorloc" | "errorloc302" | "errorloc303" => parse_errorloc_directive(&mut set, tokens, kw)?,
        _ => return parse_http_error_directive(files, replies, tokens, kw),
    }
    for (code, bytes) in set {
        replies.remove(&code);
        files.insert(code, bytes);
    }
    Ok(())
}

/// Parses `http-error status <code> [content-type <type>] [default-errorfiles |
/// errorfile <file> | errorfiles <name> | file <file> | lf-file <file> | string <str> |
/// lf-string <fmt>] [hdr <name> <fmt>]*`.
///
/// `default-errorfiles` removes any existing override for `<code>` rather than installing
/// one: a later error for that status falls back to `errorfile`/`errorfiles` for the
/// proxy, and ultimately to `HAProxy`'s built-in page, exactly as if `http-error` had never
/// mentioned that code.
///
/// Whatever it sets or clears also removes `<code>` from the proxy's `errorfile` table
/// (`files`), so the later declaration wins. `errorfiles <name>` naming a section without
/// `<code>` is accepted, as `HAProxy` accepts it (with a warning), and changes nothing.
fn parse_http_error_directive(
    files: &mut HashMap<u16, Vec<u8>>,
    replies: &mut HashMap<u16, ErrorPageSource>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 3 || tokens[1].text != "status" {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<http-error> expects 'status <code>' as argument",
        ));
    }
    let status = super::server_keywords::atol(&tokens[2].text);
    let code = u16::try_from(status)
        .ok()
        .filter(|c| (200..=599).contains(c))
        .ok_or_else(|| ConfigError::new(tokens[2].line, tokens[2].col, format!("http-error : Unexpected status code '{status}'")))?;
    let (content_type, lf_string, error_page) = parse_error_body_args(tokens, 3, tokens.len(), code, None).map_err(|e| e.prefixed("http-error : "))?;
    if page_code(status).is_none() {
        return Err(ConfigError::new(tokens[2].line, tokens[2].col, format!("http-error: status code '{status}' not handled.")));
    }
    match error_page {
        Some(ErrorPageSource::DefaultErrorfiles) => {
            replies.remove(&code);
        }
        Some(raw @ ErrorPageSource::Raw(_)) => {
            replies.insert(code, raw);
        }
        // `errorfiles <name>` whose section has no page for `code`: nothing changes.
        Some(ErrorPageSource::Custom { .. }) => return Ok(()),
        None => {
            replies.insert(code, ErrorPageSource::Custom { content_type, lf_string });
        }
    }
    files.remove(&code);
    Ok(())
}

/// Parses the arguments shared by `http-request return`, `http-request deny`, and
/// `http-error`: `content-type`, `hdr`, `string`/`lf-string`/`file`/`lf-file`, and the
/// page-selection keywords `default-errorfiles`/`errorfile`/`errorfiles`. `status` is
/// resolved by the caller (it may be needed before this point) and passed in as
/// `status_for_errorfiles`, since `errorfiles <name>` must pick a single status code out of
/// a whole section.
///
/// `owner` is the rule list and action when a rule line is being parsed (see the unknown-word
/// arm).
///
/// Returns the content-type, the encoded custom-header/body string (the existing
/// `\0HDR:`/`\0BODY:` convention `http-request return` already produces), and the page
/// source, if any of the page-selection keywords was given.
/// `HAProxy`'s `http_parse_http_reply` takes one body or page: the first such keyword
/// wins, and a second one is refused ("unexpected '<kw>' argument, '<old>' already
/// defined").
fn first_body<'a>(body_kw: &mut Option<&'a Token>, kw: &'a Token) -> Result<(), ConfigError> {
    if let Some(old) = *body_kw {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("unexpected '{}' argument, '{}' already defined", kw.text, old.text),
        ));
    }
    *body_kw = Some(kw);
    Ok(())
}

/// The keywords of `http_parse_http_reply` (`http_return_kwlist` in
/// `src/http_htx.c`), in list order: the order breaks ties in
/// `find_word_index_in_array`.
const REPLY_KEYWORDS: &[&str] = &[
    "status",
    "content-type",
    "errorfiles",
    "default-errorfiles",
    "errorfile",
    "file",
    "string",
    "lf-file",
    "lf-string",
    "hdr",
];

/// The unknown-keyword refusal of `http_parse_http_reply` (since
/// 3.5-dev14): `unknown keyword '<word>' in '<action>'.`, with
/// ` Maybe you meant '<kw>' ?` when a reply keyword is close. `action` is
/// the word the reply belongs to (`deny`, `tarpit`, `return`,
/// `http-error`); the `http-error` caller adds its own `http-error : `
/// prefix. This is the line that emits the new message.
pub(crate) fn unknown_reply_keyword(word: &str, action: &str) -> String {
    match closest_keyword(REPLY_KEYWORDS, word) {
        Some(kw) => format!("unknown keyword '{word}' in '{action}'. Maybe you meant '{kw}' ?"),
        None => format!("unknown keyword '{word}' in '{action}'."),
    }
}

/// The status a reply's arguments give, the last one winning, and whether `status` gave it
/// and not `deny_status`, which only the first word can be (`deny_first`). Needed before the
/// arguments are parsed, for `errorfiles <name>`; what is wrong with them is said there, so
/// this stops at the first word that is no reply keyword.
pub(crate) fn reply_status(args: &[Token], deny_first: bool) -> Option<(u16, bool)> {
    let mut found = None;
    let mut i = 0;
    while let Some(word) = args.get(i) {
        let word = word.text.as_str();
        i += match word {
            "default-errorfiles" => 1,
            "hdr" => 3,
            _ if REPLY_KEYWORDS.contains(&word) || (word == "deny_status" && i == 0 && deny_first) => {
                if let Some(v) = args.get(i + 1).filter(|_| matches!(word, "status" | "deny_status")) {
                    found = u16::try_from(super::server_keywords::atol(&v.text)).ok().map(|code| (code, word == "status"));
                }
                2
            }
            _ => break,
        };
    }
    found
}

/// [`parse_reply_args`], whose refusals name the rule as `HAProxy`'s do.
#[allow(clippy::type_complexity)]
pub(crate) fn parse_error_body_args(
    tokens: &[Token],
    start: usize,
    limit: usize,
    status_for_errorfiles: u16,
    owner: Option<(&str, &Token)>,
) -> Result<(Option<String>, Option<String>, Option<ErrorPageSource>), ConfigError> {
    parse_reply_args(tokens, start, limit, status_for_errorfiles, owner).map_err(|mut e| {
        if let Some((list, act)) = owner {
            // The dot comes after a message's own as well; the unknown word's ends its line.
            let stop = if e.message.starts_with("unknown keyword ") { "" } else { "." };
            e.message = format!("error detected while parsing '{list} {}' rule : {}{stop}", act.text, e.message);
        }
        e
    })
}

#[allow(clippy::type_complexity)]
fn parse_reply_args(
    tokens: &[Token],
    start: usize,
    limit: usize,
    status_for_errorfiles: u16,
    owner: Option<(&str, &Token)>,
) -> Result<(Option<String>, Option<String>, Option<ErrorPageSource>), ConfigError> {
    let mut content_type = None;
    let mut lf_string = None;
    let mut custom_headers: Vec<(String, String)> = Vec::new();
    let mut error_page = None;
    // The status the reply is sent with: the one the caller resolved (it may be needed
    // before this point, for `errorfiles <name>`), the last `status`/`deny_status` winning.
    let mut status = status_for_errorfiles;
    // The first body or page keyword given: `HAProxy` (`http_parse_http_reply`) takes one,
    // and refuses the second with "unexpected '<kw>' argument, '<old>' already defined".
    let mut body_kw: Option<&Token> = None;
    // The last payload given, if one is a literal or a log-format (`file`/`string`/
    // `lf-file`/`lf-string`): (whether it is a log-format, whether it is non-empty). The
    // page keywords do not set it: they carry their own body, and `HAProxy` checks the
    // status and the content type only for these four.
    let mut payload: Option<(bool, bool)> = None;
    let denies = owner.is_some_and(|(_, act)| matches!(act.text.as_str(), "deny" | "tarpit"));
    let mut i = start;
    while i < limit {
        match tokens[i].text.as_str() {
            // `deny_status` is the legacy first-argument form of `deny` /
            // `tarpit` only (`parse_http_deny`); the reply parser itself
            // does not know it, so for `return` and `http-error` it falls
            // through to the unknown-keyword arm below.
            // `deny_status` (first word of a deny/tarpit only) and `status` share one check.
            word @ ("deny_status" | "status") if i + 1 < limit && (word == "status" || (i == start && denies)) => {
                let code = super::server_keywords::atol(&tokens[i + 1].text);
                status = u16::try_from(code).ok().filter(|c| (200..=599).contains(c)).ok_or_else(|| {
                    ConfigError::new(tokens[i + 1].line, tokens[i + 1].col, format!("Unexpected status code '{code}'"))
                })?;
                i += 2;
            }
            "content-type" if i + 1 < limit => {
                content_type = Some(tokens[i + 1].text.clone());
                i += 2;
            }
            "lf-string" if i + 1 < limit => {
                first_body(&mut body_kw, &tokens[i])?;
                payload = Some((true, true));
                lf_string = Some(tokens[i + 1].text.clone());
                i += 2;
            }
            // `string` and `file` are literal in HAProxy: only the `lf-` forms are log-formats.
            // The body is kept as a format, so a literal one has its `%` doubled.
            "string" if i + 1 < limit => {
                first_body(&mut body_kw, &tokens[i])?;
                payload = Some((false, !tokens[i + 1].text.is_empty()));
                lf_string = Some(tokens[i + 1].text.replace('%', "%%"));
                i += 2;
            }
            "lf-file" if i + 1 < limit => {
                first_body(&mut body_kw, &tokens[i])?;
                payload = Some((true, true));
                lf_string = Some(load_reply_file(&tokens[i + 1])?);
                i += 2;
            }
            "file" if i + 1 < limit => {
                first_body(&mut body_kw, &tokens[i])?;
                let text = load_reply_file(&tokens[i + 1])?;
                payload = Some((false, !text.is_empty()));
                lf_string = Some(text.replace('%', "%%"));
                i += 2;
            }
            "hdr" if i + 2 < limit => {
                // `HAProxy` (`http_parse_http_reply`) drops, with a warning, a `hdr` whose
                // name is one of the lines a reply always writes itself; it is not part of
                // the encoded reply.
                let name = tokens[i + 1].text.as_str();
                if !(name.eq_ignore_ascii_case("content-length")
                    || name.eq_ignore_ascii_case("transfer-encoding")
                    || name.eq_ignore_ascii_case("content-type"))
                {
                    custom_headers.push((name.to_string(), tokens[i + 2].text.clone()));
                }
                i += 3;
            }
            "default-errorfiles" => {
                first_body(&mut body_kw, &tokens[i])?;
                check_default_errorfiles(status, &tokens[i], "default-errorfiles")?;
                error_page = Some(ErrorPageSource::DefaultErrorfiles);
                i += 1;
            }
            "errorfile" if i + 1 < limit => {
                first_body(&mut body_kw, &tokens[i])?;
                error_page = Some(ErrorPageSource::Raw(load_errorfile_bytes(&tokens[i + 1])?));
                i += 2;
            }
            "errorfiles" if i + 1 < limit => {
                first_body(&mut body_kw, &tokens[i])?;
                let name = &tokens[i + 1].text;
                if http_errors_section(name).is_none() {
                    return Err(ConfigError::new(
                        tokens[i + 1].line,
                        tokens[i + 1].col,
                        format!("unknown http-errors section '{name}'"),
                    ));
                }
                // Like `default-errorfiles`, an `errorfiles` section must have a built-in
                // page for the status (the section's own pages are looked up by it);
                // `errorfile <file>` is exempt, as the file brings its own status.
                check_default_errorfiles(status_for_errorfiles, &tokens[i], "errorfiles")?;
                // A section without a page for the status is accepted, as HAProxy accepts
                // it (with a warning): `deny`/`return` then send an empty reply -- the
                // status line and `content-length: 0` -- which is what an empty template
                // builds, and `http-error` leaves the code alone.
                error_page = Some(match http_errors_section_code(name, status_for_errorfiles) {
                    Some(bytes) => ErrorPageSource::Raw(bytes),
                    None => ErrorPageSource::Custom { content_type: None, lf_string: None },
                });
                i += 2;
            }
            // HAProxy refuses a word it does not know here, with the fuzzy
            // `unknown keyword` text (`http_parse_http_reply`), and so does
            // Alcyon: skipping it accepted a line whose argument then did
            // nothing. A keyword missing its value lands here too. The
            // action named is the rule's (`deny`, `tarpit`, `return`) or
            // `http-error` when there is no rule.
            other => {
                let action = owner.map_or("http-error", |(_, act)| act.text.as_str());
                // A reply keyword lands here only when its value is missing:
                // HAProxy says what it expects (the `expects` arms of
                // `http_parse_http_reply`).
                let other = if other == "deny_status" && i == start && denies { "status" } else { other };
                let expects = match other {
                    "status" => Some("<status_code> as argument"),
                    "content-type" => Some("<ctype> as argument"),
                    "errorfiles" => Some("<name> as argument"),
                    "errorfile" | "lf-string" => Some("<fmt> as argument"),
                    "file" | "lf-file" => Some("<file> as argument"),
                    "string" => Some("<str> as argument"),
                    "hdr" => Some("<name> and <value> as arguments"),
                    _ => None,
                };
                let text = match expects {
                    Some(e) => format!("'{other}' expects {e}"),
                    None => unknown_reply_keyword(other, action),
                };
                return Err(ConfigError::new(tokens[i].line, tokens[i].col, text));
            }
        }
    }

    // `HAProxy` (`http_parse_http_reply`) will not send a body for a 204 or a 304 ("No body
    // expected for <status> responses"; a log-format one counts even when it is empty, a
    // literal one only when it is not), and it will not send a body of unknown type either:
    // a log-format one needs `content-type` even when it is empty, a literal one when it is
    // not (T341). Both checks apply to every user of the shared reply.
    if let (Some(kw), Some((logfmt, non_empty))) = (body_kw, payload) {
        if (status == 204 || status == 304) && (logfmt || non_empty) {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("No body expected for {status} responses"),
            ));
        }
        if content_type.is_none() {
            let why = if logfmt {
                Some("a content type must be defined with a log-format payload")
            } else {
                non_empty
                    .then_some("a content type must be defined when non-empty payload is configured")
            };
            if let Some(why) = why {
                return Err(ConfigError::new(kw.line, kw.col, why));
            }
        }
    }

    let final_lf_string = if custom_headers.is_empty() {
        lf_string
    } else {
        let mut enc = String::new();
        for (k, v) in custom_headers {
            let _ = writeln!(enc, "\0HDR:{k}:{v}");
        }
        if let Some(s) = lf_string {
            let _ = write!(enc, "\0BODY:{s}");
        }
        Some(enc)
    };

    Ok((content_type, final_lf_string, error_page))
}
