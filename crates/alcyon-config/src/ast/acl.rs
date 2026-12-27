// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#![allow(clippy::struct_excessive_bools)]

#[allow(unused_imports)]
use super::*;

/// The place in the configuration an ACL expression was written at. A rule of a `defaults`
/// section is copied into every proxy that inherits it, its origin with it: the copies'
/// patterns are one reference, as in `HAProxy`, whose proxies share the rule itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AclOrigin {
    /// Which parse of a configuration read it, as a process can parse several (tests do).
    pub load: u32,
    /// 1-based line of that configuration.
    pub line: usize,
    /// Which of the line's anonymous ACLs (`{ ... }`) it is, from 0; 0 for an `acl` line.
    pub nth: usize,
}

/// ACL condition with `if` or `unless` and multiple ACL terms.
#[derive(Debug, Clone)]
pub struct AclCondition {
    /// True for `if`, false for `unless`.
    pub is_if: bool,
    /// ACL terms (e.g. `is_static !is_local` or `{ path_beg /api/ }`), which must all hold. A term
    /// named [`AclCondition::OR`] separates alternatives: `a b || c` is `(a && b) || c`,
    /// as `HAProxy` reads it (`build_acl_cond`, src/acl.c).
    pub terms: Vec<AclTerm>,
    /// Where it was written; `None` for a condition made without a configuration line.
    pub origin: Option<AclOrigin>,
}

/// Two conditions that say the same are equal, wherever they were written.
impl PartialEq for AclCondition {
    fn eq(&self, other: &Self) -> bool {
        self.is_if == other.is_if && self.terms == other.terms
    }
}

impl Eq for AclCondition {}

impl AclCondition {
    /// The name of the separator term between alternatives (`||` or `or` in the config).
    pub const OR: &'static str = "||";

    /// The alternatives, each a run of terms that must all hold.
    pub fn suites(&self) -> impl Iterator<Item = &[AclTerm]> {
        self.terms.split(|t| t.name == Self::OR)
    }
}

/// Single term within an ACL condition expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclTerm {
    /// Whether the term is negated with `!`.
    pub negated: bool,
    /// Name or inline expression of the ACL to evaluate.
    pub name: String,
}

/// Declared ACL rule (`acl <name> <expr>`).
#[derive(Debug, Clone)]
pub struct AclRule {
    /// ACL name (e.g. `is_static`).
    pub name: String,
    /// Raw sample expression & matcher pattern (e.g. `path_beg /static` or `req.hdr(Host),lower -m str example.com`).
    pub expr: String,
    /// Where it was written; `None` for a rule made without a configuration line.
    pub origin: Option<AclOrigin>,
}

/// Two lines that say the same are equal, wherever they were written.
impl PartialEq for AclRule {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.expr == other.expr
    }
}

impl Eq for AclRule {}

/// The kind of section a [`SampleRef`] was written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionKind {
    Defaults,
    Frontend,
    Backend,
    Listen,
}

impl SectionKind {
    /// A section whose rules can read backend data (`SMP_USE_BKEND`): a backend, a listen,
    /// and a defaults section (in `HAProxy`, `defaults` has `PR_CAP_DEF | PR_CAP_LISTEN`,
    /// so backend fetches such as `be_name` are accepted in `defaults` rules). A frontend
    /// has no backend capability and refuses them.
    pub const fn has_backend(self) -> bool {
        matches!(self, Self::Backend | Self::Listen | Self::Defaults)
    }
}

/// Where a sample expression was written, as the parser saw it: an ACL's expression
/// (`acl <name> <expr>`, `{ <expr> ... }`) or a log-format's `%[<expr>]`.
///
/// `HAProxy` resolves the backend, server and table arguments of every sample expression
/// when it loads the configuration, and so must Alcyon; but ACLs are stored as text and
/// log-formats are spread over dozens of actions, so the parser records each expression
/// here, with its section, for the runtime's load-time check to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleRef {
    /// 1-based line of the configuration the expression is on.
    pub line: usize,
    /// The section it is in.
    pub section: SectionKind,
    /// That section's name (`None` for an unnamed `defaults`).
    pub proxy: Option<String>,
    /// Whether it is an ACL expression (`true`) or a log-format's (`false`).
    pub acl: bool,
    /// The directive the expression is on, its first word (`http-request`,
    /// `unique-id-format`, ...).
    pub directive: String,
    /// The directive's second word: the action of a rule (`set-header`,
    /// `set-var-fmt(txn.x)`), empty when there is none.
    pub action: String,
    /// The expression: the fetch, its arguments and its converters (`nbsrv(be),add(1)`),
    /// without an ACL's pattern or a log-format's surroundings.
    pub expr: String,
    /// For an anonymous ACL (`{ ... }`), the whole expression with its flags and patterns,
    /// as `acl <name> ...` would hold it: what is compiled when the configuration loads.
    pub full: Option<String>,
    /// `expr` is a whole format string (a rule's `set-header` value, `redirect` target,
    /// `lf-string`, ...), to be compiled as `HAProxy` compiles a rule's `log-format`, so that an
    /// alias it does not know is refused at load (T455). `acl` is `false` and the `%[...]`
    /// expressions in it are recorded on their own, before this one.
    pub whole_format: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_an_acl_was_written_does_not_make_it_another() {
        let origin = crate::parse_str("defaults\n  mode http\nfrontend f\n  bind :1\n  acl a path /x\n").expect("parses");
        let further = crate::parse_str("defaults\n  mode http\nfrontend f\n\n\n  bind :1\n  acl a path /x\n  acl b path /x\n").expect("parses");
        let (one, two) = (&origin.frontends[0].acls, &further.frontends[0].acls);
        assert_eq!(one[0], two[0]);
        assert_ne!(one[0], two[1]);
    }
}
