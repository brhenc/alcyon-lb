// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a table stores, as the wire numbers and encodes it (`stktable_data_types`).

/// How many data types the protocol knows; a set bit past these is ignored.
pub const TYPES: usize = 27;

/// How one value is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A signed 32-bit integer, sign-extended to 64 bits before it is encoded.
    Signed,
    /// An unsigned 32-bit integer.
    Unsigned,
    /// An unsigned 64-bit integer.
    Wide,
    /// A rate: the age of the current period, then its count and the previous period's.
    Rate,
    /// A string the sender numbers, and sends in full only when the number is new.
    Dict,
}

macro_rules! data_types {
    ($($(#[$doc:meta])* $variant:ident = $bit:literal, $name:literal, $shape:ident $(, $flag:ident)*;)*) => {
        /// A stored data type. The discriminant is its number on the wire and its bit in a
        /// table definition; values are sent in this order.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(u8)]
        pub enum DataType { $($(#[$doc])* $variant = $bit,)* }

        impl DataType {
            /// Every type, by number.
            pub const ALL: [Self; TYPES] = [$(Self::$variant,)*];

            /// The name in a `store` list.
            #[must_use]
            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $name,)* }
            }

            #[must_use]
            pub fn shape(self) -> Shape {
                match self { $(Self::$variant => Shape::$shape,)* }
            }

            fn flags(self) -> Flags {
                match self { $(Self::$variant => Flags { $($flag: true,)* ..Flags::NONE },)* }
            }
        }
    };
}

#[derive(Clone, Copy)]
struct Flags {
    array: bool,
    local: bool,
}

impl Flags {
    const NONE: Self = Self { array: false, local: false };
}

data_types! {
    ServerId = 0, "server_id", Signed;
    Gpt0 = 1, "gpt0", Unsigned;
    Gpc0 = 2, "gpc0", Unsigned;
    Gpc0Rate = 3, "gpc0_rate", Rate;
    ConnCnt = 4, "conn_cnt", Unsigned;
    ConnRate = 5, "conn_rate", Rate;
    ConnCur = 6, "conn_cur", Unsigned, local;
    SessCnt = 7, "sess_cnt", Unsigned;
    SessRate = 8, "sess_rate", Rate;
    HttpReqCnt = 9, "http_req_cnt", Unsigned;
    HttpReqRate = 10, "http_req_rate", Rate;
    HttpErrCnt = 11, "http_err_cnt", Unsigned;
    HttpErrRate = 12, "http_err_rate", Rate;
    BytesInCnt = 13, "bytes_in_cnt", Wide;
    BytesInRate = 14, "bytes_in_rate", Rate;
    BytesOutCnt = 15, "bytes_out_cnt", Wide;
    BytesOutRate = 16, "bytes_out_rate", Rate;
    Gpc1 = 17, "gpc1", Unsigned;
    Gpc1Rate = 18, "gpc1_rate", Rate;
    ServerKey = 19, "server_key", Dict;
    HttpFailCnt = 20, "http_fail_cnt", Unsigned;
    HttpFailRate = 21, "http_fail_rate", Rate;
    Gpt = 22, "gpt", Unsigned, array;
    Gpc = 23, "gpc", Unsigned, array;
    GpcRate = 24, "gpc_rate", Rate, array;
    GlitchCnt = 25, "glitch_cnt", Unsigned;
    GlitchRate = 26, "glitch_rate", Rate;
}

impl DataType {
    /// This type's bit in a table definition.
    #[must_use]
    pub fn bit(self) -> u64 {
        1 << self as u8
    }

    /// Several values, as many as the table definition says.
    #[must_use]
    pub fn is_array(self) -> bool {
        self.flags().array
    }

    /// The value means something only where it was counted (`conn_cur`): it is sent, and the
    /// receiver leaves its own alone.
    #[must_use]
    pub fn is_local(self) -> bool {
        self.flags().local
    }

    /// The types whose bit is set, in wire order.
    pub fn in_set(set: u64) -> impl Iterator<Item = Self> {
        Self::ALL.into_iter().filter(move |t| set & t.bit() != 0)
    }
}

/// One value of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    Signed(i32),
    Unsigned(u32),
    Wide(u64),
    Rate(Rate),
    /// `None` when the entry has no such string.
    Dict(Option<DictRef<'a>>),
}

/// A rate counter as sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rate {
    /// Milliseconds since the current period began. A counter that never counted has the
    /// sender's whole clock here.
    pub age_ms: u32,
    pub current: u32,
    pub previous: u32,
}

/// The most strings either side numbers in one session (`PEER_STKT_CACHE_MAX_ENTRIES`).
pub const DICT_MAX: u32 = 128;

/// A numbered string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DictRef<'a> {
    /// 1 to [`DICT_MAX`].
    pub id: u32,
    /// The string, which replaces whatever had this number; `None` when it was sent before.
    pub text: Option<&'a [u8]>,
}
