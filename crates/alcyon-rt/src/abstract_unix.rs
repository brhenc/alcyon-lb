// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Linux's abstract `AF_UNIX` names (`abns@`, `abnsz@`, `@name`). Other systems have none:
//! the parser refuses them there, and these calls fail.

use std::io;
use std::os::unix::net::SocketAddr;

/// The address of the abstract name `name`.
///
/// # Errors
/// The name is too long, or the system has no abstract names.
pub(crate) fn addr(name: &[u8]) -> io::Result<SocketAddr> {
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt;
        SocketAddr::from_abstract_name(name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err(io::Error::new(io::ErrorKind::Unsupported, "abstract sockets are Linux only"))
    }
}

/// The abstract name `a` is bound to, if any.
pub(crate) fn name(a: &SocketAddr) -> Option<&[u8]> {
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt;
        a.as_abstract_name()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = a;
        None
    }
}
