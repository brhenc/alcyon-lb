// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The connection of a session, in TLS or not. Nothing in it waits: a handshake goes on with
//! every read and write, and is one more reason for `WouldBlock`.

use alcyon_tls::conn::{Plain, TlsCtx, VecInput};
use alcyon_tls::tcp::BindTls;
use alcyon_tls::TlsCryptoProvider;
use rustix::event::{PollFd, PollFlags};
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

#[derive(Debug)]
pub(super) struct Stream {
    sock: TcpStream,
    tls: Option<Box<Tls>>,
}

struct Tls {
    ctx: TlsCtx,
    input: VecInput,
    provider: TlsCryptoProvider,
    /// Its handshake is among those `show info` counts.
    counted: bool,
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls").finish_non_exhaustive()
    }
}

fn tls_error(e: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, e)
}

impl Tls {
    fn new((ctx, provider): (TlsCtx, TlsCryptoProvider)) -> Box<Self> {
        Box::new(Self { ctx, input: VecInput::default(), provider, counted: false })
    }

    /// Sends all there is; `WouldBlock` while the socket does not take it.
    fn flush(&mut self, sock: &mut TcpStream) -> io::Result<()> {
        while self.ctx.wants_write() {
            let n = sock.write(self.ctx.pending_tx())?;
            self.ctx.tx_done(n);
        }
        Ok(())
    }

    /// Reads what the socket has; an end in the middle of a session is an error of the session.
    fn fill(&mut self, sock: &mut TcpStream) -> io::Result<usize> {
        let mut buf = [0; 16 * 1024];
        let n = sock.read(&mut buf)?;
        self.input.extend(&buf[..n], &self.ctx);
        Ok(n)
    }

    fn handshake(&mut self, sock: &mut TcpStream) -> io::Result<()> {
        while self.ctx.is_handshaking() {
            let done = self.ctx.handshake(&mut self.input);
            // The alert of one that failed goes out too.
            let sent = self.flush(sock);
            done.map_err(tls_error)?;
            sent?;
            if self.ctx.is_handshaking() && self.fill(sock)? == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
        }
        if !self.counted {
            self.counted = true;
            alcyon_tls::provider::count_handshake(self.provider);
        }
        Ok(())
    }

    /// Fills `dst` as far as it goes: what was decrypted wakes nobody later.
    fn read(&mut self, sock: &mut TcpStream, dst: &mut [u8]) -> io::Result<usize> {
        self.handshake(sock)?;
        let mut n = 0;
        while n < dst.len() {
            match self.ctx.read_plain(&mut self.input, &mut dst[n..]) {
                Ok(Plain::Data(more)) => n += more,
                Ok(Plain::More) => match self.fill(sock) {
                    Ok(1..) => {}
                    // The next read says it again.
                    _ if n > 0 => break,
                    end => return end,
                },
                Ok(Plain::Closed) => break,
                Err(_) if n > 0 => break,
                Err(e) => return Err(tls_error(e)),
            }
        }
        Ok(n)
    }
}

impl Stream {
    pub(super) fn new(sock: TcpStream) -> Self {
        Self { sock, tls: None }
    }

    /// One this process made, with the session it begins on it.
    pub(super) fn connected(sock: TcpStream, session: (TlsCtx, TlsCryptoProvider)) -> Self {
        Self { sock, tls: Some(Tls::new(session)) }
    }

    /// TLS begins here, as the server; `first` of it was received.
    pub(super) fn secure(&mut self, bind: &Arc<BindTls>, first: &[u8]) {
        let bind = Arc::clone(bind).into_current();
        let provider = bind.provider;
        let mut tls = Tls::new((TlsCtx::accept(bind), provider));
        tls.input.extend(first, &tls.ctx);
        self.tls = Some(tls);
    }

    /// The connection, for the thread that goes on with it.
    pub(super) fn detach(&mut self) -> io::Result<Self> {
        Ok(Self { sock: self.sock.try_clone()?, tls: self.tls.take() })
    }

    pub(super) fn set_nodelay(&self, on: bool) -> io::Result<()> {
        self.sock.set_nodelay(on)
    }

    /// What to wait for; `more` when there is something to write.
    pub(super) fn poll(&self, more: bool) -> PollFd<'_> {
        // In a handshake it is the peer's turn, unless something is still to be sent.
        let out = self.tls.as_ref().map_or(more, |t| t.ctx.wants_write() || (more && !t.ctx.is_handshaking()));
        PollFd::new(&self.sock, if out { PollFlags::IN | PollFlags::OUT } else { PollFlags::IN })
    }
}

impl Read for Stream {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        match &mut self.tls {
            Some(tls) => {
                let read = tls.read(&mut self.sock, dst);
                // An answer of TLS itself, to a key update for one.
                match tls.flush(&mut self.sock) {
                    Err(e) if e.kind() != ErrorKind::WouldBlock && read.is_err() => Err(e),
                    _ => read,
                }
            }
            None => self.sock.read(dst),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        let Some(tls) = &mut self.tls else { return self.sock.write(src) };
        tls.handshake(&mut self.sock)?;
        // Taken only when all before it is sent; then it counts as written, sent or not.
        tls.flush(&mut self.sock)?;
        tls.ctx.write_plain(src).map_err(tls_error)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls.as_mut().map_or(Ok(()), |t| t.flush(&mut self.sock))
    }
}
