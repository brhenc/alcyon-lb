// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Test-only (feature `test-probe`, T462): reading and painting the stack below the caller, to
//! find what a call left there ([`crate::scrub_stack`]'s tests in `alcyon-tls`). Never built into
//! Alcyon: only dev-dependencies turn the feature on.
//!
//! Both functions work on `[rsp - len, rsp)` of their own frame. Called from one frame, one after
//! the other, they see the same bytes: what the calls that frame made in between left below it.
//! `x86_64` only.

/// The margin kept for this module's own frames.
#[cfg(target_arch = "x86_64")]
const MARGIN: usize = 16 * 1024;

/// That [`paint_below`] ran on this thread, and where the thread's stack ends: what
/// [`copy_below`] needs to know, and must not look up (that would overwrite what it copies).
/// Not `Send`: it speaks of one thread's stack.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
pub struct Painted {
    floor: usize,
    _thread: std::marker::PhantomData<*const ()>,
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn refuse() -> ! {
    panic!("the stack has not that much left")
}

/// The lowest address of this thread's stack above its guard area; `usize::MAX` when it cannot be
/// told. Asked of the thread library: `/proc/self/maps` shows the stacks of several threads as
/// one mapping, with guard areas inside that fault (glibc 2.42 and later).
#[cfg(target_arch = "x86_64")]
fn stack_floor() -> usize {
    // SAFETY: `pthread_self` is a live thread; the attributes are read only once the call has
    // filled them, and freed once.
    unsafe {
        let mut attr = std::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
        if libc::pthread_getattr_np(libc::pthread_self(), attr.as_mut_ptr()) != 0 {
            return usize::MAX;
        }
        let (mut low, mut size, mut guard) = (std::ptr::null_mut(), 0, 0);
        let known = libc::pthread_attr_getstack(attr.as_ptr(), &raw mut low, &raw mut size) == 0
            && libc::pthread_attr_getguardsize(attr.as_ptr(), &raw mut guard) == 0;
        libc::pthread_attr_destroy(attr.as_mut_ptr());
        if known { low.addr().saturating_add(guard) } else { usize::MAX }
    }
}

/// Fills the `len` bytes below this call's stack pointer with `byte`.
///
/// # Panics
/// When the thread's stack has not that much left (T757: this is a safe function).
#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub fn paint_below(len: usize, byte: u8) -> Painted {
    let here = std::ptr::from_ref(&byte).addr();
    let floor = stack_floor();
    if here < floor || len.saturating_add(MARGIN) > here - floor {
        refuse();
    }
    // SAFETY: writes only `[rsp - len, rsp)`, stack (checked above) that no live frame uses: nothing is
    // called from here on, and without `nostack` the compiler keeps nothing in the red zone across the asm.
    // `rep stosb` counts up (the ABI keeps the direction flag clear).
    unsafe {
        core::arch::asm!(
            "mov rdi, rsp",
            "sub rdi, rcx",
            "rep stosb",
            inout("rcx") len => _,
            in("al") byte,
            out("rdi") _,
        );
    }
    Painted { floor, _thread: std::marker::PhantomData }
}

/// Copies the `out.len()` bytes below this call's stack pointer into `out` (lowest address first).
///
/// # Panics
/// When the thread's stack has not that much left.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub fn copy_below(out: &mut [u8], painted: Painted) {
    // Plain arithmetic and no call: this frame lies over what is to be copied.
    let here = &raw const out as usize;
    if here < painted.floor || (here - painted.floor) / 2 < out.len() / 2 + MARGIN {
        refuse();
    }
    // SAFETY: reads `[rsp - len, rsp)` (stack: checked above) and
    // writes `out`, which does not overlap the stack below this frame.
    unsafe {
        core::arch::asm!(
            "mov rsi, rsp",
            "sub rsi, rcx",
            "rep movsb",
            inout("rcx") out.len() => _,
            inout("rdi") out.as_mut_ptr() => _,
            out("rsi") _,
        );
    }
}

/// Sets this thread's copy of `tune.alcyon.ssl-zero-buffers` only (until the next settings change),
/// so that a test can run [`crate::scrub_stack`] off without changing the setting for the other
/// tests of its process.
pub fn set_thread_ssl_zero_buffers(on: bool) {
    crate::pool::set_thread_wipe_ssl(on);
}

/// Sets this thread's copy of the `on-free` mode of `tune.alcyon.ssl-zero-buffers` only.
pub fn set_thread_ssl_zero_on_free(on: bool) {
    crate::pool::set_thread_wipe_ssl_free(on);
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    fn drop_token(_: Painted) {}

    /// Before T757 the first call wrote over the guard area and beyond.
    #[test]
    fn more_than_the_stack_is_refused() {
        let too_much = std::thread::Builder::new().stack_size(256 * 1024).spawn(|| drop_token(paint_below(256 * 1024, 0)));
        assert!(too_much.unwrap().join().is_err());
        std::thread::spawn(|| {
            let mut out = vec![0u8; 32 * 1024];
            let painted = paint_below(out.len(), 0xa5);
            copy_below(&mut out, painted);
            assert!(out[..1024].iter().all(|&b| b == 0xa5));
            let more = std::panic::catch_unwind(|| copy_below(&mut vec![0; 2 << 20], painted));
            assert!(more.is_err());
        })
        .join()
        .unwrap();
    }
}
