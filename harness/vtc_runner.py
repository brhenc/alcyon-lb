#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

"""
vtc_runner.py — Standalone Varnish Test Case (VTC) Regression Test Runner for Alcyon.

Parses and executes HAProxy .vtc regression test scripts without external C runtime
dependencies (VTest/Varnish). Supports mock HTTP/TCP servers and clients, macro
expansions, listening port rewriting, target proxy execution, and rich assertion reporting.
"""

import atexit
import argparse
import asyncio
import dataclasses
import glob
import ipaddress
import json
import os
import pty
import threading
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ports  # noqa: E402
import tempfile
import time
import traceback
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# ANSI Color Formatting
# ---------------------------------------------------------------------------

class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"

    @classmethod
    def green(cls, s: str) -> str:
        return f"{cls.GREEN}{s}{cls.RESET}"

    @classmethod
    def red(cls, s: str) -> str:
        return f"{cls.RED}{s}{cls.RESET}"

    @classmethod
    def yellow(cls, s: str) -> str:
        return f"{cls.YELLOW}{s}{cls.RESET}"

    @classmethod
    def cyan(cls, s: str) -> str:
        return f"{cls.CYAN}{s}{cls.RESET}"

    @classmethod
    def bold(cls, s: str) -> str:
        return f"{cls.BOLD}{s}{cls.RESET}"



def vtest_hex(text):
    """Bytes of a `sendhex`/`expect`-style hex string as VTest reads it (vtc_hex_to_bin): whitespace
    and newlines between digits are skipped, any other non-hex character is an error, and an odd last
    digit is the high nibble of a final byte (`if (i & 1) VSB_putc(vsb, b)`: "a5f" is a5 f0)."""
    digits = "".join(ch for ch in text if not ch.isspace())
    bad = next((ch for ch in digits if ch not in "0123456789abcdefABCDEF"), None)
    if bad is not None:
        raise ValueError(f"Illegal hex string ({bad!r})")
    if len(digits) % 2:
        digits += "0"
    return bytes.fromhex(digits)

def get_free_port() -> int:
    """A loopback port outside the ephemeral range, locked against other tests (`ports.py`).
    A port bound at `:0` and closed is ephemeral: the kernel can give it to another test's
    outgoing connection before the proxy binds it."""
    return ports.reserve_port()


# ---------------------------------------------------------------------------
# HTTP Protocol Data Structures & Utilities
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class HttpRequest:
    method: str = "GET"
    url: str = "/"
    proto: str = "HTTP/1.1"
    headers: List[Tuple[str, str]] = dataclasses.field(default_factory=list)
    body: bytes = b""
    body_received: bool = True

    def get_header(self, name: str) -> Optional[str]:
        target = name.lower()
        for k, v in self.headers:
            if k.lower() == target:
                return v
        return None

    def get_headers(self, name: str) -> List[str]:
        target = name.lower()
        return [v for k, v in self.headers if k.lower() == target]


@dataclasses.dataclass
class HttpResponse:
    status: int = 200
    reason: str = "OK"
    proto: str = "HTTP/1.1"
    headers: List[Tuple[str, str]] = dataclasses.field(default_factory=list)
    body: bytes = b""
    last_chunklen: int = 0
    body_received: bool = True

    def get_header(self, name: str) -> Optional[str]:
        target = name.lower()
        for k, v in self.headers:
            if k.lower() == target:
                return v
        return None

    def get_headers(self, name: str) -> List[str]:
        target = name.lower()
        return [v for k, v in self.headers if k.lower() == target]


STANDARD_REASONS = {
    200: "OK",
    201: "Created",
    204: "No Content",
    301: "Moved Permanently",
    302: "Found",
    304: "Not Modified",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Allowed",
    408: "Request Timeout",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
}


async def read_until_bytes(reader: asyncio.StreamReader, delimiter: bytes, max_len: int = 131072) -> bytes:
    """Read from stream until delimiter is found."""
    buf = bytearray()
    while True:
        idx = buf.find(delimiter)
        if idx != -1:
            return bytes(buf)
        chunk = await reader.read(4096)
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
        if len(buf) > max_len:
            raise ValueError(f"Stream exceeded maximum length {max_len} before finding delimiter {delimiter!r}")


async def _read_content_length_body(reader: asyncio.StreamReader, body_bytes: bytearray, cl_hdr: str) -> bytes:
    """Read exactly `cl` bytes of a Content-Length body, pushing any trailing read-ahead back."""
    try:
        cl = int(cl_hdr)
    except ValueError:
        return bytes(body_bytes)
    if cl <= 0:
        if body_bytes:
            reader._buffer[:0] = body_bytes  # type: ignore[attr-defined]
        return b""
    if len(body_bytes) >= cl:
        trailing = body_bytes[cl:]
        if trailing:
            reader._buffer[:0] = trailing  # type: ignore[attr-defined]
        return bytes(body_bytes[:cl])
    needed = cl - len(body_bytes)
    chunk = await reader.readexactly(needed)
    body_bytes.extend(chunk)
    return bytes(body_bytes)


async def _read_chunked_body(reader: asyncio.StreamReader, body_bytes: bytearray) -> bytes:
    """Read a chunked transfer-encoded body from `reader`, starting with `body_bytes` read-ahead."""
    reader._buffer[:0] = body_bytes  # type: ignore[attr-defined]
    out = bytearray()
    while True:
        line = await reader.readline()
        if not line:
            break
        chunk_size_str = line.decode("latin1").split(";")[0].strip()
        if not chunk_size_str:
            continue
        chunk_size = int(chunk_size_str, 16)
        if chunk_size == 0:
            await reader.readline()
            break
        chunk_data = await reader.readexactly(chunk_size)
        out.extend(chunk_data)
        await reader.readline()
    return bytes(out)


async def _expect_close(reader: asyncio.StreamReader) -> None:
    """Wait for peer close (EOF or reset), passing over HTTP whitespace (vct_islws)."""
    _note_assertion()
    while True:
        try:
            extra = await reader.read(1)
        except ConnectionResetError:
            extra = b""
        if not extra:
            break
        if extra not in (b" ", b"\t", b"\r", b"\n"):
            raise AssertionError(f"expect_close: read {extra!r} instead of a close")


async def parse_http_request(reader: asyncio.StreamReader, headers_only: bool = False) -> Optional[HttpRequest]:
    """Parse HTTP request from stream. `headers_only` (rxreqhdrs) leaves the body in the stream."""
    header_data = await read_until_bytes(reader, b"\r\n\r\n")
    if not header_data:
        return None

    if b"\r\n\r\n" in header_data:
        sep = b"\r\n\r\n"
    elif b"\n\n" in header_data:
        sep = b"\n\n"
    else:
        return None

    parts = header_data.split(sep, 1)
    hdr_block = parts[0].decode("latin1")
    lines = [line.strip("\r") for line in hdr_block.split("\n")]
    if not lines or not lines[0].strip():
        return None

    req_line_parts = lines[0].split()
    if len(req_line_parts) >= 3:
        method = req_line_parts[0]
        url = req_line_parts[1]
        proto = req_line_parts[2]
    elif len(req_line_parts) == 2:
        method = req_line_parts[0]
        url = req_line_parts[1]
        proto = "HTTP/1.1"
    else:
        method = req_line_parts[0] if req_line_parts else "GET"
        url = "/"
        proto = "HTTP/1.1"

    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers.append((k.strip(), v.lstrip(" \t")))

    req = HttpRequest(method=method, url=url, proto=proto, headers=headers)

    body_bytes = bytearray(parts[1]) if len(parts) > 1 else bytearray()
    if headers_only:
        reader._buffer[:0] = body_bytes  # type: ignore[attr-defined]
        req.body_received = False
        return req
    cl_hdr = req.get_header("Content-Length")
    te_hdr = req.get_header("Transfer-Encoding")

    if te_hdr and "chunked" in te_hdr.lower():
        req.body = await _read_chunked_body(reader, body_bytes)
        return req
    elif cl_hdr is not None:
        req.body = await _read_content_length_body(reader, body_bytes, cl_hdr)
        return req

    req.body = bytes(body_bytes)
    return req


async def parse_http_response(reader: asyncio.StreamReader, req_method: str = "GET", headers_only: bool = False) -> Optional[HttpResponse]:
    """Parse HTTP response from stream. With `headers_only` (vtest `rxresphdrs`) the body is left
    unread in the reader, for a later `recv`."""
    header_data = await read_until_bytes(reader, b"\r\n\r\n")
    if not header_data:
        return None

    if b"\r\n\r\n" in header_data:
        sep = b"\r\n\r\n"
    elif b"\n\n" in header_data:
        sep = b"\n\n"
    else:
        return None

    parts = header_data.split(sep, 1)
    hdr_block = parts[0].decode("latin1")
    lines = [line.strip("\r") for line in hdr_block.split("\n")]
    if not lines or not lines[0].strip():
        return None

    status_line_parts = lines[0].split(None, 2)
    proto = status_line_parts[0] if len(status_line_parts) >= 1 else "HTTP/1.1"
    try:
        status = int(status_line_parts[1]) if len(status_line_parts) >= 2 else 200
    except ValueError:
        status = 200
    reason = status_line_parts[2] if len(status_line_parts) >= 3 else STANDARD_REASONS.get(status, "OK")

    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers.append((k.strip(), v.lstrip(" \t")))

    resp = HttpResponse(status=status, reason=reason, proto=proto, headers=headers)

    body_bytes = bytearray(parts[1]) if len(parts) > 1 else bytearray()
    if headers_only:
        reader._buffer[:0] = body_bytes  # type: ignore[attr-defined]
        resp.body_received = False
        return resp
    if req_method.upper() == "HEAD" or status in (204, 304) or (100 <= status < 200):
        # Preserve any trailing bytes (e.g. a subsequent 101 or 200 response in the same read).
        if body_bytes:
            reader._buffer[:0] = body_bytes  # type: ignore[attr-defined]
        resp.body = b""
        return resp

    cl_hdr = resp.get_header("Content-Length")
    te_hdr = resp.get_header("Transfer-Encoding")

    if te_hdr and "chunked" in te_hdr.lower():
        resp.body = await _read_chunked_body(reader, body_bytes)
        return resp
    elif cl_hdr is not None:
        resp.body = await _read_content_length_body(reader, body_bytes, cl_hdr)
        return resp
    else:
        # Read until EOF
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                break
            body_bytes.extend(chunk)

    resp.body = bytes(body_bytes)
    return resp


# ---------------------------------------------------------------------------
# VTC Tokenizer and AST Definitions
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ActionItem:
    cmd: str
    args: List[str]
    raw_line: str = ""
    line_no: int = 0
    block_content: Optional[str] = None


@dataclasses.dataclass
class ServerBlock:
    server_id: str
    opts_before: List[str]
    actions: List[ActionItem]
    modifiers_after: List[str]
    repeat: int = 1
    start_immediate: bool = False


@dataclasses.dataclass
class ClientBlock:
    client_id: str
    opts_before: List[str]
    actions: List[ActionItem]
    modifiers_after: List[str]
    connect_target: str = ""
    repeat: int = 1
    start_immediate: bool = False
    run_immediate: bool = False
    proxy_spec: Optional[Tuple[int, str]] = None


@dataclasses.dataclass
class HaproxyBlock:
    haproxy_id: str
    opts_before: List[str]
    conf_type: str  # '-conf', '-conf-OK', '-conf-BAD'
    conf_text: str
    modifiers_after: List[str]
    start_immediate: bool = False


@dataclasses.dataclass
class TopDirective:
    cmd: str
    args: List[str]
    block_content: Optional[str] = None
    line_no: int = 0
    # `haproxy hN -conf-BAD {regex} {config}`: the first block, which the diagnostic the
    # check prints must match (empty: anything goes).
    expect_stderr: Optional[str] = None


def find_block_braces(s: str) -> Tuple[int, int]:
    """
    Find opening and closing indices of a top-level { ... } block,
    correctly ignoring comments, double-quoted strings, and ${macro} expansions.
    """
    first_brace = -1
    last_brace = -1
    brace_count = 0
    macro_depth = 0
    in_quote = False

    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            i += 2
            continue
        if c == '"' and brace_count == 0:
            # vtest's tokenizer counts braces and nothing else inside a { } block, so a
            # lone `"` in a shell script (`-cc 'streq(a,"a)'`) does not open a string.
            in_quote = not in_quote
        elif not in_quote:
            if c == "#" and first_brace == -1:
                eol = s.find("\n", i)
                if eol == -1:
                    break
                i = eol
                continue
            if c == "{":
                if i > 0 and s[i - 1] == "$":
                    macro_depth += 1
                elif macro_depth > 0:
                    macro_depth += 1
                else:
                    if first_brace == -1:
                        first_brace = i
                    brace_count += 1
            elif c == "}":
                if macro_depth > 0:
                    macro_depth -= 1
                else:
                    brace_count -= 1
                    if brace_count == 0 and first_brace != -1:
                        last_brace = i
                        return first_brace, last_brace
        i += 1
    return first_brace, last_brace


class VtcParser:
    """Parser for Varnish Test Case (.vtc) files."""

    def __init__(self, content: str, filepath: str):
        self.raw_content = content
        self.filepath = filepath
        self.title: str = os.path.basename(filepath)
        self.features: List[List[str]] = []
        self.directives: List[TopDirective] = []

    def _splice_includes(self, content: str, seen: set) -> str:
        """Replaces each `include <path>` line with the contents of that file.

        `${testdir}` resolves to the directory of the file doing the including, which is
        how vtest defines it. A file already spliced on this path is not spliced again,
        so a cycle terminates instead of exhausting memory.
        """
        out = []
        testdir = os.path.dirname(os.path.abspath(self.filepath))
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped.startswith("include "):
                out.append(line)
                continue
            target = stripped[len("include "):].strip().strip('"')
            target = target.replace("${testdir}", testdir)
            path = target if os.path.isabs(target) else os.path.join(testdir, target)
            real = os.path.realpath(path)
            if real in seen or not os.path.isfile(real):
                # A missing include is left as-is so the directive surfaces as an
                # unknown command rather than vanishing into a silent pass.
                out.append(line)
                continue
            seen.add(real)
            with open(real, "r", encoding="utf-8", errors="replace") as f:
                out.append(self._splice_includes(f.read(), seen))
        return "\n".join(out)

    def parse(self) -> None:
        # 0. Splice in `include ${testdir}/x.vtci` before anything else.
        #
        # vtest reads the included file in place, so the directives inside it belong to
        # this test. Skipping the line left those tests with nothing to run, and a test
        # that runs nothing used to be reported as a pass.
        self.raw_content = self._splice_includes(self.raw_content, set())

        # 1. Handle backslash line continuations
        lines = self.raw_content.splitlines()
        normalized_lines: List[Tuple[int, str]] = []
        cur_line = ""
        start_idx = 1

        for idx, line in enumerate(lines, start=1):
            stripped = line.rstrip()
            if stripped.endswith("\\"):
                if not cur_line:
                    start_idx = idx
                cur_line += stripped[:-1] + " "
            else:
                if cur_line:
                    cur_line += line
                    normalized_lines.append((start_idx, cur_line))
                    cur_line = ""
                else:
                    normalized_lines.append((idx, line))

        # 2. Tokenize top-level directives & handle { ... } nesting
        i = 0
        while i < len(normalized_lines):
            line_no, line = normalized_lines[i]
            trimmed = line.strip()

            if not trimmed or trimmed.startswith("#"):
                i += 1
                continue

            fb, lb = find_block_braces(trimmed)
            if fb != -1:
                j = i
                acc = []
                fb_all = -1
                lb_all = -1
                while j < len(normalized_lines):
                    acc.append(normalized_lines[j][1])
                    text = "\n".join(acc)
                    fb_all, lb_all = find_block_braces(text)
                    if lb_all != -1:
                        # `-conf-BAD {expected} {config}`: a second block follows.
                        rest = text[lb_all + 1:].lstrip()
                        if (text.startswith("haproxy") and "-conf-BAD" in text[:fb_all]
                                and rest.startswith("{") and find_block_braces(rest)[1] == -1):
                            j += 1
                            continue
                        break
                    j += 1

                full_block_str = "\n".join(acc)
                i = j + 1
                self._parse_statement_with_block(line_no, full_block_str, fb_all, lb_all)
            else:
                i += 1
                self._parse_single_statement(line_no, trimmed)

    def _parse_single_statement(self, line_no: int, stmt: str) -> None:
        try:
            tokens = shlex.split(stmt, comments=True)
        except ValueError:
            tokens = stmt.split()
        if not tokens:
            return

        cmd = tokens[0]
        args = tokens[1:]

        if cmd in ("varnishtest", "vtest") and args:
            self.title = args[0]
        elif cmd == "feature":
            self.features.append(args)

        self.directives.append(TopDirective(cmd=cmd, args=args, line_no=line_no))

    def _parse_statement_with_block(self, line_no: int, block_str: str, first_brace: int = -1, last_brace: int = -1) -> None:
        if first_brace == -1 or last_brace == -1:
            first_brace, last_brace = find_block_braces(block_str)

        before_brace = block_str[:first_brace].strip()
        inside_brace = block_str[first_brace + 1:last_brace]
        after_brace = block_str[last_brace + 1:].strip()

        try:
            before_tokens = shlex.split(before_brace, comments=True)
        except ValueError:
            before_tokens = before_brace.split()

        try:
            after_tokens = shlex.split(after_brace, comments=True)
        except ValueError:
            after_tokens = after_brace.split()

        if not before_tokens:
            return

        cmd = before_tokens[0]
        expect_stderr = None
        if cmd == "haproxy" and "-conf-BAD" in before_tokens and after_brace.startswith("{"):
            # Two blocks: the expected diagnostic, then the config. Taking the first for the
            # config ran the check on nothing, which succeeds, for every binary.
            expect_stderr = inside_brace
            fb2, lb2 = find_block_braces(after_brace)
            if fb2 != -1 and lb2 != -1:
                inside_brace = after_brace[fb2 + 1:lb2]
                after_brace = after_brace[lb2 + 1:].strip()
                try:
                    after_tokens = shlex.split(after_brace, comments=True)
                except ValueError:
                    after_tokens = after_brace.split()
        args = before_tokens[1:] + after_tokens

        self.directives.append(
            TopDirective(
                cmd=cmd,
                args=args,
                block_content=inside_brace,
                line_no=line_no,
                expect_stderr=expect_stderr,
            )
        )


def vtc_split(line: str) -> List[str]:
    """Split a vtc command line the way varnishtest does: whitespace separates words,
    "..." and '...' quote (backslash escapes inside double quotes), and {...} is one
    word taken verbatim (nested braces balanced) with its quotes left alone. shlex
    would strip the quotes inside `{Basic realm="protected area"}`."""
    out: List[str] = []
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if c.isspace():
            i += 1
            continue
        if c == "#":
            break
        word = ""
        while i < n and not line[i].isspace():
            c = line[i]
            if c == "{" and not word:
                depth, j = 1, i + 1
                while j < n and depth:
                    depth += (line[j] == "{") - (line[j] == "}")
                    j += 1
                if depth:
                    raise ValueError("unbalanced brace")
                word += line[i + 1:j - 1]
                i = j
            elif c in "\"'":
                j = i + 1
                while j < n and line[j] != c:
                    if c == '"' and line[j] == "\\" and j + 1 < n and line[j + 1] in '"\\':
                        j += 1
                    word += line[j]
                    j += 1
                if j >= n:
                    raise ValueError("unbalanced quote")
                i = j + 1
            elif c == "\\" and i + 1 < n:
                word += line[i + 1]
                i += 2
            elif c == "#":
                i = n
            else:
                word += c
                i += 1
        out.append(word)
    return out


def parse_inner_actions(block_content: str) -> List[ActionItem]:
    """Parse sequential commands inside server/client/stream { ... } block."""
    actions: List[ActionItem] = []
    lines = block_content.splitlines()

    normalized: List[Tuple[int, str]] = []
    cur_line = ""
    start_no = 1
    for idx, l in enumerate(lines, start=1):
        stripped = l.rstrip()
        if stripped.endswith("\\"):
            if not cur_line:
                start_no = idx
            cur_line += stripped[:-1] + " "
        else:
            if cur_line:
                cur_line += l
                normalized.append((start_no, cur_line))
                cur_line = ""
            else:
                normalized.append((idx, l))

    i = 0
    while i < len(normalized):
        line_no, raw = normalized[i]
        trimmed = raw.strip()
        if not trimmed or trimmed.startswith("#"):
            i += 1
            continue

        if re.match(r"^stream\s+\S+\s*\{", trimmed):
            j = i
            acc: List[str] = []
            fb_all = -1
            lb_all = -1
            while j < len(normalized):
                acc.append(normalized[j][1])
                text = "\n".join(acc)
                fb_all, lb_all = find_block_braces(text)
                if lb_all != -1:
                    break
                j += 1
            if fb_all != -1 and lb_all != -1:
                text = "\n".join(acc)
                before = text[:fb_all].strip()
                inside = text[fb_all + 1:lb_all]
                after = text[lb_all + 1:].strip()
                try:
                    before_tokens = vtc_split(before)
                except ValueError:
                    before_tokens = before.split()
                try:
                    after_tokens = vtc_split(after) if after else []
                except ValueError:
                    after_tokens = after.split() if after else []
                if before_tokens:
                    actions.append(
                        ActionItem(
                            cmd=before_tokens[0],
                            args=before_tokens[1:] + after_tokens,
                            raw_line=text,
                            line_no=line_no,
                            block_content=inside,
                        )
                    )
                i = j + 1
                continue

        try:
            tokens = vtc_split(trimmed)
        except ValueError:
            tokens = trimmed.split()

        if not tokens:
            i += 1
            continue

        cmd = tokens[0]
        args = tokens[1:]
        actions.append(ActionItem(cmd=cmd, args=args, raw_line=trimmed, line_no=line_no))
        i += 1

    return actions


# varnishtest matches with POSIX ERE, which has bracket expressions Python's `re` does
# not: `[[:digit:]]` compiles in Python as the class `[[:digit]` followed by a literal
# `]`, so it silently matches the wrong thing instead of raising. Every health-check
# reg-test writes its `check duration` assertion that way.
_POSIX_CLASSES = {
    "alpha": "a-zA-Z",
    "digit": "0-9",
    "alnum": "a-zA-Z0-9",
    "upper": "A-Z",
    "lower": "a-z",
    "xdigit": "0-9A-Fa-f",
    "space": r"\s",
    "blank": r" \t",
    "word": r"\w",
    "punct": r"!-/:-@\[-`{-~",
    "cntrl": r"\x00-\x1f\x7f",
    "print": r"\x20-\x7e",
    "graph": r"\x21-\x7e",
}


def _posix_classes_to_python(pattern: str) -> str:
    """Rewrites POSIX bracket expressions into the ranges Python's `re` understands."""
    return re.sub(
        r"\[:(\w+):\]",
        lambda m: _POSIX_CLASSES.get(m.group(1), m.group(0)),
        pattern,
    )


def _unescape_vtc_string(text: str) -> str:
    """Resolves the backslash escapes varnishtest applies to a double-quoted string."""
    out = []
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            hexa = text[i + 2:i + 4]
            if nxt == "x" and len(hexa) == 2 and all(c in "0123456789abcdefABCDEF" for c in hexa):
                # `\xHH` is one byte; the runner carries bytes as latin-1 characters.
                out.append(chr(int(hexa, 16)))
                i += 4
                continue
            out.append({"n": "\n", "r": "\r", "t": "\t"}.get(nxt, nxt))
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# Macro Engine
# ---------------------------------------------------------------------------

class MacroEngine:
    """Evaluates and expands dynamic macros and environment variables."""

    def __init__(self, initial_macros: Optional[Dict[str, str]] = None):
        self.macros: Dict[str, str] = dict(initial_macros or {})

    def set(self, key: str, value: Any) -> None:
        self.macros[key] = str(value)

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        if key in self.macros:
            return self.macros[key]
        if key in os.environ:
            return os.environ[key]
        return default

    def expand(self, text: str, max_depth: int = 10) -> str:
        """Expand all ${var} and ${var-default} occurrences."""
        if not text or "$" not in text:
            return text

        pattern = re.compile(r"\$\{([a-zA-Z0-9_]+)(?:[:-]([^}]*))?\}")

        cur = text
        for _ in range(max_depth):
            matched = False

            def repl(m: re.Match) -> str:
                nonlocal matched
                matched = True
                var_name = m.group(1)
                default_val = m.group(2)
                val = self.get(var_name)
                if val is not None:
                    return val
                if default_val is not None:
                    return default_val
                return m.group(0)

            new_text = pattern.sub(repl, cur)
            if not matched or new_text == cur:
                break
            cur = new_text

        return cur


# ---------------------------------------------------------------------------
# Expectation Evaluation & Diff Formatting
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ExpectationResult:
    passed: bool
    expr: str
    op: str
    expected: str
    actual: Optional[str] = None
    error_message: Optional[str] = None


def worker_pid(master: int, timeout: float = 2.0) -> int:
    """The first child of a master-worker HAProxy, once it has forked one."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(f"/proc/{master}/task/{master}/children") as f:
                kids = f.read().split()
            if kids:
                return int(kids[0])
        except OSError:
            pass
        time.sleep(0.01)
    return master


def decode_escapes(s: str) -> str:
    """Safely decode common escape sequences without double unescaping."""
    return s.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t")


def decode_hex_escapes(s: str) -> str:
    """`\\xHH` is one byte in a varnishtest string; the runner carries bytes as latin-1.

    For text `shlex` has already unquoted: a backslash that is not part of `\\xHH`, `\\n`, `\\r` or
    `\\t` stays as it is, so nothing is unescaped twice.
    """
    return decode_escapes(re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s))


# Assertions actually evaluated, process-wide. A pass has to mean an assertion was made
# and held; counting declared directives instead let `cache/caching_rules.vtc` -- 93
# `expect` statements, two mock servers started, no proxy launched, no client run -- be
# reported PASS in 0.00s.
_assertion_total = 0


def assertions_evaluated() -> int:
    return _assertion_total


def _note_assertion() -> None:
    global _assertion_total
    _assertion_total += 1


def reset_assertion_counter() -> None:
    global _assertion_total
    _assertion_total = 0


def evaluate_expectation(*args, **kwargs) -> "ExpectationResult":
    """Counting front door for `_evaluate_expectation`."""
    _note_assertion()
    return _evaluate_expectation(*args, **kwargs)


def _expect_field(
    expr: str,
    resp: Optional["HttpResponse"],
    req: Optional["HttpRequest"],
    h2_stream: Optional["H2Stream"] = None,
    h2_conn: Optional["H2Connection"] = None,
):
    """(known, value) for an expectation target such as `resp.status`, `req.http.x`, or H2 fields."""
    if expr == "resp.status":
        return True, str(resp.status) if resp else None
    if expr == "resp.reason":
        return True, resp.reason if resp else None
    if expr == "resp.proto":
        return True, resp.proto if resp else None
    if expr.startswith("resp.http."):
        return True, resp.get_header(expr[len("resp.http."):]) if resp else None
    if expr == "resp.body":
        return True, (resp.body.decode("latin1", errors="replace") if resp and resp.body_received else None)
    if expr == "resp.bodylen":
        return True, (str(len(resp.body)) if resp and resp.body_received else None)
    if expr == "resp.chunklen":
        return True, str(resp.last_chunklen) if resp else "0"
    if expr == "req.method":
        return True, req.method if req else None
    if expr == "req.url":
        return True, req.url if req else None
    if expr == "req.proto":
        return True, req.proto if req else None
    if expr.startswith("req.http."):
        return True, req.get_header(expr[len("req.http."):]) if req else None
    if expr == "req.body":
        return True, (req.body.decode("latin1", errors="replace") if req and req.body_received else None)
    if expr == "req.bodylen":
        return True, (str(len(req.body)) if req and req.body_received else None)

    # HTTP/2 expectation fields
    if expr == "settings.ack":
        ack = h2_stream.last_settings_ack if (h2_stream and h2_stream.last_settings_ack is not None) else (
            h2_conn.last_settings_ack if h2_conn else None
        )
        return True, ("true" if ack else "false") if ack is not None else None
    if expr == "rst.err":
        err = h2_stream.last_rst_err if h2_stream else None
        return True, H2_ERRORS.get(err, str(err)) if err is not None else None
    if expr.startswith("goaway."):
        ga = (h2_stream.last_goaway if (h2_stream and h2_stream.last_goaway is not None) else (
            h2_conn.last_goaway if h2_conn else None
        ))
        if expr == "goaway.laststream":
            return True, str(ga[0]) if ga is not None else None
        if expr == "goaway.err":
            return True, H2_ERRORS.get(ga[1], str(ga[1])) if ga is not None else None
        if expr == "goaway.debug":
            return True, ga[2] if ga is not None else None
    if expr == "winup.size":
        sz = h2_stream.last_winup_size if h2_stream else None
        return True, str(sz) if sz is not None else None
    if expr == "stream.state":
        return True, h2_stream.state if h2_stream else None
    if expr == "stream.window":
        return True, str(h2_stream.window) if h2_stream else None
    if expr == "stream.peer_window":
        return True, str(h2_stream.peer_window) if h2_stream else None
    if expr == "stream.dependency":
        return True, str(h2_stream.dependency) if h2_stream else None
    if expr == "stream.weight":
        return True, str(h2_stream.weight) if h2_stream else None
    if expr.startswith("frame."):
        lf = (h2_stream.last_frame if (h2_stream and h2_stream.last_frame is not None) else (
            h2_conn.last_frame if h2_conn else None
        ))
        if expr == "frame.type":
            return True, lf.type_name if lf else None
        if expr == "frame.len":
            return True, str(len(lf.payload)) if lf else None
        if expr == "frame.flags":
            return True, str(lf.flags) if lf else None
        if expr == "frame.stream":
            return True, str(lf.stream_id) if lf else None

    return False, None


def _evaluate_expectation(
    expr: str,
    op: str,
    expected_val: str,
    resp: Optional[HttpResponse] = None,
    req: Optional[HttpRequest] = None,
    h2_stream: Optional["H2Stream"] = None,
    h2_conn: Optional["H2Connection"] = None,
) -> ExpectationResult:
    """Evaluate an 'expect <expr> <op> <expected>' statement."""
    exp_clean = expected_val
    if (exp_clean.startswith('"') and exp_clean.endswith('"')) or (
        exp_clean.startswith("'") and exp_clean.endswith("'")
    ):
        exp_clean = exp_clean[1:-1]
    exp_clean = decode_hex_escapes(exp_clean)

    is_undef_check = exp_clean == "<undef>"
    known, actual_val = _expect_field(expr, resp, req, h2_stream=h2_stream, h2_conn=h2_conn)
    if not known:
        return ExpectationResult(
            passed=False,
            expr=expr,
            op=op,
            expected=expected_val,
            actual=None,
            error_message=f"Unsupported expectation target: {expr}",
        )
    # vtest resolves the right-hand side the same way (`cmd_var_resolve`):
    # `expect resp.http.a == resp.http.b` compares two headers.
    rhs_known, rhs_val = _expect_field(exp_clean, resp, req, h2_stream=h2_stream, h2_conn=h2_conn)
    if rhs_known and rhs_val is not None:
        exp_clean = rhs_val

    # 3. Perform comparison
    passed = False

    if is_undef_check:
        if op == "==":
            passed = actual_val is None
        elif op == "!=":
            passed = actual_val is not None
        else:
            return ExpectationResult(
                passed=False,
                expr=expr,
                op=op,
                expected=expected_val,
                actual=actual_val,
                error_message=f"Operator '{op}' not supported for <undef> assertion",
            )
    else:
        if actual_val is None:
            passed = False
        elif op in ("==", "!=") and expr in ("rst.err", "goaway.err"):
            actual_code = parse_h2_error_code(actual_val)
            try:
                exp_code = parse_h2_error_code(exp_clean)
                passed = (actual_code == exp_code) if op == "==" else (actual_code != exp_code)
            except ValueError:
                passed = (actual_val == exp_clean) if op == "==" else (actual_val != exp_clean)
        elif op == "==":
            if actual_val.isdigit() and exp_clean.isdigit():
                passed = int(actual_val) == int(exp_clean)
            else:
                passed = actual_val == exp_clean
        elif op == "!=":
            if actual_val.isdigit() and exp_clean.isdigit():
                passed = int(actual_val) != int(exp_clean)
            else:
                passed = actual_val != exp_clean
        elif op == "~":
            passed = bool(re.search(exp_clean, actual_val))
        elif op == "!~":
            passed = not bool(re.search(exp_clean, actual_val))
        elif op == "<":
            passed = float(actual_val) < float(exp_clean)
        elif op == ">":
            passed = float(actual_val) > float(exp_clean)
        elif op == "<=":
            passed = float(actual_val) <= float(exp_clean)
        elif op == ">=":
            passed = float(actual_val) >= float(exp_clean)
        else:
            return ExpectationResult(
                passed=False,
                expr=expr,
                op=op,
                expected=expected_val,
                actual=actual_val,
                error_message=f"Unknown operator: {op}",
            )

    return ExpectationResult(
        passed=passed,
        expr=expr,
        op=op,
        expected=expected_val,
        actual=actual_val if actual_val is not None else "<undef>",
    )


def format_expectation_diff(res: ExpectationResult) -> str:
    """Format colored diff for a failed expectation."""
    lines = [
        f"  {Color.red('FAIL: Expectation failed:')} expect {res.expr} {res.op} {res.expected}",
        f"    Target:   {Color.cyan(res.expr)}",
        f"    Operator: {res.op}",
        f"    {Color.green('Expected:')} {res.expected!r} (len {len(res.expected) if res.expected else 0}) hex: {res.expected.encode().hex() if res.expected else ''}",
        f"    {Color.red('Actual:  ')} {res.actual!r} (len {len(res.actual) if res.actual else 0}) hex: {res.actual.encode().hex() if res.actual else ''}",
    ]
    if res.error_message:
        lines.append(f"    {Color.yellow('Note:')}     {res.error_message}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HAProxy Config Preprocessing & Listener Allocation
# ---------------------------------------------------------------------------

def preprocess_haproxy_config(
    raw_cfg: str,
    macro_engine: MacroEngine,
    haproxy_id: str,
) -> Tuple[str, Dict[str, int]]:
    """
    Allocate listening ports for bind "fd@${fe}" directives and rewrite config
    into Alcyon-compatible syntax.
    """
    allocated_ports: Dict[str, int] = {}
    lines = raw_cfg.splitlines()
    out_lines: List[str] = []

    cur_section_type = ""
    cur_section_name = ""

    # .if / .elif / .else / .endif are Alcyon's job now (crates/alcyon-config/src/preproc.rs,
    # called from parse_str). This used to strip them, with a rule that kept any block whose
    # condition mentioned "feature" and dropped every other block wholesale -- so 46 tests
    # silently lost configuration HAProxy would have kept, .else fell through as a directive,
    # and the harness rather than the daemon decided which branch was taken. Every reg-test
    # number this project quoted was measured through that filter.
    cleaned_lines: List[str] = list(lines)

    # Which section headers already carry their own `bind`? A bare `listen <name>` gets a
    # synthetic bind below so the section has somewhere to listen, but `listen mysql1` +
    # `bind "fd@${mysql1}"` allocates the same port under the same key twice and emits the
    # line twice. Alcyon refuses the duplicate and the whole listener is lost, so the proxy's
    # own health check reports "Connection refused" against a port it was meant to serve.
    _section_has_own_bind: Dict[int, bool] = {}
    _cur_header_idx = -1
    for _idx, _line in enumerate(cleaned_lines):
        _t = _line.strip()
        if re.match(r"^(listen|frontend|backend|defaults|global|peers)\b", _t):
            _cur_header_idx = _idx
            _section_has_own_bind[_idx] = False
        elif _t.startswith("bind") and _cur_header_idx >= 0:
            _section_has_own_bind[_cur_header_idx] = True

    for line_idx, line in enumerate(cleaned_lines):
        trimmed = line.strip()

        # Check section headers
        sec_m = re.match(r"^(listen|frontend|backend|defaults|global|peers)\b(?:\s+([^\s{]+))?", trimmed)
        if sec_m:
            cur_section_type = sec_m.group(1)
            cur_section_name = sec_m.group(2) or ""

        # Check for bind "fd@${fe}" or bind fd@${fe}
        bind_m = re.match(r"^(bind\s+)(?:\"([a-zA-Z0-9_\$\{\}\+]*)fd@\${([a-zA-Z0-9_]+)}\"|([a-zA-Z0-9_\$\{\}\+]*)fd@\${([a-zA-Z0-9_]+)})(.*)$", trimmed)
        if bind_m:
            prefix = bind_m.group(1)
            var_name = bind_m.group(3) or bind_m.group(5)
            rest_opts = bind_m.group(6) or ""
            # `quic+fd@` is a UDP socket in vtest; it stays a QUIC bind (T528), not a TCP one.
            bind_proto = macro_engine.expand(bind_m.group(2) if bind_m.group(2) is not None else bind_m.group(4))
            bind_addr = "quic4@" if bind_proto.startswith("quic") else ""

            if var_name not in allocated_ports:
                port = get_free_port()
                allocated_ports[var_name] = port
            else:
                port = allocated_ports[var_name]

            # Populate macros
            macro_engine.set(f"{haproxy_id}_{var_name}_addr", "127.0.0.1")
            macro_engine.set(f"{haproxy_id}_{var_name}_port", str(port))
            macro_engine.set(f"{haproxy_id}_{var_name}_sock", f"127.0.0.1:{port}")
            macro_engine.set(var_name, str(port))

            if cur_section_name and (var_name == cur_section_name or f"{haproxy_id}_{cur_section_name}_port" not in macro_engine.macros):
                macro_engine.set(f"{haproxy_id}_{cur_section_name}_addr", "127.0.0.1")
                macro_engine.set(f"{haproxy_id}_{cur_section_name}_port", str(port))
                macro_engine.set(f"{haproxy_id}_{cur_section_name}_sock", f"127.0.0.1:{port}")

            # A `bind` becomes a `bind`, in every section type. This used to comment the
            # line out inside a `listen` and fold the address into the section header
            # instead -- the HAProxy 1.x `listen <name> <addr>:<port>` form, which
            # HAProxy has not accepted for years and which Alcyon rejects with "please use
            # the 'bind' keyword". That single rewrite accounted for 36 of 133 reg-test
            # failures, all of them the harness generating a config style neither proxy
            # would load.
            out_lines.append(f"    bind {bind_addr}127.0.0.1:{port}{rest_opts}")
            continue

        # Check if line is 'listen <name>' without address
        listen_no_addr_m = re.match(r"^(\s*listen\s+([^\s{]+))\s*$", line)
        if listen_no_addr_m and _section_has_own_bind.get(line_idx, False):
            # The section binds itself; leave the header alone and let its own `bind` line
            # be rewritten by the branch above.
            out_lines.append(line)
            continue
        if listen_no_addr_m:
            l_name = listen_no_addr_m.group(2)
            if l_name not in allocated_ports:
                port = get_free_port()
                allocated_ports[l_name] = port
            else:
                port = allocated_ports[l_name]

            macro_engine.set(f"{haproxy_id}_{l_name}_addr", "127.0.0.1")
            macro_engine.set(f"{haproxy_id}_{l_name}_port", str(port))
            macro_engine.set(f"{haproxy_id}_{l_name}_sock", f"127.0.0.1:{port}")

            # Same reason: a bare `listen <name>` keeps its own line and gets a `bind`
            # underneath, rather than an address folded into the header.
            out_lines.append(f"listen {l_name}")
            out_lines.append(f"    bind 127.0.0.1:{port}")
            continue

        out_lines.append(line)

    rewritten_cfg = "\n".join(out_lines)
    expanded_cfg = macro_engine.expand(rewritten_cfg)
    return expanded_cfg, allocated_ports


# ---------------------------------------------------------------------------
# Mock Server & Mock Client Asynchronous Runners
# ---------------------------------------------------------------------------


_SYSLOG_LEVELS = {
    "emerg": 0,
    "panic": 0,
    "alert": 1,
    "crit": 2,
    "err": 3,
    "error": 3,
    "warning": 4,
    "warn": 4,
    "notice": 5,
    "info": 6,
    "debug": 7,
}


def _syslog_severity(msg: str) -> Optional[int]:
    m = re.match(r"^<(\d+)>", msg)
    return int(m.group(1)) % 8 if m else None


class SyslogRunner:
    """A varnishtest `syslog` block: a UDP collector that records datagrams.

    HAProxy's health-check and logging reg-tests assert on syslog output, so the
    harness has to be a real collector rather than a stub. Capital-letter ids are
    syslog servers in varnishtest (`syslog S ...`), which is why they need their own
    macros -- `${S_addr}` and `${S_port}` -- alongside the lowercase server ones.
    """

    def __init__(self, syslog_id: str, macro_engine, expectations, block: Optional[str] = None,
                 barriers: Optional[Dict[str, asyncio.Barrier]] = None, repeat: int = 1,
                 level: Optional[str] = None, verbose: bool = False):
        self.syslog_id = syslog_id
        self.macro_engine = macro_engine
        self.expectations = expectations      # list of regex strings to match
        self.block = block
        self.barriers = barriers or {}
        self.repeat = repeat
        self.level = level
        self.verbose = verbose
        self.sock: Optional[socket.socket] = None
        self.port = 0
        self.received: List[str] = []
        self._recv_idx = 0
        self._thread: Optional[threading.Thread] = None
        self._task: Optional[asyncio.Task] = None
        self._stop = threading.Event()

    def initialize_socket(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.macro_engine.set(f"{self.syslog_id}_addr", "127.0.0.1")
        self.macro_engine.set(f"{self.syslog_id}_port", str(self.port))
        self.macro_engine.set(f"{self.syslog_id}_sock", f"127.0.0.1:{self.port}")

    def start(self) -> None:
        def loop():
            while not self._stop.is_set():
                try:
                    data, _ = self.sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                msg = data.decode("utf-8", "replace")
                self.received.append(msg)
                if self.verbose:
                    print(f"     {Color.DIM}[syslog {self.syslog_id}] recv {msg.strip()}{Color.RESET}")
        self._thread = threading.Thread(target=loop, daemon=True)
        self._thread.start()
        try:
            loop_obj = asyncio.get_running_loop()
            self._task = loop_obj.create_task(self._run_script())
        except RuntimeError:
            pass

    async def _run_script(self) -> None:
        if not self.block:
            return
        lines = [line.strip() for line in self.block.splitlines() if line.strip() and not line.strip().startswith("#")]
        default_sev = _SYSLOG_LEVELS.get(self.level.lower()) if self.level else None
        for _ in range(max(1, self.repeat)):
            for line in lines:
                if line == "recv" or line.startswith("recv "):
                    parts = line.split()
                    target_sev = _SYSLOG_LEVELS.get(parts[1].lower()) if len(parts) >= 2 else default_sev
                    while not self._stop.is_set():
                        if self._recv_idx >= len(self.received):
                            await asyncio.sleep(0.01)
                            continue
                        msg = self.received[self._recv_idx]
                        self._recv_idx += 1
                        if target_sev is not None:
                            sev = _syslog_severity(msg)
                            if sev is not None and sev != target_sev:
                                continue
                        break
                elif line.startswith("expect ~"):
                    pass
                elif line.startswith("barrier "):
                    parts = line.split()
                    if len(parts) >= 3 and parts[2] == "sync":
                        b_id = parts[1]
                        if b_id in self.barriers:
                            if self.verbose:
                                print(f"     {Color.DIM}[syslog {self.syslog_id}] barrier {b_id} sync{Color.RESET}")
                            await self.barriers[b_id].wait()
                elif line.startswith("delay "):
                    parts = line.split()
                    if len(parts) >= 2:
                        await asyncio.sleep(float(parts[1]))

    async def wait(self, timeout: float = 5.0) -> None:
        """Waits until every expectation has matched, or the timeout expires.

        Returns rather than raising on timeout; the caller reports the mismatch so the
        failure names which pattern never arrived.

        This has to yield to the event loop. `syslog S -wait` is the last thing a
        health-check .vtc does, and it runs for as long as the collector is short an
        expectation -- five seconds by default. A synchronous `time.sleep` here blocks
        the loop for that whole window, so any mock server whose accept callback has not
        already run never gets one: the proxy's check connects, sends, and waits for a
        reply from a server that cannot be scheduled. It then reports a protocol timeout
        that is entirely the harness's doing. That is what made `server s2` in
        checks/redis-check.vtc look like an Alcyon defect.
        """
        if self._task:
            try:
                await asyncio.wait_for(asyncio.shield(self._task), timeout=timeout)
            except asyncio.TimeoutError:
                pass
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.unmatched() == []:
                return
            await asyncio.sleep(0.05)

    def unmatched(self) -> List[str]:
        """Expectations with no matching datagram, in order (respecting `-repeat N`)."""
        missing = []
        counts: Dict[str, int] = {}
        for raw_pat in self.expectations:
            counts[raw_pat] = counts.get(raw_pat, 0) + 1
        seen_pat: Set[str] = set()
        for raw_pat in self.expectations:
            if raw_pat in seen_pat:
                continue
            seen_pat.add(raw_pat)
            required = counts[raw_pat] * max(1, self.repeat)
            # Late expansion: `${h1_pid}` does not exist until the proxy is running.
            pat = _posix_classes_to_python(self.macro_engine.expand(raw_pat))
            try:
                rx = re.compile(pat)
            except re.error:
                rx = None
            if rx is None:
                matched = sum(1 for line in self.received if pat in line)
            else:
                matched = sum(1 for line in self.received if rx.search(line))
            if matched < required:
                missing.append(pat)
        return missing

    def stop(self) -> None:
        self._stop.set()
        if self._task and not self._task.done():
            self._task.cancel()
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
                pass
        if self._thread:
            self._thread.join(timeout=1.0)


# ---------------------------------------------------------------------------
# Pure-Python HTTP/2 Frame Engine & HPACK Codec (RFC 7540 / RFC 7541)
# ---------------------------------------------------------------------------

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

H2_FRAME_DATA = 0x0
H2_FRAME_HEADERS = 0x1
H2_FRAME_PRIORITY = 0x2
H2_FRAME_RST_STREAM = 0x3
H2_FRAME_SETTINGS = 0x4
H2_FRAME_PUSH_PROMISE = 0x5
H2_FRAME_PING = 0x6
H2_FRAME_GOAWAY = 0x7
H2_FRAME_WINDOW_UPDATE = 0x8
H2_FRAME_CONTINUATION = 0x9

H2_FLAG_END_STREAM = 0x1
H2_FLAG_ACK = 0x1
H2_FLAG_END_HEADERS = 0x4
H2_FLAG_PADDED = 0x8
H2_FLAG_PRIORITY = 0x20

H2_FRAME_TYPES: Dict[int, str] = {
    0x0: "DATA",
    0x1: "HEADERS",
    0x2: "PRIORITY",
    0x3: "RST_STREAM",
    0x4: "SETTINGS",
    0x5: "PUSH_PROMISE",
    0x6: "PING",
    0x7: "GOAWAY",
    0x8: "WINDOW_UPDATE",
    0x9: "CONTINUATION",
}

H2_ERRORS: Dict[int, str] = {
    0: "NO_ERROR",
    1: "PROTOCOL_ERROR",
    2: "INTERNAL_ERROR",
    3: "FLOW_CONTROL_ERROR",
    4: "SETTINGS_TIMEOUT",
    5: "STREAM_CLOSED",
    6: "FRAME_SIZE_ERROR",
    7: "REFUSED_STREAM",
    8: "CANCEL",
    9: "COMPRESSION_ERROR",
    10: "CONNECT_ERROR",
    11: "ENHANCE_YOUR_CALM",
    12: "INADEQUATE_SECURITY",
    13: "HTTP_1_1_REQUIRED",
}
H2_ERROR_CODES: Dict[str, int] = {name: code for code, name in H2_ERRORS.items()}


def parse_h2_error_code(val: str) -> int:
    """Parse a numeric or symbolic HTTP/2 error code."""
    upper = val.strip().upper()
    if upper in H2_ERROR_CODES:
        return H2_ERROR_CODES[upper]
    return int(val, 0)


# RFC 7541 Appendix A Static Table (1-indexed; index 0 is unused).
HPACK_STATIC_TABLE: List[Tuple[bytes, bytes]] = [
    (b"", b""),
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
]

# RFC 7541 Appendix B Huffman Codes (256 byte symbols + EOS=256).
HPACK_HUFFMAN_CODES: List[Tuple[int, int]] = [
    (0x00001ff8, 13), (0x007fffd8, 23), (0x0fffffe2, 28), (0x0fffffe3, 28),
    (0x0fffffe4, 28), (0x0fffffe5, 28), (0x0fffffe6, 28), (0x0fffffe7, 28),
    (0x0fffffe8, 28), (0x00ffffea, 24), (0x3ffffffc, 30), (0x0fffffe9, 28),
    (0x0fffffea, 28), (0x3ffffffd, 30), (0x0fffffeb, 28), (0x0fffffec, 28),
    (0x0fffffed, 28), (0x0fffffee, 28), (0x0fffffef, 28), (0x0ffffff0, 28),
    (0x0ffffff1, 28), (0x0ffffff2, 28), (0x3ffffffe, 30), (0x0ffffff3, 28),
    (0x0ffffff4, 28), (0x0ffffff5, 28), (0x0ffffff6, 28), (0x0ffffff7, 28),
    (0x0ffffff8, 28), (0x0ffffff9, 28), (0x0ffffffa, 28), (0x0ffffffb, 28),
    (0x00000014, 6),  (0x000003f8, 10), (0x000003f9, 10), (0x00000ffa, 12),
    (0x00001ff9, 13), (0x00000015, 6),  (0x000000f8, 8),  (0x000007fa, 11),
    (0x000003fa, 10), (0x000003fb, 10), (0x000000f9, 8),  (0x000007fb, 11),
    (0x000000fa, 8),  (0x00000016, 6),  (0x00000017, 6),  (0x00000018, 6),
    (0x00000000, 5),  (0x00000001, 5),  (0x00000002, 5),  (0x00000019, 6),
    (0x0000001a, 6),  (0x0000001b, 6),  (0x0000001c, 6),  (0x0000001d, 6),
    (0x0000001e, 6),  (0x0000001f, 6),  (0x0000005c, 7),  (0x000000fb, 8),
    (0x00007ffc, 15), (0x00000020, 6),  (0x00000ffb, 12), (0x000003fc, 10),
    (0x00001ffa, 13), (0x00000021, 6),  (0x0000005d, 7),  (0x0000005e, 7),
    (0x0000005f, 7),  (0x00000060, 7),  (0x00000061, 7),  (0x00000062, 7),
    (0x00000063, 7),  (0x00000064, 7),  (0x00000065, 7),  (0x00000066, 7),
    (0x00000067, 7),  (0x00000068, 7),  (0x00000069, 7),  (0x0000006a, 7),
    (0x0000006b, 7),  (0x0000006c, 7),  (0x0000006d, 7),  (0x0000006e, 7),
    (0x0000006f, 7),  (0x00000070, 7),  (0x00000071, 7),  (0x00000072, 7),
    (0x000000fc, 8),  (0x00000073, 7),  (0x000000fd, 8),  (0x00001ffb, 13),
    (0x0007fff0, 19), (0x00001ffc, 13), (0x00003ffc, 14), (0x00000022, 6),
    (0x00007ffd, 15), (0x00000003, 5),  (0x00000023, 6),  (0x00000004, 5),
    (0x00000024, 6),  (0x00000005, 5),  (0x00000025, 6),  (0x00000026, 6),
    (0x00000027, 6),  (0x00000006, 5),  (0x00000074, 7),  (0x00000075, 7),
    (0x00000028, 6),  (0x00000029, 6),  (0x0000002a, 6),  (0x00000007, 5),
    (0x0000002b, 6),  (0x00000076, 7),  (0x0000002c, 6),  (0x00000008, 5),
    (0x00000009, 5),  (0x0000002d, 6),  (0x00000077, 7),  (0x00000078, 7),
    (0x00000079, 7),  (0x0000007a, 7),  (0x0000007b, 7),  (0x00007ffe, 15),
    (0x000007fc, 11), (0x00003ffd, 14), (0x00001ffd, 13), (0x0ffffffc, 28),
    (0x000fffe6, 20), (0x003fffd2, 22), (0x000fffe7, 20), (0x000fffe8, 20),
    (0x003fffd3, 22), (0x003fffd4, 22), (0x003fffd5, 22), (0x007fffd9, 23),
    (0x003fffd6, 22), (0x007fffda, 23), (0x007fffdb, 23), (0x007fffdc, 23),
    (0x007fffdd, 23), (0x007fffde, 23), (0x00ffffeb, 24), (0x007fffdf, 23),
    (0x00ffffec, 24), (0x00ffffed, 24), (0x003fffd7, 22), (0x007fffe0, 23),
    (0x00ffffee, 24), (0x007fffe1, 23), (0x007fffe2, 23), (0x007fffe3, 23),
    (0x007fffe4, 23), (0x001fffdc, 21), (0x003fffd8, 22), (0x007fffe5, 23),
    (0x003fffd9, 22), (0x007fffe6, 23), (0x007fffe7, 23), (0x00ffffef, 24),
    (0x003fffda, 22), (0x001fffdd, 21), (0x000fffe9, 20), (0x003fffdb, 22),
    (0x003fffdc, 22), (0x007fffe8, 23), (0x007fffe9, 23), (0x001fffde, 21),
    (0x007fffea, 23), (0x003fffdd, 22), (0x003fffde, 22), (0x00fffff0, 24),
    (0x001fffdf, 21), (0x003fffdf, 22), (0x007fffeb, 23), (0x007fffec, 23),
    (0x001fffe0, 21), (0x001fffe1, 21), (0x003fffe0, 22), (0x001fffe2, 21),
    (0x007fffed, 23), (0x003fffe1, 22), (0x007fffee, 23), (0x007fffef, 23),
    (0x000fffea, 20), (0x003fffe2, 22), (0x003fffe3, 22), (0x003fffe4, 22),
    (0x007ffff0, 23), (0x003fffe5, 22), (0x003fffe6, 22), (0x007ffff1, 23),
    (0x03ffffe0, 26), (0x03ffffe1, 26), (0x000fffeb, 20), (0x0007fff1, 19),
    (0x003fffe7, 22), (0x007ffff2, 23), (0x003fffe8, 22), (0x01ffffec, 25),
    (0x03ffffe2, 26), (0x03ffffe3, 26), (0x03ffffe4, 26), (0x07ffffde, 27),
    (0x07ffffdf, 27), (0x03ffffe5, 26), (0x00fffff1, 24), (0x01ffffed, 25),
    (0x0007fff2, 19), (0x001fffe3, 21), (0x03ffffe6, 26), (0x07ffffe0, 27),
    (0x07ffffe1, 27), (0x03ffffe7, 26), (0x07ffffe2, 27), (0x00fffff2, 24),
    (0x001fffe4, 21), (0x001fffe5, 21), (0x03ffffe8, 26), (0x03ffffe9, 26),
    (0x0ffffffd, 28), (0x07ffffe3, 27), (0x07ffffe4, 27), (0x07ffffe5, 27),
    (0x000fffec, 20), (0x00fffff3, 24), (0x000fffed, 20), (0x001fffe6, 21),
    (0x003fffe9, 22), (0x001fffe7, 21), (0x001fffe8, 21), (0x007ffff3, 23),
    (0x003fffea, 22), (0x003fffeb, 22), (0x01ffffee, 25), (0x01ffffef, 25),
    (0x00fffff4, 24), (0x00fffff5, 24), (0x03ffffea, 26), (0x007ffff4, 23),
    (0x03ffffeb, 26), (0x07ffffe6, 27), (0x03ffffec, 26), (0x03ffffed, 26),
    (0x07ffffe7, 27), (0x07ffffe8, 27), (0x07ffffe9, 27), (0x07ffffea, 27),
    (0x07ffffeb, 27), (0x0ffffffe, 28), (0x07ffffec, 27), (0x07ffffed, 27),
    (0x07ffffee, 27), (0x07ffffef, 27), (0x07fffff0, 27), (0x03ffffee, 26),
    (0x3fffffff, 30),
]


def _build_huffman_trie() -> List[List[int]]:
    """Build flat Huffman decode trie: each node is [left_idx, right_idx, sym (-1 if internal)]."""
    trie: List[List[int]] = [[-1, -1, -1]]
    for sym, (code, nbits) in enumerate(HPACK_HUFFMAN_CODES):
        node = 0
        for shift in range(nbits - 1, -1, -1):
            bit = (code >> shift) & 1
            nxt = trie[node][bit]
            if nxt == -1:
                nxt = len(trie)
                trie.append([-1, -1, -1])
                trie[node][bit] = nxt
            node = nxt
        trie[node][2] = sym
    return trie


_HPACK_HUFFMAN_TRIE = _build_huffman_trie()


def hpack_huffman_encode(data: bytes) -> bytes:
    """Encode raw octets using the RFC 7541 Appendix B static Huffman code."""
    out = bytearray()
    acc = 0
    bits = 0
    for b in data:
        code, nbits = HPACK_HUFFMAN_CODES[b]
        acc = (acc << nbits) | code
        bits += nbits
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
            acc &= (1 << bits) - 1
    if bits > 0:
        pad = (1 << (8 - bits)) - 1
        out.append(((acc << (8 - bits)) | pad) & 0xFF)
    return bytes(out)


def hpack_huffman_decode(data: bytes) -> bytes:
    """Decode RFC 7541 Appendix B Huffman-encoded octets."""
    trie = _HPACK_HUFFMAN_TRIE
    out = bytearray()
    node = 0
    bits_since_sym = 0
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            node = trie[node][bit]
            if node == -1:
                raise ValueError("HPACK Huffman decode error: invalid prefix")
            bits_since_sym += 1
            sym = trie[node][2]
            if sym != -1:
                if sym == 256:
                    raise ValueError("HPACK Huffman decode error: EOS symbol")
                out.append(sym)
                node = 0
                bits_since_sym = 0
    if node != 0:
        # Remaining bits must be <= 7 and a prefix of EOS (all 1s).
        if bits_since_sym > 7:
            raise ValueError("HPACK Huffman decode error: trailing bits > 7")
        check = 0
        for _ in range(bits_since_sym):
            check = trie[check][1]
            if check == -1:
                raise ValueError("HPACK Huffman decode error: invalid EOS padding")
        if check != node:
            raise ValueError("HPACK Huffman decode error: non-EOS padding")
    return bytes(out)


def encode_hpack_int(value: int, prefix_bits: int, first_mask: int = 0) -> bytes:
    """Encode an integer per RFC 7541 §5.1."""
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([first_mask | value])
    out = bytearray([first_mask | max_prefix])
    value -= max_prefix
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def decode_hpack_int(buf: bytes, offset: int, prefix_bits: int) -> Tuple[int, int]:
    """Decode an integer per RFC 7541 §5.1, returning (value, new_offset)."""
    if offset >= len(buf):
        raise ValueError("HPACK integer truncated")
    max_prefix = (1 << prefix_bits) - 1
    val = buf[offset] & max_prefix
    offset += 1
    if val < max_prefix:
        return val, offset
    m = 0
    while True:
        if offset >= len(buf):
            raise ValueError("HPACK integer continuation truncated")
        b = buf[offset]
        offset += 1
        val += (b & 0x7F) << m
        m += 7
        if not (b & 0x80):
            break
    return val, offset


def encode_hpack_str(data: bytes, huffman: bool = False) -> bytes:
    """Encode an HPACK string literal per RFC 7541 §5.2."""
    raw = hpack_huffman_encode(data) if huffman else data
    return encode_hpack_int(len(raw), 7, 0x80 if huffman else 0x00) + raw


def decode_hpack_str(buf: bytes, offset: int) -> Tuple[bytes, int]:
    """Decode an HPACK string literal per RFC 7541 §5.2."""
    if offset >= len(buf):
        raise ValueError("HPACK string truncated")
    huf = bool(buf[offset] & 0x80)
    length, offset = decode_hpack_int(buf, offset, 7)
    if offset + length > len(buf):
        raise ValueError("HPACK string payload truncated")
    raw = buf[offset:offset + length]
    offset += length
    return (hpack_huffman_decode(raw) if huf else raw), offset


class HpackContext:
    """HPACK dynamic table + encoder/decoder per RFC 7541."""

    def __init__(self, max_size: int = 4096):
        self.max_size = max_size
        self.size = 0
        self.entries: List[Tuple[bytes, bytes]] = []

    def set_max_size(self, new_max: int) -> None:
        self.max_size = new_max
        while self.size > self.max_size and self.entries:
            n, v = self.entries.pop()
            self.size -= len(n) + len(v) + 32

    def add(self, name: bytes, value: bytes) -> None:
        entry_size = len(name) + len(value) + 32
        while self.size + entry_size > self.max_size and self.entries:
            n, v = self.entries.pop()
            self.size -= len(n) + len(v) + 32
        if entry_size <= self.max_size:
            self.entries.insert(0, (name, value))
            self.size += entry_size

    def get(self, idx: int) -> Tuple[bytes, bytes]:
        if 1 <= idx < len(HPACK_STATIC_TABLE):
            return HPACK_STATIC_TABLE[idx]
        dyn_idx = idx - len(HPACK_STATIC_TABLE)
        if 0 <= dyn_idx < len(self.entries):
            return self.entries[dyn_idx]
        raise ValueError(f"HPACK invalid table index {idx}")

    def encode_idx(self, idx: int) -> bytes:
        return encode_hpack_int(idx, 7, 0x80)

    def encode_lit_idx(self, mode: str, idx: int, huf_val: bool, value: bytes) -> bytes:
        prefix, mask = {"inc": (6, 0x40), "not": (4, 0x00), "never": (4, 0x10)}[mode]
        out = encode_hpack_int(idx, prefix, mask) + encode_hpack_str(value, huffman=huf_val)
        if mode == "inc":
            name, _ = self.get(idx)
            self.add(name, value)
        return out

    def encode_lit(self, mode: str, huf_name: bool, name: bytes, huf_val: bool, value: bytes) -> bytes:
        mask = {"inc": 0x40, "not": 0x00, "never": 0x10}[mode]
        out = bytes([mask]) + encode_hpack_str(name, huffman=huf_name) + encode_hpack_str(value, huffman=huf_val)
        if mode == "inc":
            self.add(name, value)
        return out

    def decode_headers(self, block: bytes) -> List[Tuple[str, str]]:
        headers: List[Tuple[str, str]] = []
        off = 0
        while off < len(block):
            b = block[off]
            if b & 0x80:
                idx, off = decode_hpack_int(block, off, 7)
                name, val = self.get(idx)
                headers.append((name.decode("latin1"), val.decode("latin1")))
            elif (b & 0xC0) == 0x40:
                idx, off = decode_hpack_int(block, off, 6)
                name = self.get(idx)[0] if idx != 0 else None
                if name is None:
                    name, off = decode_hpack_str(block, off)
                val, off = decode_hpack_str(block, off)
                self.add(name, val)
                headers.append((name.decode("latin1"), val.decode("latin1")))
            elif (b & 0xE0) == 0x20:
                new_max, off = decode_hpack_int(block, off, 5)
                self.set_max_size(new_max)
            else:
                idx, off = decode_hpack_int(block, off, 4)
                name = self.get(idx)[0] if idx != 0 else None
                if name is None:
                    name, off = decode_hpack_str(block, off)
                val, off = decode_hpack_str(block, off)
                headers.append((name.decode("latin1"), val.decode("latin1")))
        return headers


@dataclasses.dataclass
class H2Frame:
    length: int
    ftype: int
    flags: int
    stream_id: int
    payload: bytes

    @property
    def type_name(self) -> str:
        return H2_FRAME_TYPES.get(self.ftype, str(self.ftype))


@dataclasses.dataclass
class H2Stream:
    stream_id: int
    state: str = "idle"
    window: int = 65535
    peer_window: int = 65535
    dependency: int = 0
    weight: int = 16
    rx_queue: asyncio.Queue = dataclasses.field(default_factory=asyncio.Queue)
    cur_req: Optional[HttpRequest] = None
    cur_resp: Optional[HttpResponse] = None
    last_frame: Optional[H2Frame] = None
    last_settings_ack: Optional[bool] = None
    last_rst_err: Optional[int] = None
    last_winup_size: Optional[int] = None
    last_goaway: Optional[Tuple[int, int, str]] = None
    task: Optional[asyncio.Task] = None


class H2Connection:
    """Manages an HTTP/2 connection, frame demultiplexing, HPACK, and stream state."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 is_client: bool, host: str = "127.0.0.1", verbose: bool = False, label: str = ""):
        self.reader = reader
        self.writer = writer
        self.is_client = is_client
        self.host = host
        self.verbose = verbose
        self.label = label
        self.hpack_enc = HpackContext()
        self.hpack_dec = HpackContext()
        self.streams: Dict[int, H2Stream] = {}
        self.peer_max_frame_size = 16384
        self.peer_initial_window_size = 65535
        self.local_initial_window_size = 65535
        self.peer_window = 65535
        self.local_window = 65535
        self.last_frame: Optional[H2Frame] = None
        self.last_settings_ack: Optional[bool] = None
        self.last_goaway: Optional[Tuple[int, int, str]] = None
        self.eof = False
        self.reader_task: Optional[asyncio.Task] = None
        self.write_lock = asyncio.Lock()

    def get_stream(self, stream_id: int) -> H2Stream:
        if stream_id not in self.streams:
            st = H2Stream(
                stream_id=stream_id,
                window=self.local_initial_window_size,
                peer_window=self.peer_initial_window_size,
            )
            if self.eof:
                st.rx_queue.put_nowait(None)
            self.streams[stream_id] = st
        return self.streams[stream_id]

    def start(self) -> None:
        if self.reader_task is None:
            self.reader_task = asyncio.create_task(self._read_loop())

    def stop(self) -> None:
        if self.reader_task and not self.reader_task.done():
            self.reader_task.cancel()

    async def _read_loop(self) -> None:
        try:
            while True:
                hdr = await self.reader.readexactly(9)
                length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
                ftype = hdr[3]
                flags = hdr[4]
                stream_id = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
                payload = await self.reader.readexactly(length) if length else b""
                frame = H2Frame(length=length, ftype=ftype, flags=flags, stream_id=stream_id, payload=payload)
                if self.verbose:
                    print(f"       {Color.DIM}[{self.label}] h2 rx {frame.type_name} stream={stream_id} flags={flags:#x} len={length}{Color.RESET}")
                await self.get_stream(stream_id).rx_queue.put(frame)
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError, OSError):
            pass
        except asyncio.CancelledError:
            return
        finally:
            self.eof = True
            for st in self.streams.values():
                await st.rx_queue.put(None)

    async def send_frame(self, ftype: int, flags: int, stream_id: int, payload: bytes) -> None:
        hdr = bytes([(len(payload) >> 16) & 0xFF, (len(payload) >> 8) & 0xFF, len(payload) & 0xFF, ftype, flags]) + struct.pack("!I", stream_id & 0x7FFFFFFF)
        async with self.write_lock:
            if self.verbose:
                print(f"       {Color.DIM}[{self.label}] h2 tx {H2_FRAME_TYPES.get(ftype, ftype)} stream={stream_id} flags={flags:#x} len={len(payload)}{Color.RESET}")
            self.writer.write(hdr + payload)
            await self.writer.drain()

    def _apply_settings(self, payload: bytes) -> None:
        for off in range(0, len(payload) - 5, 6):
            sid, val = struct.unpack("!HI", payload[off:off + 6])
            if sid == 1:
                self.hpack_enc.set_max_size(val)
            elif sid == 4:
                delta = val - self.peer_initial_window_size
                self.peer_initial_window_size = val
                for st in self.streams.values():
                    if st.stream_id != 0:
                        st.peer_window += delta
            elif sid == 5 and val >= 16384:
                self.peer_max_frame_size = val

    def _handle_passive_frame(self, stream: H2Stream, frame: H2Frame) -> None:
        """Process window/settings bookkeeping for frames skipped while waiting for another type."""
        if frame.ftype == H2_FRAME_WINDOW_UPDATE and len(frame.payload) >= 4:
            inc = struct.unpack("!I", frame.payload[:4])[0] & 0x7FFFFFFF
            if frame.stream_id == 0:
                self.peer_window += inc
            else:
                stream.peer_window += inc
            stream.last_winup_size = inc
        elif frame.ftype == H2_FRAME_SETTINGS and not (frame.flags & H2_FLAG_ACK):
            self._apply_settings(frame.payload)

    async def recv_frame(self, stream: H2Stream, wanted: Set[int], allow_eof: bool = False) -> Optional[H2Frame]:
        """Read next matching frame for `stream`, skipping passive flow-control/settings frames."""
        while True:
            frame = await stream.rx_queue.get()
            if frame is None:
                if allow_eof:
                    return None
                raise ConnectionResetError(f"{self.label} H2 stream {stream.stream_id} got EOF")
            if frame.ftype in wanted:
                stream.last_frame = frame
                self.last_frame = frame
                return frame
            # Skipped non-matching frame: apply side effects if passive, else raise if unexpected RST.
            if frame.ftype == H2_FRAME_RST_STREAM:
                err_code = struct.unpack("!I", frame.payload[:4])[0] if len(frame.payload) >= 4 else 0
                stream.last_rst_err = err_code
                stream.last_frame = frame
                self.last_frame = frame
                stream.state = "closed"
                if allow_eof:
                    return frame
                raise ConnectionResetError(
                    f"{self.label} H2 stream {stream.stream_id} received RST_STREAM ({H2_ERRORS.get(err_code, err_code)})"
                )
            self._handle_passive_frame(stream, frame)


def _update_h2_stream_state(stream: H2Stream, direction: str, ftype: int, flags: int) -> None:
    """Advance RFC 7540 §5.1 stream state for tx/rx HEADERS, DATA, or RST_STREAM."""
    if stream.stream_id == 0:
        return
    if ftype == H2_FRAME_RST_STREAM:
        stream.state = "closed"
        return
    if ftype == H2_FRAME_HEADERS:
        if stream.state == "idle":
            stream.state = "open"
        if flags & H2_FLAG_END_STREAM:
            if direction == "tx":
                stream.state = "closed" if stream.state == "half-closed (remote)" else "half-closed (local)"
            else:
                stream.state = "closed" if stream.state == "half-closed (local)" else "half-closed (remote)"
    elif ftype == H2_FRAME_DATA and (flags & H2_FLAG_END_STREAM):
        if direction == "tx":
            stream.state = "closed" if stream.state == "half-closed (remote)" else "half-closed (local)"
        else:
            stream.state = "closed" if stream.state == "half-closed (local)" else "half-closed (remote)"


def _extract_h2_headers_payload(frame: H2Frame, stream: H2Stream) -> bytes:
    """Strip optional PADDED/PRIORITY prefixes from a HEADERS frame payload."""
    payload = frame.payload
    off = 0
    pad_len = 0
    if frame.flags & H2_FLAG_PADDED:
        pad_len = payload[0]
        off += 1
    if frame.flags & H2_FLAG_PRIORITY:
        dep_raw, weight_raw = struct.unpack("!IB", payload[off:off + 5])
        stream.dependency = dep_raw & 0x7FFFFFFF
        stream.weight = weight_raw + 1
        off += 5
    end = len(payload) - pad_len if pad_len else len(payload)
    return payload[off:end]


async def _recv_h2_header_block(conn: H2Connection, stream: H2Stream, first_frame: H2Frame) -> List[Tuple[str, str]]:
    """Reassemble HEADERS + any CONTINUATION frames and decode via HPACK."""
    block = bytearray(_extract_h2_headers_payload(first_frame, stream))
    cur = first_frame
    while not (cur.flags & H2_FLAG_END_HEADERS):
        cont = await conn.recv_frame(stream, {H2_FRAME_CONTINUATION})
        assert cont is not None
        block.extend(cont.payload)
        cur = cont
    return conn.hpack_dec.decode_headers(bytes(block))


def _apply_h2_decoded_headers(stream: H2Stream, is_client: bool, headers: List[Tuple[str, str]],
                              end_stream: bool) -> None:
    """Populate `stream.cur_resp` / `stream.cur_req` from decoded H2 headers or trailers."""
    hdr_map = {k.lower(): v for k, v in headers}
    if is_client:
        if stream.cur_resp is None or ":status" in hdr_map:
            status = int(hdr_map.get(":status", "200"))
            stream.cur_resp = HttpResponse(
                status=status,
                reason=STANDARD_REASONS.get(status, ""),
                proto="HTTP/2.0",
                headers=headers,
                body=b"",
                body_received=end_stream,
            )
        else:
            # Trailers: update headers without wiping response status/body.
            stream.cur_resp.headers = headers
    else:
        if stream.cur_req is None or ":method" in hdr_map:
            stream.cur_req = HttpRequest(
                method=hdr_map.get(":method", "GET"),
                url=hdr_map.get(":path", "/"),
                proto="HTTP/2.0",
                headers=headers,
                body=b"",
                body_received=end_stream,
            )
        else:
            stream.cur_req.headers = headers


def _extract_h2_data_payload(frame: H2Frame) -> bytes:
    payload = frame.payload
    if frame.flags & H2_FLAG_PADDED:
        pad_len = payload[0]
        return payload[1:len(payload) - pad_len if pad_len else len(payload)]
    return payload


def _encode_h2_header_args(
    conn: H2Connection,
    args: List[str],
    is_req: bool,
) -> Tuple[bytes, bytes, bool, bool, bool]:
    """Parse VTest H2 txreq/txresp arguments and return (hpack_block, body_bytes, nostrend, nohdrend)."""
    method = "GET"
    url = "/"
    scheme = "http"
    status = "200"
    explicit_pairs: List[Tuple[str, str]] = []
    explicit_hpack = bytearray()
    body_bytes = b""
    has_body = False
    noadd = False
    nostrend = False
    nohdrend = False

    idx = 0
    while idx < len(args):
        opt = args[idx]
        if opt in ("-req", "-method") and idx + 1 < len(args):
            idx += 1
            method = args[idx]
        elif opt == "-url" and idx + 1 < len(args):
            idx += 1
            url = args[idx]
        elif opt == "-scheme" and idx + 1 < len(args):
            idx += 1
            scheme = args[idx]
        elif opt == "-status" and idx + 1 < len(args):
            idx += 1
            status = args[idx]
        elif opt == "-hdr" and idx + 2 < len(args):
            hk = decode_hex_escapes(args[idx + 1])
            hv = decode_hex_escapes(args[idx + 2])
            explicit_pairs.append((hk, hv))
            explicit_hpack.extend(conn.hpack_enc.encode_lit("not", False, hk.encode("latin1"), False, hv.encode("latin1")))
            idx += 2
        elif opt == "-litHdr" and idx + 5 < len(args):
            mode = args[idx + 1]
            huf_n = args[idx + 2] == "huf"
            hk = decode_hex_escapes(args[idx + 3])
            huf_v = args[idx + 4] == "huf"
            hv = decode_hex_escapes(args[idx + 5])
            explicit_pairs.append((hk, hv))
            explicit_hpack.extend(conn.hpack_enc.encode_lit(mode, huf_n, hk.encode("latin1"), huf_v, hv.encode("latin1")))
            idx += 5
        elif opt == "-idxHdr" and idx + 1 < len(args):
            idx += 1
            h_idx = int(args[idx])
            n_b, v_b = conn.hpack_enc.get(h_idx)
            explicit_pairs.append((n_b.decode("latin1"), v_b.decode("latin1")))
            explicit_hpack.extend(conn.hpack_enc.encode_idx(h_idx))
        elif opt == "-litIdxHdr" and idx + 4 < len(args):
            mode = args[idx + 1]
            h_idx = int(args[idx + 2])
            huf_v = args[idx + 3] == "huf"
            hv = decode_hex_escapes(args[idx + 4])
            n_b, _ = conn.hpack_enc.get(h_idx)
            explicit_pairs.append((n_b.decode("latin1"), hv))
            explicit_hpack.extend(conn.hpack_enc.encode_lit_idx(mode, h_idx, huf_v, hv.encode("latin1")))
            idx += 4
        elif opt == "-body" and idx + 1 < len(args):
            idx += 1
            body_bytes = decode_hex_escapes(args[idx]).encode("latin1")
            has_body = True
        elif opt == "-bodylen" and idx + 1 < len(args):
            idx += 1
            body_bytes = b"x" * int(args[idx])
            has_body = True
        elif opt == "-noadd":
            noadd = True
        elif opt == "-nostrend":
            nostrend = True
        elif opt == "-nohdrend":
            nohdrend = True
        elif opt in ("-nolen", "-nohost"):
            pass
        idx += 1

    prefix_hpack = bytearray()
    if not noadd:
        present = {k.lower() for k, _ in explicit_pairs}
        if is_req:
            for pname, pval in ((":method", method), (":path", url), (":scheme", scheme)):
                if pname not in present:
                    prefix_hpack.extend(conn.hpack_enc.encode_lit("not", False, pname.encode("latin1"), False, pval.encode("latin1")))
        else:
            if ":status" not in present:
                prefix_hpack.extend(conn.hpack_enc.encode_lit("not", False, b":status", False, str(status).encode("latin1")))

    return bytes(prefix_hpack + explicit_hpack), body_bytes, (nostrend or has_body), nohdrend, has_body


async def _send_h2_data(conn: H2Connection, stream: H2Stream, data: bytes, end_stream: bool, pad: bytes = b"") -> None:
    """Send DATA frame(s) bounded by peer_max_frame_size and update stream state/windows."""
    max_chunk = max(1, conn.peer_max_frame_size)
    if not data:
        flags = H2_FLAG_END_STREAM if end_stream else 0
        payload = data
        if pad:
            flags |= H2_FLAG_PADDED
            payload = bytes([len(pad)]) + payload + pad
        await conn.send_frame(H2_FRAME_DATA, flags, stream.stream_id, payload)
        _update_h2_stream_state(stream, "tx", H2_FRAME_DATA, flags)
        return

    offset = 0
    while offset < len(data):
        chunk = data[offset:offset + max_chunk]
        offset += len(chunk)
        is_last = offset >= len(data)
        flags = H2_FLAG_END_STREAM if (end_stream and is_last) else 0
        payload = chunk
        if pad and is_last:
            flags |= H2_FLAG_PADDED
            payload = bytes([len(pad)]) + payload + pad
        await conn.send_frame(H2_FRAME_DATA, flags, stream.stream_id, payload)
        stream.peer_window -= len(chunk)
        conn.peer_window -= len(chunk)
        _update_h2_stream_state(stream, "tx", H2_FRAME_DATA, flags)


async def _run_h2_stream_actions(
    conn: H2Connection,
    stream: H2Stream,
    actions: List[ActionItem],
    is_client: bool,
    macro_engine: MacroEngine,
    barriers: Dict[str, asyncio.Barrier],
    runner_label: str,
    verbose: bool = False,
) -> None:
    """Execute VTest actions inside an HTTP/2 `stream N { ... }` block."""
    for action in actions:
        cmd = action.cmd
        args = [macro_engine.expand(a) for a in action.args]

        if cmd == "txsettings":
            ack = False
            pairs: List[Tuple[int, int]] = []
            idx = 0
            while idx < len(args):
                opt = args[idx]
                if opt == "-ack":
                    ack = True
                elif opt == "-hdrtbl" and idx + 1 < len(args):
                    idx += 1
                    val = int(args[idx])
                    pairs.append((1, val))
                    conn.hpack_dec.set_max_size(val)
                elif opt == "-push" and idx + 1 < len(args):
                    idx += 1
                    raw = args[idx].lower()
                    val = 1 if raw in ("1", "true", "yes") else 0
                    pairs.append((2, val))
                elif opt == "-maxstreams" and idx + 1 < len(args):
                    idx += 1
                    pairs.append((3, int(args[idx])))
                elif opt in ("-winsize", "-winsz") and idx + 1 < len(args):
                    idx += 1
                    val = int(args[idx])
                    pairs.append((4, val))
                    conn.local_initial_window_size = val
                elif opt == "-framesize" and idx + 1 < len(args):
                    idx += 1
                    pairs.append((5, int(args[idx])))
                elif opt == "-hdrsize" and idx + 1 < len(args):
                    idx += 1
                    pairs.append((6, int(args[idx])))
                idx += 1
            payload = b"".join(struct.pack("!HI", sid, val) for sid, val in pairs)
            flags = H2_FLAG_ACK if ack else 0
            await conn.send_frame(H2_FRAME_SETTINGS, flags, stream.stream_id, payload)

        elif cmd == "rxsettings":
            frame = await conn.recv_frame(stream, {H2_FRAME_SETTINGS})
            assert frame is not None
            ack = bool(frame.flags & H2_FLAG_ACK)
            stream.last_settings_ack = ack
            conn.last_settings_ack = ack
            if not ack:
                conn._apply_settings(frame.payload)

        elif cmd == "txwinup":
            inc = 0
            idx = 0
            while idx < len(args):
                if args[idx] == "-size" and idx + 1 < len(args):
                    idx += 1
                    inc = int(args[idx])
                idx += 1
            payload = struct.pack("!I", inc & 0x7FFFFFFF)
            await conn.send_frame(H2_FRAME_WINDOW_UPDATE, 0, stream.stream_id, payload)
            if stream.stream_id == 0:
                conn.local_window += inc
            else:
                stream.window += inc

        elif cmd == "rxwinup":
            frame = await conn.recv_frame(stream, {H2_FRAME_WINDOW_UPDATE})
            assert frame is not None
            inc = struct.unpack("!I", frame.payload[:4])[0] & 0x7FFFFFFF if len(frame.payload) >= 4 else 0
            if stream.stream_id == 0:
                conn.peer_window += inc
            else:
                stream.peer_window += inc
            stream.last_winup_size = inc

        elif cmd == "txrst":
            err_code = 0
            idx = 0
            while idx < len(args):
                if args[idx] == "-err" and idx + 1 < len(args):
                    idx += 1
                    err_code = parse_h2_error_code(args[idx])
                idx += 1
            await conn.send_frame(H2_FRAME_RST_STREAM, 0, stream.stream_id, struct.pack("!I", err_code))
            _update_h2_stream_state(stream, "tx", H2_FRAME_RST_STREAM, 0)

        elif cmd == "rxrst":
            frame = await conn.recv_frame(stream, {H2_FRAME_RST_STREAM})
            assert frame is not None
            err_code = struct.unpack("!I", frame.payload[:4])[0] if len(frame.payload) >= 4 else 0
            stream.last_rst_err = err_code
            _update_h2_stream_state(stream, "rx", H2_FRAME_RST_STREAM, 0)

        elif cmd == "txgoaway":
            last_sid = 0
            err_code = 0
            debug = b""
            idx = 0
            while idx < len(args):
                if args[idx] == "-laststream" and idx + 1 < len(args):
                    idx += 1
                    last_sid = int(args[idx])
                elif args[idx] == "-err" and idx + 1 < len(args):
                    idx += 1
                    err_code = parse_h2_error_code(args[idx])
                elif args[idx] == "-debug" and idx + 1 < len(args):
                    idx += 1
                    debug = decode_hex_escapes(args[idx]).encode("latin1")
                idx += 1
            payload = struct.pack("!II", last_sid & 0x7FFFFFFF, err_code) + debug
            await conn.send_frame(H2_FRAME_GOAWAY, 0, stream.stream_id, payload)

        elif cmd == "rxgoaway":
            frame = await conn.recv_frame(stream, {H2_FRAME_GOAWAY})
            assert frame is not None
            last_sid, err_code = struct.unpack("!II", frame.payload[:8])
            last_sid &= 0x7FFFFFFF
            debug = frame.payload[8:].decode("latin1", errors="replace")
            stream.last_goaway = (last_sid, err_code, debug)
            conn.last_goaway = (last_sid, err_code, debug)

        elif cmd in ("txreq", "txresp"):
            hpack_block, body_bytes, hdr_nostrend, nohdrend, has_body = _encode_h2_header_args(
                conn, args, is_req=(cmd == "txreq")
            )
            flags = 0 if nohdrend else H2_FLAG_END_HEADERS
            if not hdr_nostrend:
                flags |= H2_FLAG_END_STREAM
            await conn.send_frame(H2_FRAME_HEADERS, flags, stream.stream_id, hpack_block)
            _update_h2_stream_state(stream, "tx", H2_FRAME_HEADERS, flags)
            if has_body:
                await _send_h2_data(conn, stream, body_bytes, end_stream=True)

        elif cmd in ("rxhdrs", "rxreq", "rxresp"):
            frame = await conn.recv_frame(stream, {H2_FRAME_HEADERS})
            assert frame is not None
            end_stream = bool(frame.flags & H2_FLAG_END_STREAM)
            headers = await _recv_h2_header_block(conn, stream, frame)
            _apply_h2_decoded_headers(stream, is_client, headers, end_stream)
            _update_h2_stream_state(stream, "rx", H2_FRAME_HEADERS, frame.flags)

            if cmd in ("rxreq", "rxresp") and not end_stream:
                while True:
                    df = await conn.recv_frame(stream, {H2_FRAME_DATA, H2_FRAME_HEADERS, H2_FRAME_RST_STREAM}, allow_eof=True)
                    if df is None or df.ftype == H2_FRAME_RST_STREAM:
                        break
                    if df.ftype == H2_FRAME_DATA:
                        chunk = _extract_h2_data_payload(df)
                        if is_client and stream.cur_resp is not None:
                            stream.cur_resp.body += chunk
                            stream.cur_resp.body_received = True
                        elif not is_client and stream.cur_req is not None:
                            stream.cur_req.body += chunk
                            stream.cur_req.body_received = True
                        stream.window -= len(chunk)
                        conn.local_window -= len(chunk)
                        _update_h2_stream_state(stream, "rx", H2_FRAME_DATA, df.flags)
                    elif df.ftype == H2_FRAME_HEADERS:
                        tlrs = await _recv_h2_header_block(conn, stream, df)
                        _apply_h2_decoded_headers(stream, is_client, tlrs, bool(df.flags & H2_FLAG_END_STREAM))
                        _update_h2_stream_state(stream, "rx", H2_FRAME_HEADERS, df.flags)
                    if df.flags & H2_FLAG_END_STREAM:
                        break
                if is_client and stream.cur_resp is not None:
                    stream.cur_resp.body_received = True
                elif not is_client and stream.cur_req is not None:
                    stream.cur_req.body_received = True

        elif cmd == "txdata":
            data_bytes = b""
            nostrend = False
            pad = b""
            idx = 0
            while idx < len(args):
                opt = args[idx]
                if opt == "-data" and idx + 1 < len(args):
                    idx += 1
                    data_bytes = decode_hex_escapes(args[idx]).encode("latin1")
                elif opt == "-datalen" and idx + 1 < len(args):
                    idx += 1
                    data_bytes = b"x" * int(args[idx])
                elif opt == "-nostrend":
                    nostrend = True
                elif opt == "-pad" and idx + 1 < len(args):
                    idx += 1
                    pad = decode_hex_escapes(args[idx]).encode("latin1")
                elif opt == "-padlen" and idx + 1 < len(args):
                    idx += 1
                    pad = b"\x00" * int(args[idx])
                idx += 1
            await _send_h2_data(conn, stream, data_bytes, end_stream=not nostrend, pad=pad)

        elif cmd == "rxdata":
            read_all = "-all" in args
            while True:
                df = await conn.recv_frame(stream, {H2_FRAME_DATA, H2_FRAME_HEADERS, H2_FRAME_RST_STREAM}, allow_eof=read_all)
                if df is None:
                    break
                if df.ftype == H2_FRAME_RST_STREAM:
                    break
                if df.ftype == H2_FRAME_DATA:
                    chunk = _extract_h2_data_payload(df)
                    if is_client and stream.cur_resp is not None:
                        stream.cur_resp.body += chunk
                        stream.cur_resp.body_received = True
                    elif not is_client and stream.cur_req is not None:
                        stream.cur_req.body += chunk
                        stream.cur_req.body_received = True
                    stream.window -= len(chunk)
                    conn.local_window -= len(chunk)
                    _update_h2_stream_state(stream, "rx", H2_FRAME_DATA, df.flags)
                elif df.ftype == H2_FRAME_HEADERS:
                    tlrs = await _recv_h2_header_block(conn, stream, df)
                    _apply_h2_decoded_headers(stream, is_client, tlrs, bool(df.flags & H2_FLAG_END_STREAM))
                    _update_h2_stream_state(stream, "rx", H2_FRAME_HEADERS, df.flags)
                if not read_all or (df.flags & H2_FLAG_END_STREAM):
                    break

        elif cmd == "expect":
            if len(args) >= 3:
                expr = args[0]
                op = args[1]
                val = " ".join(args[2:])
                res = evaluate_expectation(
                    expr, op, val,
                    resp=stream.cur_resp,
                    req=stream.cur_req,
                    h2_stream=stream,
                    h2_conn=conn,
                )
                if not res.passed:
                    raise AssertionError(
                        f"{runner_label} stream {stream.stream_id} assertion failed on line {action.line_no}:\n"
                        + format_expectation_diff(res)
                    )
                if verbose:
                    print(f"       {Color.DIM}[{runner_label} s{stream.stream_id}] expect {expr} {op} {val} -> OK{Color.RESET}")

        elif cmd == "barrier":
            if len(args) >= 2 and args[1] == "sync":
                b_id = args[0]
                if b_id in barriers:
                    await barriers[b_id].wait()

        elif cmd == "delay":
            t_sec = float(args[0]) if args else 0.1
            await asyncio.sleep(t_sec)

        elif cmd == "sendhex":
            hex_str = " ".join(args).strip()
            if len(hex_str) >= 2 and hex_str[0] == hex_str[-1] and hex_str[0] in "\"'":
                hex_str = hex_str[1:-1]
            raw = vtest_hex(hex_str)
            async with conn.write_lock:
                conn.writer.write(raw)
                await conn.writer.drain()

        elif cmd == "send":
            data_str = " ".join(args)
            if data_str.startswith('"') and data_str.endswith('"'):
                data_str = data_str[1:-1]
            raw = decode_escapes(data_str).encode("latin1")
            async with conn.write_lock:
                conn.writer.write(raw)
                await conn.writer.drain()


class ProcessRunner:
    """Manages an external `process NAME "cmd"` background process with output capture."""

    def __init__(self, proc_id: str, cmd_str: str, macro_engine: MacroEngine, env: Dict[str, str], verbose: bool = False):
        self.proc_id = proc_id
        self.cmd_str = cmd_str
        self.macro_engine = macro_engine
        self.env = env
        self.verbose = verbose
        self.proc: Optional[subprocess.Popen] = None
        self._master_fd: Optional[int] = None
        self._output = bytearray()
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self.proc is not None:
            return
        cmd_expanded = self.macro_engine.expand(self.cmd_str)
        master_fd, slave_fd = pty.openpty()
        self._master_fd = master_fd
        try:
            self.proc = popen_tracked(
                ["/bin/sh", "-c", cmd_expanded],
                stdin=subprocess.DEVNULL,
                stdout=slave_fd,
                stderr=slave_fd,
                env=self.env,
            )
        finally:
            os.close(slave_fd)

        def reader_loop() -> None:
            while True:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                with self._lock:
                    self._output.extend(chunk)

        self._thread = threading.Thread(target=reader_loop, daemon=True)
        self._thread.start()

    async def expect_text(self, row: int, col: int, text: str, timeout: float = 5.0) -> None:
        _note_assertion()
        deadline = time.monotonic() + timeout
        want = self.macro_engine.expand(text)
        while time.monotonic() < deadline:
            with self._lock:
                buf = self._output.decode("utf-8", errors="replace").replace("\r\n", "\n")
            if row == 0 and col == 0:
                if want in buf:
                    return
            else:
                lines = buf.splitlines()
                idx = max(0, row - 1) if row > 0 else 0
                if idx < len(lines) and lines[idx][max(0, col - 1):].startswith(want):
                    return
            if self.proc is not None and self.proc.poll() is not None:
                # Re-check once after exit
                with self._lock:
                    buf = self._output.decode("utf-8", errors="replace").replace("\r\n", "\n")
                if row == 0 and col == 0 and want in buf:
                    return
                raise AssertionError(f"process {self.proc_id} exited ({self.proc.returncode}) before emitting {want!r}; output={buf!r}")
            await asyncio.sleep(0.02)
        with self._lock:
            buf = self._output.decode("utf-8", errors="replace")
        raise AssertionError(f"process {self.proc_id} -expect-text {want!r} timed out after {timeout}s; output={buf!r}")

    async def wait(self, expect_exit: Optional[int] = None, timeout: float = 5.0) -> None:
        if self.proc is None:
            return
        deadline = time.monotonic() + timeout
        while self.proc.poll() is None:
            if time.monotonic() >= deadline:
                raise AssertionError(f"process {self.proc_id} -wait timed out after {timeout}s")
            await asyncio.sleep(0.02)
        rc = self.proc.returncode
        if expect_exit is not None:
            _note_assertion()
            if rc != expect_exit:
                raise AssertionError(f"process {self.proc_id} exited with {rc}, expected {expect_exit}")

    def stop(self) -> None:
        if self.proc is not None:
            kill_group(self.proc.pid)
        if self._master_fd is not None:
            try:
                os.close(self._master_fd)
            except OSError:
                pass
            self._master_fd = None
        if self._thread is not None:
            self._thread.join(timeout=0.5)


async def _exec_stream_directive(
    h2_conn: Optional[H2Connection],
    action: ActionItem,
    args: List[str],
    is_client: bool,
    macro_engine: MacroEngine,
    barriers: Dict[str, asyncio.Barrier],
    runner_label: str,
    verbose: bool,
) -> None:
    """Execute `stream N { ... } [-run|-start|-wait]` against an active H2Connection."""
    if h2_conn is None:
        raise RuntimeError(f"{runner_label} used 'stream' before txpri/rxpri")
    stream_id = int(args[0])
    stream = h2_conn.get_stream(stream_id)
    if action.block_content is not None:
        inner_actions = parse_inner_actions(action.block_content)
        coro = _run_h2_stream_actions(
            h2_conn, stream, inner_actions, is_client, macro_engine, barriers, runner_label, verbose=verbose
        )
        if "-start" in args[1:]:
            stream.task = asyncio.create_task(coro)
            await asyncio.sleep(0)
        else:
            await coro
    elif "-wait" in args[1:] and stream.task is not None:
        await stream.task


class MockServerRunner:
    """Manages an asynchronous mock HTTP/TCP server defined by VTC script."""

    def __init__(self, server_def: ServerBlock, macro_engine: MacroEngine, barriers: Dict[str, asyncio.Barrier], verbose: bool = False):
        self.server_def = server_def
        self.macro_engine = macro_engine
        self.barriers = barriers
        self.server_id = server_def.server_id
        self.verbose = verbose

        self.port: int = 0
        self.srv: Optional[asyncio.Server] = None
        self.task: Optional[asyncio.Task] = None
        self.done_event = asyncio.Event()
        self.error: Optional[Exception] = None

        self.req_history: List[HttpRequest] = []
        self.conn_queue: asyncio.Queue = asyncio.Queue()

    async def initialize_socket(self) -> None:
        """Bind socket to obtain port and populate macros before execution."""
        self.srv = await asyncio.start_server(
            self._handle_incoming,
            host="127.0.0.1",
            port=0,
            reuse_address=True,
        )
        self.port = self.srv.sockets[0].getsockname()[1]
        self.macro_engine.set(f"{self.server_id}_addr", "127.0.0.1")
        self.macro_engine.set(f"{self.server_id}_port", str(self.port))
        self.macro_engine.set(f"{self.server_id}_sock", f"127.0.0.1:{self.port}")

    async def _handle_incoming(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.verbose:
            print(f"       {Color.DIM}[{self.server_id}] accepted connection{Color.RESET}")
        await self.conn_queue.put((reader, writer))

    def start(self) -> None:
        if self.task is None:
            self.task = asyncio.create_task(self._run_server_script())

    async def _run_server_script(self) -> None:
        try:
            for _ in range(self.server_def.repeat):
                reader, writer = await self.conn_queue.get()
                cur_req: Optional[HttpRequest] = None
                h2_conn: Optional[H2Connection] = None

                try:
                    for action in self.server_def.actions:
                        cmd = action.cmd
                        args = [self.macro_engine.expand(a) for a in action.args]

                        if cmd == "rxpri":
                            preface = await reader.readexactly(len(H2_PREFACE))
                            if preface != H2_PREFACE:
                                raise AssertionError(f"Server {self.server_id} expected H2 preface, got {preface!r}")
                            h2_conn = H2Connection(reader, writer, is_client=False, verbose=self.verbose, label=self.server_id)
                            h2_conn.start()

                        elif cmd == "stream":
                            await _exec_stream_directive(
                                h2_conn, action, args, False, self.macro_engine, self.barriers,
                                f"Server {self.server_id}", self.verbose,
                            )

                        elif cmd in ("rxreq", "rxreqhdrs"):
                            cur_req = await parse_http_request(reader, headers_only=(cmd == "rxreqhdrs"))
                            if cur_req is None:
                                raise ConnectionResetError(f"Server {self.server_id} expected HTTP request but got EOF")
                            self.req_history.append(cur_req)
                            if self.verbose:
                                print(f"       {Color.DIM}[{self.server_id}] rxreq {cur_req.method} {cur_req.url}{Color.RESET}")

                        elif cmd == "rxreqbody":
                            if cur_req is not None:
                                te_hdr = cur_req.get_header("Transfer-Encoding")
                                cl_hdr = cur_req.get_header("Content-Length")
                                if te_hdr and "chunked" in te_hdr.lower():
                                    cur_req.body = await _read_chunked_body(reader, bytearray())
                                elif cl_hdr is not None:
                                    cur_req.body = await _read_content_length_body(reader, bytearray(), cl_hdr)
                                else:
                                    cur_req.body = await reader.read(65536)
                                cur_req.body_received = True

                        elif cmd == "expect":
                            if len(args) >= 3:
                                expr = args[0]
                                op = args[1]
                                val = " ".join(args[2:])
                                res = evaluate_expectation(expr, op, val, req=cur_req)
                                if not res.passed:
                                    raise AssertionError(
                                        f"Server {self.server_id} assertion failed on line {action.line_no}:\n"
                                        + format_expectation_diff(res)
                                    )
                                if self.verbose:
                                    print(f"       {Color.DIM}[{self.server_id}] expect {expr} {op} {val} -> OK{Color.RESET}")

                        elif cmd == "txresp":
                            status = 200
                            headers: List[Tuple[str, str]] = []
                            body = ""
                            nolen = False

                            idx = 0
                            while idx < len(args):
                                opt = args[idx]
                                if opt == "-status" and idx + 1 < len(args):
                                    idx += 1
                                    try:
                                        status = int(args[idx])
                                    except ValueError:
                                        status = 200
                                elif opt == "-hdr" and idx + 1 < len(args):
                                    idx += 1
                                    hdr_line = decode_hex_escapes(args[idx])
                                    if ":" in hdr_line:
                                        hk, hv = hdr_line.split(":", 1)
                                        headers.append((hk.strip(), hv.lstrip(" \t")))
                                elif opt == "-body" and idx + 1 < len(args):
                                    idx += 1
                                    body = decode_hex_escapes(args[idx])
                                elif opt == "-bodylen" and idx + 1 < len(args):
                                    idx += 1
                                    try:
                                        body = "x" * int(args[idx])
                                    except ValueError:
                                        pass
                                elif opt == "-nolen":
                                    nolen = True
                                idx += 1

                            reason = STANDARD_REASONS.get(status, "OK")
                            resp_lines = [f"HTTP/1.1 {status} {reason}"]
                            has_cl = False
                            for hk, hv in headers:
                                if hk.lower() == "content-length":
                                    has_cl = True
                                resp_lines.append(f"{hk}: {hv}")

                            body_bytes = body.encode("latin1")
                            if not has_cl and not nolen:
                                resp_lines.append(f"Content-Length: {len(body_bytes)}")

                            if self.verbose:
                                print(f"       {Color.DIM}[{self.server_id}] txresp status={status}{Color.RESET}")

                            resp_str = "\r\n".join(resp_lines) + "\r\n\r\n"
                            writer.write(resp_str.encode("latin1") + body_bytes)
                            await writer.drain()

                        elif cmd == "send":
                            data_str = " ".join(args)
                            if data_str.startswith('"') and data_str.endswith('"'):
                                data_str = data_str[1:-1]
                            payload = decode_escapes(data_str).encode("latin1")
                            if self.verbose:
                                print(f"       {Color.DIM}[{self.server_id}] send {payload!r}{Color.RESET}")
                            writer.write(payload)
                            await writer.drain()

                        elif cmd == "send_n":
                            n = int(args[0])
                            data_str = " ".join(args[1:])
                            if data_str.startswith('"') and data_str.endswith('"'):
                                data_str = data_str[1:-1]
                            payload = decode_escapes(data_str).encode("latin1") * n
                            writer.write(payload)
                            await writer.drain()

                        elif cmd in ("chunkedlen", "chunked"):
                            if cmd == "chunkedlen":
                                data = (b"0123456789abcdef" * (int(args[0]) // 16 + 1))[: int(args[0])]
                            else:
                                text = " ".join(args)
                                if len(text) >= 2 and text[0] == text[-1] == '"':
                                    text = text[1:-1]
                                data = decode_escapes(text).encode("latin1")
                            writer.write(b"%x\r\n" % len(data) + data + b"\r\n")
                            await writer.drain()

                        elif cmd == "sendhex":
                            hex_str = " ".join(args).strip()
                            if len(hex_str) >= 2 and hex_str[0] == hex_str[-1] and hex_str[0] in "\"'":
                                hex_str = hex_str[1:-1]
                            writer.write(vtest_hex(hex_str))
                            await writer.drain()

                        elif cmd == "recv":
                            n_bytes = int(args[0]) if args else 4096
                            got = await reader.read(n_bytes)
                            if self.verbose:
                                print(f"       {Color.DIM}[{self.server_id}] recv {len(got)}/{n_bytes} {got!r}{Color.RESET}")

                        elif cmd == "expect_close":
                            await _expect_close(reader)

                        elif cmd == "barrier":
                            if len(args) >= 2 and args[1] == "sync":
                                b_id = args[0]
                                if b_id in self.barriers:
                                    await self.barriers[b_id].wait()

                        elif cmd == "delay":
                            t_sec = float(args[0]) if args else 0.1
                            await asyncio.sleep(t_sec)

                        elif cmd == "shutdown":
                            await writer.drain()
                            if writer.can_write_eof():
                                writer.write_eof()

                        elif cmd == "close":
                            try:
                                writer.close()
                                await writer.wait_closed()
                            except Exception:
                                pass

                        elif cmd == "accept":
                            if h2_conn is not None:
                                h2_conn.stop()
                                h2_conn = None
                            reader, writer = await self.conn_queue.get()
                finally:
                    if h2_conn is not None:
                        h2_conn.stop()

                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        except (ConnectionResetError, BrokenPipeError):
            # The peer closing mid-write is a legitimate outcome, not a harness error.
            # checks/4be_1srv_smtpchk_httpchk_layer47errors.vtc asserts on Layer7
            # *timeouts*: the server is meant to stop answering, the proxy gives up and
            # closes, and the server's next `send` writes into a dead socket. varnishtest
            # ends that connection and moves on; raising here failed the test with a
            # traceback for doing exactly what it was written to do. The assertions that
            # matter in that .vtc live in its syslog blocks, which are unaffected.
            if self.verbose:
                print(f"       {Color.DIM}[{self.server_id}] peer closed mid-script{Color.RESET}")
        except Exception as ex:
            self.error = ex
        finally:
            self.done_event.set()

    async def wait(self) -> None:
        await self.done_event.wait()
        if self.error:
            raise self.error

    def stop(self) -> None:
        if self.srv:
            self.srv.close()
        if self.task and not self.task.done():
            self.task.cancel()


def _parse_addr_port(addr_port: str) -> Tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]:
    host_str, port_str = addr_port.rsplit(":", 1)
    if host_str.startswith("[") and host_str.endswith("]"):
        host_str = host_str[1:-1]
    return ipaddress.ip_address(host_str), int(port_str)


def _build_proxy_header(version: int, spec: str) -> bytes:
    """Build a PROXY protocol v1 or v2 header from `'src_ip:port dst_ip:port'`."""
    parts = spec.strip().split()
    if len(parts) != 2:
        raise ValueError(f"Invalid -proxy{version} spec: {spec!r}")
    src_ip, src_port = _parse_addr_port(parts[0])
    dst_ip, dst_port = _parse_addr_port(parts[1])
    if version == 1:
        family = "TCP6" if (src_ip.version == 6 or dst_ip.version == 6) else "TCP4"
        return f"PROXY {family} {src_ip} {dst_ip} {src_port} {dst_port}\r\n".encode("ascii")
    if version == 2:
        sig = b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a"
        if src_ip.version == 4 and dst_ip.version == 4:
            fam_proto = 0x11
            payload = src_ip.packed + dst_ip.packed + struct.pack("!HH", src_port, dst_port)
        else:
            src_v6 = ipaddress.IPv6Address(f"::ffff:{src_ip}") if src_ip.version == 4 else src_ip
            dst_v6 = ipaddress.IPv6Address(f"::ffff:{dst_ip}") if dst_ip.version == 4 else dst_ip
            fam_proto = 0x21
            payload = src_v6.packed + dst_v6.packed + struct.pack("!HH", src_port, dst_port)
        return sig + struct.pack("!BBH", 0x21, fam_proto, len(payload)) + payload
    raise ValueError(f"Unsupported PROXY protocol version: {version}")


class MockClientRunner:
    """Manages an asynchronous mock HTTP/TCP client defined by VTC script."""

    def __init__(self, client_def: ClientBlock, macro_engine: MacroEngine, barriers: Dict[str, asyncio.Barrier], verbose: bool = False):
        self.client_def = client_def
        self.macro_engine = macro_engine
        self.barriers = barriers
        self.client_id = client_def.client_id
        self.verbose = verbose
        self.task: Optional[asyncio.Task] = None
        self.done_event = asyncio.Event()
        self.error: Optional[Exception] = None

    def start(self) -> None:
        if self.task is None:
            self.task = asyncio.create_task(self._run_client_script())

    async def _run_client_script(self) -> None:
        try:
            target = self.macro_engine.expand(self.client_def.connect_target)
            target_stripped = target.strip()
            is_unix = target_stripped.startswith("/")
            if not is_unix:
                target_parts = target_stripped.replace(":", " ").split()
                if len(target_parts) >= 2:
                    host = target_parts[0]
                    port = int(target_parts[1])
                else:
                    host = "127.0.0.1"
                    port = int(target_parts[0])

            for _ in range(self.client_def.repeat):
                reader, writer = None, None
                connect_err = None
                for _ in range(30):
                    try:
                        if is_unix:
                            reader, writer = await asyncio.open_unix_connection(target_stripped)
                        else:
                            reader, writer = await asyncio.open_connection(host, port)
                        break
                    except (ConnectionRefusedError, OSError) as e:
                        connect_err = e
                        await asyncio.sleep(0.04)

                if reader is None or writer is None:
                    raise ConnectionRefusedError(
                        f"Client {self.client_id} could not connect to {host}:{port} after retries: {connect_err}"
                    )

                if self.client_def.proxy_spec is not None:
                    p_ver, p_spec = self.client_def.proxy_spec
                    writer.write(_build_proxy_header(p_ver, self.macro_engine.expand(p_spec)))
                    await writer.drain()

                cur_resp: Optional[HttpResponse] = None
                last_req_method = "GET"
                h2_conn: Optional[H2Connection] = None

                # vtest sends consecutive send/sendhex lines back to back; a gap
                # between writes splits e.g. a PROXY header, which HAProxy refuses.
                # So they are buffered and flushed in one write before any other
                # command (and at the end of the script).
                pending = bytearray()

                try:
                    for action in self.client_def.actions:
                        cmd = action.cmd
                        args = [self.macro_engine.expand(a) for a in action.args]

                        if pending and cmd not in ("send", "send_n", "sendhex"):
                            writer.write(bytes(pending))
                            pending.clear()
                            await writer.drain()

                        if cmd == "txpri":
                            writer.write(H2_PREFACE)
                            await writer.drain()
                            h2_conn = H2Connection(
                                reader, writer, is_client=True,
                                host="127.0.0.1" if is_unix else host,
                                verbose=self.verbose, label=self.client_id,
                            )
                            h2_conn.start()

                        elif cmd == "stream":
                            await _exec_stream_directive(
                                h2_conn, action, args, True, self.macro_engine, self.barriers,
                                f"Client {self.client_id}", self.verbose,
                            )

                        elif cmd == "txreq":
                            method = "GET"
                            url = "/"
                            proto = "HTTP/1.1"
                            headers: List[Tuple[str, str]] = []
                            body = ""
                            nolen = False
                            nohost = False

                            idx = 0
                            while idx < len(args):
                                opt = args[idx]
                                if opt in ("-req", "-method") and idx + 1 < len(args):
                                    idx += 1
                                    method = args[idx]
                                elif opt == "-url" and idx + 1 < len(args):
                                    idx += 1
                                    url = args[idx]
                                elif opt == "-proto" and idx + 1 < len(args):
                                    idx += 1
                                    proto = args[idx]
                                elif opt in ("-hdr", "-litHdr") and idx + 1 < len(args):
                                    idx += 1
                                    hdr_line = decode_hex_escapes(args[idx])
                                    if ":" in hdr_line:
                                        hk, hv = hdr_line.split(":", 1)
                                        headers.append((hk.strip(), hv.lstrip(" \t")))
                                elif opt == "-body" and idx + 1 < len(args):
                                    idx += 1
                                    body = decode_hex_escapes(args[idx])
                                elif opt == "-bodylen" and idx + 1 < len(args):
                                    idx += 1
                                    try:
                                        body = "x" * int(args[idx])
                                    except ValueError:
                                        pass
                                elif opt == "-nolen":
                                    nolen = True
                                elif opt == "-nohost":
                                    nohost = True
                                idx += 1

                            last_req_method = method
                            req_lines = [f"{method} {url} {proto}"]
                            has_host = False
                            has_cl = False

                            for hk, hv in headers:
                                if hk.lower() == "host":
                                    has_host = True
                                if hk.lower() in ("content-length", "transfer-encoding"):
                                    has_cl = True  # a message that frames itself gets no second length
                                req_lines.append(f"{hk}: {hv}")

                            if not has_host and not nohost:
                                req_lines.append(f"Host: {host}")

                            body_bytes = body.encode("latin1")
                            if not has_cl and not nolen and (body_bytes or method in ("POST", "PUT")):
                                req_lines.append(f"Content-Length: {len(body_bytes)}")

                            if self.verbose:
                                print(f"       {Color.DIM}[{self.client_id}] txreq {method} {url}{Color.RESET}")

                            req_str = "\r\n".join(req_lines) + "\r\n\r\n"
                            pending += req_str.encode("latin1") + body_bytes

                        elif cmd in ("rxresp", "rxresphdrs"):
                            cur_resp = await parse_http_response(
                                reader,
                                req_method=last_req_method,
                                headers_only=(cmd == "rxresphdrs" or "-no_obj" in args),
                            )
                            if cur_resp is None:
                                raise ConnectionResetError(f"Client {self.client_id} expected HTTP response but got EOF")
                            if self.verbose:
                                print(f"       {Color.DIM}[{self.client_id}] rxresp status={cur_resp.status}{Color.RESET}")

                        elif cmd == "rxchunk":
                            if cur_resp is None:
                                cur_resp = HttpResponse()
                            line = await reader.readline()
                            if not line:
                                raise ConnectionResetError(f"Client {self.client_id} expected chunk size but got EOF")
                            chunk_size = int(line.decode("latin1").split(";")[0].strip(), 16)
                            cur_resp.last_chunklen = chunk_size
                            cur_resp.body_received = True
                            if chunk_size == 0:
                                while True:
                                    tline = await reader.readline()
                                    if not tline or tline in (b"\r\n", b"\n"):
                                        break
                            else:
                                chunk_data = await reader.readexactly(chunk_size)
                                cur_resp.body += chunk_data
                                await reader.readline()

                        elif cmd == "expect":
                            if len(args) >= 3:
                                expr = args[0]
                                op = args[1]
                                val = " ".join(args[2:])
                                res = evaluate_expectation(expr, op, val, resp=cur_resp)
                                if not res.passed:
                                    raise AssertionError(
                                        f"Client {self.client_id} assertion failed on line {action.line_no}:\n"
                                        + format_expectation_diff(res)
                                    )
                                if self.verbose:
                                    print(f"       {Color.DIM}[{self.client_id}] expect {expr} {op} {val} -> OK{Color.RESET}")

                        elif cmd in ("chunkedlen", "chunked"):
                            # One chunk of a chunked request body (the server side has the same two).
                            if cmd == "chunkedlen":
                                data = (b"0123456789abcdef" * (int(args[0]) // 16 + 1))[: int(args[0])]
                            else:
                                text = " ".join(args)
                                if len(text) >= 2 and text[0] == text[-1] == '"':
                                    text = text[1:-1]
                                data = decode_escapes(text).encode("latin1")
                            writer.write(b"%x\r\n" % len(data) + data + b"\r\n")
                            await writer.drain()

                        elif cmd == "send":
                            data_str = " ".join(args)
                            if data_str.startswith('"') and data_str.endswith('"'):
                                data_str = data_str[1:-1]
                            pending += decode_escapes(data_str).encode("latin1")

                        elif cmd == "send_n":
                            n = int(args[0])
                            data_str = " ".join(args[1:])
                            if data_str.startswith('"') and data_str.endswith('"'):
                                data_str = data_str[1:-1]
                            pending += decode_escapes(data_str).encode("latin1") * n

                        elif cmd == "sendhex":
                            # `sendhex "300C020101 61 070A01 00 04000400"` is quoted in the
                            # .vtc, and the quotes have to come off before fromhex sees them --
                            # otherwise this raises, the connection dies, and the proxy reports
                            # a protocol error for a response the harness never sent.
                            hex_str = " ".join(args).strip()
                            if len(hex_str) >= 2 and hex_str[0] == hex_str[-1] and hex_str[0] in "\"'":
                                hex_str = hex_str[1:-1]
                            pending += vtest_hex(hex_str)

                        elif cmd == "recv":
                            # vtest reads exactly <n> bytes, failing on an early EOF.
                            n_bytes = int(args[0]) if args else 4096
                            try:
                                await reader.readexactly(n_bytes)
                            except asyncio.IncompleteReadError as e:
                                raise AssertionError(f"recv {n_bytes}: connection closed after {len(e.partial)} byte(s)")

                        elif cmd == "expect_close":
                            await _expect_close(reader)

                        elif cmd == "barrier":
                            if len(args) >= 2 and args[1] == "sync":
                                b_id = args[0]
                                if b_id in self.barriers:
                                    await self.barriers[b_id].wait()

                        elif cmd == "delay":
                            t_sec = float(args[0]) if args else 0.1
                            await asyncio.sleep(t_sec)

                        elif cmd == "shutdown":
                            await writer.drain()
                            if writer.can_write_eof():
                                writer.write_eof()

                        elif cmd == "close":
                            try:
                                writer.close()
                                await writer.wait_closed()
                            except Exception:
                                pass

                    if pending:
                        writer.write(bytes(pending))
                        pending.clear()
                        await writer.drain()
                finally:
                    if h2_conn is not None:
                        h2_conn.stop()

                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        except Exception as ex:
            self.error = ex
        finally:
            self.done_event.set()

    async def wait(self) -> None:
        await self.done_event.wait()
        if self.error:
            raise self.error


# ---------------------------------------------------------------------------
# Test Execution Engine
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class TestResult:
    test_name: str
    file_path: str
    status: str  # PASS, FAIL, SKIP, OUT_OF_SCOPE
    elapsed_sec: float
    error_message: Optional[str] = None
    stdout: str = ""
    stderr: str = ""
    triage: str = "UNTRIAGED"   # from data/regtests.json
    unexpected_pass: bool = False


_BAD_BACKEND_SOCK: Optional[socket.socket] = None


def vtest_builtin_macros() -> Dict[str, str]:
    """Macros vtest itself defines (vtc_main.c), beyond `testdir`/`tmpdir`.

    `bad_backend` is an address nothing listens on, `bad_ip` an address that is not
    routable. They were left undefined, so `server s1 ${bad_backend}` reached the proxy as
    `server s1` and the config was refused before the test began.
    """
    global _BAD_BACKEND_SOCK
    if _BAD_BACKEND_SOCK is None:
        # Bound and never listened on, and kept for the life of the runner as vtest does:
        # a connect is refused, and no other test running in parallel can take the port.
        _BAD_BACKEND_SOCK = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _BAD_BACKEND_SOCK.bind(("127.0.0.1", 0))
    port = _BAD_BACKEND_SOCK.getsockname()[1]
    return {
        "localhost": "127.0.0.1",
        "bad_backend": f"127.0.0.1:{port}",
        "bad_ip": "192.0.2.255",
        "pwd": os.getcwd(),
    }


# ---------------------------------------------------------------------------
# Process hygiene: nothing the runner starts may outlive it
# ---------------------------------------------------------------------------
#
# Every proxy and every shell command runs in its own session (so its own process group,
# which also holds whatever it forks, e.g. the workers of `-W`).  The groups and the
# per-test temp dirs are recorded here and removed by `cleanup_all()`, which runs when a
# test ends (`VtcExecutor.cleanup`), at interpreter exit (`atexit`) and on SIGTERM/SIGHUP/
# SIGINT of the runner.  A board run once left `alcyon -f /tmp/vtc_alcyon_*/h1/cfg -d` alive
# for 9 hours because a test that raised, a timeout or a signal skipped the cleanup.

_LIVE_GROUPS: set = set()
_LIVE_DIRS: set = set()


def kill_group(pgid: int, grace: float = 0.3) -> None:
    """SIGTERM the process group, give its leader `grace` seconds, then SIGKILL the group."""
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        _LIVE_GROUPS.discard(pgid)
        return
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        try:
            done, _ = os.waitpid(pgid, os.WNOHANG)
            if done:
                break
        except ChildProcessError:
            break
        time.sleep(0.01)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        os.waitpid(pgid, os.WNOHANG)
    except ChildProcessError:
        pass
    _LIVE_GROUPS.discard(pgid)


def cleanup_all() -> None:
    for pgid in list(_LIVE_GROUPS):
        kill_group(pgid)
    for d in list(_LIVE_DIRS):
        shutil.rmtree(d, ignore_errors=True)
        _LIVE_DIRS.discard(d)


def popen_tracked(cmd, **kw) -> "subprocess.Popen":
    """Popen in a new session, recorded for cleanup_all()."""
    proc = subprocess.Popen(cmd, start_new_session=True, **kw)
    _LIVE_GROUPS.add(proc.pid)
    return proc


def run_tracked(cmd, timeout: Optional[float] = None, **kw) -> "subprocess.CompletedProcess":
    """subprocess.run(capture_output=True) in its own group.  On a timeout the group is
    killed and TimeoutError raised (the test fails; it does not hang the runner).  A shell
    command that backgrounds something leaves it running until the test ends, as before."""
    proc = popen_tracked(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group(proc.pid)
        raise TimeoutError(f"command timed out after {timeout}s: {cmd}")
    except BaseException:
        kill_group(proc.pid)
        raise
    return subprocess.CompletedProcess(proc.args, proc.returncode, out, err)


def install_exit_handlers() -> None:
    atexit.register(cleanup_all)

    def on_signal(signum, _frame):
        cleanup_all()
        os._exit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, on_signal)


_QUIC_CLIENT_LINE = re.compile(r"(?:\bquic[46]?[@+]|\bproto\s+qmux\b|\balpn\s+h3\b)")
_QUIC_SERVER_LINE = re.compile(r"(?:\bquic[46]?\+|\bquic[46]?@|\bproto\s+qmux\b|\balpn\s+h3\b)")
# $ALCYON_REFERENCE/haproxy-quic/haproxy (T630); "" when the variable is unset, which the run
# refuses by name like a missing binary.
DEFAULT_QUIC_CLIENT_BINARY = os.path.join(os.environ["ALCYON_REFERENCE"], "haproxy-quic/haproxy") \
    if os.environ.get("ALCYON_REFERENCE") else ""


def quic_roles(conf: str, env: Optional[Dict[str, str]] = None) -> Tuple[bool, bool]:
    """(needs_quic_client, serves_quic) for one `haproxy` block's configuration (T528).

    vtest does not speak h3, so a QUIC reg-test chains a second `haproxy` block as the client:
    a `server`/`default-server` line to a QUIC address (`quic4@`), `ssl alpn h3` or
    `proto qmux`. Alcyon refuses those (QUIC towards servers is outside M2); a `bind` with the same
    words is the side Alcyon serves."""
    needs = serves = False
    if env:  # `"${VTC_SOCK_TYPE}+${h1_ssl_sock}"` after a `setenv VTC_SOCK_TYPE quic`
        conf = re.sub(r"\$\{(\w+)\}", lambda m: env.get(m.group(1), m.group(0)), conf)
    for raw in conf.splitlines():
        line = raw.split("#", 1)[0].strip()
        word = line.split(None, 1)[0] if line else ""
        if word in ("server", "default-server", "server-template") and _QUIC_CLIENT_LINE.search(line):
            needs = True
        elif word == "bind" and _QUIC_SERVER_LINE.search(line):
            serves = True
    return needs, serves


QUIC_CLIENT_ID = "-quic-client"  # suffix of the id of the client half of a split block
_SECTION = re.compile(r"\s*(global|defaults|listen|frontend|backend|crt-store|userlist|resolvers|peers"
                      r"|http-errors|cache|ring|log-forward|program)\b\s*(\S*)")


def split_quic_block(conf: str, env: Optional[Dict[str, str]] = None) -> Tuple[str, str]:
    """A block that is both QUIC client and server, as (what Alcyon runs, what the QUIC client runs)
    (T732). The proxies with a QUIC `server`, and the frontends that send to them, are the client's.
    `global` and `defaults` go to both, `stats socket` to Alcyon alone: the CLI commands of the test
    are for the proxy under test."""
    sections: List[Tuple[str, str, str]] = []  # (keyword, name, text)
    for line in conf.splitlines(keepends=True):
        m = _SECTION.match(line)
        if m:
            sections.append((m.group(1), m.group(2), line))
        elif sections:
            kw, name, text = sections[-1]
            sections[-1] = (kw, name, text + line)
        elif line.strip():
            sections.append(("global", "", line))
    clients = {name for kw, name, text in sections if quic_roles(text, env)[0]}
    server, client = "", ""
    for kw, name, text in sections:
        if kw not in ("listen", "frontend", "backend"):
            server += text
            client += "".join(l for l in text.splitlines(keepends=True) if not re.match(r"\s*stats\s+socket\b", l))
        elif name in clients or clients & set(re.findall(r"^\s*(?:default|use)_backend\s+(\S+)", text, re.M)):
            client += text
        else:
            server += text
    return server, client


@dataclasses.dataclass
class PendingStart:
    """A `haproxy` block that was read and whose process does not run yet."""

    binary: str
    args: List[str]
    cfg_path: str
    ports: List[int]
    expect_exit: Optional[int]


class VtcExecutor:
    """Executes a parsed VTC test script against a target binary."""

    def __init__(self, parser: VtcParser, target_binary: str, timeout: float = 15.0, verbose: bool = False,
                 quic_client_binary: Optional[str] = None, force_features: bool = False):
        self.parser = parser
        # `feature cmd` lines are not evaluated: what a test does when its condition is lifted.
        self.force_features = force_features
        self.target_binary = os.path.abspath(target_binary)
        # The binary that runs a `haproxy` block acting as the QUIC client (see quic_roles).
        self.quic_client_binary = quic_client_binary
        self.timeout = timeout
        self.verbose = verbose

        self.testdir = os.path.dirname(os.path.abspath(parser.filepath))
        self.tmpdir = tempfile.mkdtemp(prefix="vtc_alcyon_")
        _LIVE_DIRS.add(self.tmpdir)
        self.macro_engine = MacroEngine({
            "testdir": self.testdir,
            "tmpdir": self.tmpdir,
            "HAPROXY_TEST_TIMEOUT": "5s",
            **vtest_builtin_macros(),
        })

        self.barriers: Dict[str, asyncio.Barrier] = {}
        self.servers: Dict[str, MockServerRunner] = {}
        self.syslogs: Dict[str, SyslogRunner] = {}
        self.clients: Dict[str, MockClientRunner] = {}
        self.proxies: Dict[str, subprocess.Popen] = {}
        self.pending_starts: Dict[str, PendingStart] = {}
        self.proxy_logs: Dict[str, Tuple[str, str]] = {}
        self.processes: Dict[str, ProcessRunner] = {}
        self.temp_cfgs: List[str] = []
        self.groups: List[int] = []  # process groups of shell blocks, killed at the end of the test

    def _expects_haproxy_name(self, binary: str) -> bool:
        """The test expects `Name: HAProxy` from `show info` and `binary` is Alcyon."""
        with open(self.parser.filepath, encoding="utf-8", errors="replace") as f:
            if "Name: HAProxy" not in f.read():
                return False
        return self.run_cmd([binary, "-v"], text=True).stdout.startswith("Alcyon")

    def binary_for(self, conf: str) -> str:
        """The binary that runs this `haproxy` block: the QUIC-capable reference for a block that
        is itself the QUIC client, the binary under test for every other."""
        if quic_roles(conf)[0] and self.quic_client_binary:
            return os.path.abspath(self.quic_client_binary)
        return self.target_binary

    def _quic_client_is_target(self) -> bool:
        """Run against the QUIC-capable reference itself (the control run): no routing."""
        q = self.quic_client_binary
        return bool(q) and os.path.realpath(q) == os.path.realpath(self.target_binary)

    def _check_quic_routing(self, start_time: float, title: str) -> Optional["TestResult"]:
        if self._quic_client_is_target():
            return None
        needs_client = False
        env = dict(os.environ)
        for d in list(self.parser.directives):
            if d.cmd == "setenv" and len(d.args) >= 2:
                env[d.args[0]] = d.args[1]
            if d.cmd != "haproxy" or d.block_content is None:
                continue
            if any(o in ("-cli", "-mcli") for o in d.args[1:]):
                continue
            needs, serves = quic_roles(d.block_content, env)
            if needs and serves:
                server, client = split_quic_block(d.block_content, env)
                if {"-start", "-conf-OK"} & set(d.args) and quic_roles(server, env) == (False, True) \
                        and quic_roles(client, env) == (True, False):
                    at = self.parser.directives.index(d)
                    self.parser.directives[at:at + 1] = [
                        dataclasses.replace(d, block_content=server),
                        dataclasses.replace(d, args=[d.args[0] + QUIC_CLIENT_ID, *d.args[1:]], block_content=client),
                    ]
                    needs_client = True
                    continue
                return TestResult(
                    test_name=title, file_path=self.parser.filepath, status="OUT_OF_SCOPE",
                    elapsed_sec=time.monotonic() - start_time,
                    error_message=f"haproxy {d.args[0]} both serves QUIC and needs the QUIC client "
                                  "(QUIC towards servers is outside M2; one block cannot be split)")
            needs_client = needs_client or needs
        if needs_client and not (self.quic_client_binary and os.access(self.quic_client_binary, os.X_OK)):
            return TestResult(
                test_name=title, file_path=self.parser.filepath, status="FAIL",
                elapsed_sec=time.monotonic() - start_time,
                error_message="this test needs a QUIC client haproxy block, which Alcyon refuses: set "
                              "VTC_QUIC_CLIENT_BINARY to a QUIC-enabled haproxy "
                              f"(got {self.quic_client_binary!r}; default {DEFAULT_QUIC_CLIENT_BINARY})")
        return None

    def shell_env(self) -> Dict[str, str]:
        """Environment of `shell` blocks and `feature cmd`: vtest runs them with the
        proxy under test in $HAPROXY_PROGRAM (reg-tests/README)."""
        env = dict(os.environ)
        env["HAPROXY_PROGRAM"] = self.target_binary
        return env

    def run_cmd(self, cmd, **kw) -> "subprocess.CompletedProcess":
        """A shell command or `-c` check, in its own group, bounded by the test timeout."""
        before = set(_LIVE_GROUPS)
        try:
            return run_tracked(cmd, timeout=self.timeout, **kw)
        finally:
            # Whatever the command left running dies with the test, not before.
            self.groups.extend(_LIVE_GROUPS - before)

    def _read_proxy_stderr(self, pid_name: str) -> str:
        _, stderr_path = self.proxy_logs.get(pid_name, ("", ""))
        if stderr_path and os.path.isfile(stderr_path):
            with open(stderr_path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        return ""

    def cleanup(self) -> None:
        for p in self.proxies.values():
            kill_group(p.pid)
            if p.poll() is None:
                try:
                    p.wait(timeout=0.05)
                except Exception:
                    if p.returncode is None:
                        p.returncode = -signal.SIGKILL
        for pr in self.processes.values():
            pr.stop()
            if pr.proc is not None and pr.proc.poll() is None and pr.proc.returncode is None:
                pr.proc.returncode = -signal.SIGKILL
        for pgid in self.groups:
            kill_group(pgid)

        for s in self.servers.values():
            s.stop()
        for sl in self.syslogs.values():
            sl.stop()

        shutil.rmtree(self.tmpdir, ignore_errors=True)
        _LIVE_DIRS.discard(self.tmpdir)

    async def _cli_connect(self, cli_sock: str):
        for _ in range(50):
            if os.path.exists(cli_sock):
                try:
                    return await asyncio.open_unix_connection(cli_sock)
                except Exception:
                    pass
            await asyncio.sleep(0.05)
        raise RuntimeError(f"Could not connect to HAProxy CLI socket {cli_sock}")

    async def _execute_haproxy_cli(self, haproxy_id: str, block: str, master: bool = False) -> None:
        # `-mcli` talks to the master socket (`-S`), `-cli` to the worker's `stats socket`.
        cli_sock = os.path.join(self.tmpdir, f"{haproxy_id}.master.sock" if master else f"{haproxy_id}.sock")
        # Like vtest, a new connection for every `send`: a non-interactive stats-socket
        # connection runs one command line and closes, on HAProxy and on Alcyon alike (T146).

        lines = block.splitlines()
        last_resp = ""
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("send "):
                cmd = line[5:].strip()
                if cmd.startswith('"') and cmd.endswith('"') and len(cmd) > 1:
                    # varnishtest resolves the backslash escapes of a double-quoted string
                    # (`Mon\\ User` reaches HAProxy as `Mon\ User`) and expands its macros.
                    cmd = self.macro_engine.expand(_unescape_vtc_string(cmd[1:-1]))
                elif cmd.startswith("'") and cmd.endswith("'") and len(cmd) > 1:
                    cmd = self.macro_engine.expand(cmd[1:-1])
                reader, writer = await self._cli_connect(cli_sock)
                writer.write((cmd + "\n").encode("utf-8"))
                await writer.drain()
                resp_bytes = bytearray()
                while True:
                    try:
                        # The answer ends with the close; an idle second ends a connection
                        # that stays open (`prompt`).
                        chunk = await asyncio.wait_for(reader.read(4096), timeout=1.0)
                    except asyncio.TimeoutError:
                        break
                    except ConnectionError:
                        break
                    if not chunk:
                        break
                    resp_bytes.extend(chunk)
                last_resp = resp_bytes.decode("latin-1")
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            elif line.startswith("barrier "):
                parts = line.split()
                if len(parts) >= 3 and parts[2] == "sync":
                    b_id = parts[1]
                    if b_id in self.barriers:
                        await self.barriers[b_id].wait()
            elif line.startswith("expect "):
                rest = line[7:].strip()
                if rest.startswith("~"):
                    pat = rest[1:].strip()
                    if (pat.startswith('"') and pat.endswith('"')) or (pat.startswith("'") and pat.endswith("'")):
                        quote = pat[0]
                        pat = pat[1:-1]
                        if quote == '"':
                            pat = _unescape_vtc_string(pat)
                    # The same three steps the syslog expectations need, for the same
                    # reasons: varnishtest parses the string before the regex engine sees
                    # it, `${testdir}` and friends are macros, and `[[:digit:]]` is a POSIX
                    # bracket expression Python reads as a nested set -- which it does not
                    # raise on, it just matches something else. Python says so itself:
                    # "FutureWarning: Possible nested set at position 33".
                    pat = _posix_classes_to_python(self.macro_engine.expand(pat))
                    _note_assertion()
                    if not re.search(pat, last_resp, re.MULTILINE):
                        raise AssertionError(f"CLI expect pattern {pat!r} failed to match: {last_resp!r}")
                elif rest.startswith("!~"):
                    pat = rest[2:].strip()
                    if (pat.startswith('"') and pat.endswith('"')) or (pat.startswith("'") and pat.endswith("'")):
                        quote = pat[0]
                        pat = pat[1:-1]
                        if quote == '"':
                            pat = _unescape_vtc_string(pat)
                    pat = _posix_classes_to_python(self.macro_engine.expand(pat))
                    _note_assertion()
                    if re.search(pat, last_resp, re.MULTILINE):
                        raise AssertionError(f"CLI expect !~ pattern {pat!r} matched: {last_resp!r}")

    async def execute(self) -> TestResult:
        start_time = time.monotonic()
        test_title = self.parser.title
        reset_assertion_counter()

        try:
            # Check feature prerequisites
            for feat_args in self.parser.features:
                if not feat_args:
                    continue
                feat_type = feat_args[0]
                if feat_type == "ignore_unknown_macro":
                    continue
                elif feat_type == "cmd" and self.force_features:
                    continue
                elif feat_type == "cmd":
                    cmd_str = " ".join(feat_args[1:])
                    if cmd_str.startswith('"') and cmd_str.endswith('"'):
                        cmd_str = cmd_str[1:-1]
                    cmd_expanded = cmd_str.replace("$HAPROXY_PROGRAM", self.target_binary)
                    cmd_expanded = self.macro_engine.expand(cmd_expanded)
                    res = self.run_cmd(cmd_expanded, shell=True, env=self.shell_env())
                    if res.returncode != 0:
                        return TestResult(
                            test_name=test_title,
                            file_path=self.parser.filepath,
                            status="SKIP",
                            elapsed_sec=time.monotonic() - start_time,
                            error_message=f"Feature condition unsatisfied: {cmd_str}",
                        )

            early = self._check_quic_routing(start_time, test_title)
            if early is not None:
                return early

            await asyncio.wait_for(self._run_directives(), timeout=self.timeout)

            # Verify no background servers or clients encountered errors
            for sid, srv in self.servers.items():
                if srv.error is not None:
                    raise srv.error
            for cid, cli in self.clients.items():
                if cli.error is not None:
                    raise cli.error

            # Settle every client that was started before judging the count.
            #
            # `cleanup()` runs in a `finally`, which is *after* this gate, so a client
            # started without an explicit `-wait` could still be running when the
            # assertion count was read. Today those clients never get to run at all and
            # the result is deterministic, but that is luck rather than design: the count
            # has to be final before it is the basis of a verdict.
            for cli in self.clients.values():
                if cli.task is not None and not cli.task.done():
                    try:
                        await asyncio.wait_for(cli.wait(), timeout=self.timeout)
                    except asyncio.TimeoutError:
                        pass

            # A test that asserted nothing has not passed.
            #
            # This used to check which directives the file *declared*, which is not the
            # same question. `cache/caching_rules.vtc` declares 93 `expect` statements;
            # the run started two mock servers, never launched the proxy, never ran a
            # client, evaluated nothing, and was reported PASS in 0.00s. Declaring a
            # `server` block was enough to satisfy the old guard.
            #
            # The honest test is how many assertions were actually evaluated.
            if assertions_evaluated() == 0:
                return TestResult(
                    test_name=test_title,
                    file_path=self.parser.filepath,
                    status="SKIP",
                    elapsed_sec=time.monotonic() - start_time,
                    error_message="no assertions were evaluated; nothing was tested",
                )

            elapsed = time.monotonic() - start_time
            return TestResult(
                test_name=test_title,
                file_path=self.parser.filepath,
                status="PASS",
                elapsed_sec=elapsed,
            )

        except asyncio.TimeoutError:
            elapsed = time.monotonic() - start_time
            return TestResult(
                test_name=test_title,
                file_path=self.parser.filepath,
                status="FAIL",
                elapsed_sec=elapsed,
                error_message=f"Test timed out after {self.timeout}s",
            )
        except Exception as ex:
            elapsed = time.monotonic() - start_time
            err_msg = traceback.format_exc()
            for pid_name, p in self.proxies.items():
                try:
                    if p.poll() is None:
                        p.terminate()
                        try:
                            p.wait(timeout=0.2)
                        except subprocess.TimeoutExpired:
                            pass
                    err = self._read_proxy_stderr(pid_name)
                    if err:
                        err_msg += f"\nProxy {pid_name} stderr:\n" + err
                except Exception:
                    pass
            return TestResult(
                test_name=test_title,
                file_path=self.parser.filepath,
                status="FAIL",
                elapsed_sec=elapsed,
                error_message=err_msg,
            )
        finally:
            self.cleanup()

    async def _start_proxy(self, haproxy_id: str) -> None:
        """Runs the process of a `haproxy` block, whose configuration is on disk already."""
        if haproxy_id.endswith(QUIC_CLIENT_ID):  # the test names its listeners after the whole block
            for k, v in list(self.macro_engine.macros.items()):
                if k.startswith(haproxy_id + "_") and k.endswith(("_addr", "_port", "_sock")):
                    self.macro_engine.macros.setdefault(haproxy_id[:-len(QUIC_CLIENT_ID)] + k[len(haproxy_id):], v)
        start = self.pending_starts.pop(haproxy_id, None)
        if start is None:
            raise RuntimeError(f"haproxy {haproxy_id} -start: no configuration to start, or started already")
        # The macros of the blocks that came after this one.
        with open(start.cfg_path) as f:
            cfg = f.read()
        with open(start.cfg_path, "w") as f:
            f.write(self.macro_engine.expand(cfg))

        self.macro_engine.macros[f"{haproxy_id}_cli_sock"] = os.path.join(self.tmpdir, f"{haproxy_id}.sock")
        # Redirect stdout/stderr to files rather than PIPE: `haproxy -d`
        # emits >64KB on large multi-client VTCs (http_hardening_h2,
        # http_hardening_trailers) and deadlocks on an unread pipe buffer.
        stdout_path = os.path.join(self.tmpdir, haproxy_id, "stdout.log")
        stderr_path = os.path.join(self.tmpdir, haproxy_id, "stderr.log")
        self.proxy_logs[haproxy_id] = (stdout_path, stderr_path)
        with open(stdout_path, "wb") as out_f, open(stderr_path, "wb") as err_f:
            # The CLI is the config's `stats socket` (see the prelude in `_run_directives`),
            # in the foreground, as vtest runs it.
            proc = popen_tracked(
                [start.binary, *start.args, "-f", start.cfg_path, "-d"],
                stdout=out_f,
                stderr=err_f,
            )
        self.proxies[haproxy_id] = proc
        # `${h1_pid}` appears in every syslog assertion in the
        # health-check reg-tests, which anchor on the `tag[pid]:`
        # prefix to prove the line came from the proxy under test.
        # Under `-W` that is the worker's pid, not the master's.
        mw = any(a in ("-W", "-Ws") for a in start.args)
        self.macro_engine.set(f"{haproxy_id}_pid", str(worker_pid(proc.pid) if mw else proc.pid))
        if self.verbose:
            print(f"     {Color.DIM}[haproxy {haproxy_id}] started (pid {proc.pid}) ports={start.ports}{Color.RESET}")

        await asyncio.sleep(0.06)
        if proc.poll() is None:
            return
        proc.wait()
        if proc.returncode != start.expect_exit:
            raise RuntimeError(
                f"Proxy {haproxy_id} exited prematurely with code {proc.returncode}:\n"
                + self._read_proxy_stderr(haproxy_id)
            )
        _note_assertion()

    async def _run_directives(self) -> None:
        for directive in self.parser.directives:
            cmd = directive.cmd
            args = directive.args
            block = directive.block_content

            if cmd == "barrier":
                # barrier b1 cond 2
                if len(args) >= 3 and args[1] in ("cond", "sock"):
                    b_id = args[0]
                    count = int(args[2])
                    self.barriers[b_id] = asyncio.Barrier(count)
                elif len(args) >= 2 and args[1] == "sync":
                    b_id = args[0]
                    if b_id in self.barriers:
                        await self.barriers[b_id].wait()

            elif cmd == "delay":
                t = float(args[0]) if args else 0.1
                await asyncio.sleep(t)

            elif cmd == "shell":
                sh_cmd = block if block is not None else (args[0] if args else "")
                sh_expanded = self.macro_engine.expand(sh_cmd)
                # Run off the event loop so `-start` clients/servers keep progressing concurrently.
                res = await asyncio.to_thread(
                    self.run_cmd, sh_expanded, shell=True, text=True, env=self.shell_env()
                )
                if res.returncode != 0:
                    raise RuntimeError(f"Shell command failed (exit code {res.returncode}):\n{res.stderr}")
                # A shell block's exit status is vtest's assertion (default -expectexit 0),
                # and startup/check_condition.vtc asserts nothing else. But a shell block
                # that only prepares a test whose proxy never ran must not turn that into
                # a PASS, so it counts only where no proxy is started at all.
                if not any(d.cmd == "haproxy" for d in self.parser.directives):
                    _note_assertion()

            elif cmd == "setenv":
                if len(args) >= 2:
                    k = args[0]
                    v = self.macro_engine.expand(args[1])
                    os.environ[k] = v
                    self.macro_engine.set(k, v)

            elif cmd == "syslog":
                # `syslog S -level notice { expect ~ "pattern" ... }`
                syslog_id = args[0]
                opts = args[1:]
                if block is not None:
                    repeat = 1
                    level = None
                    start_imm = False
                    idx = 0
                    while idx < len(opts):
                        if opts[idx] == "-repeat" and idx + 1 < len(opts):
                            repeat = int(opts[idx + 1]); idx += 1
                        elif opts[idx] == "-level" and idx + 1 < len(opts):
                            level = opts[idx + 1]; idx += 1
                        elif opts[idx] == "-start":
                            start_imm = True
                        idx += 1

                    # Collect `expect ~ <pattern>` lines from the block.
                    expectations = []
                    for raw in block.splitlines():
                        line = raw.strip()
                        m = re.match(r'^expect\s+~\s+(.*)$', line)
                        if m:
                            pat = m.group(1).strip()
                            if len(pat) >= 2 and pat[0] == pat[-1] and pat[0] in "\"'":
                                quote = pat[0]
                                pat = pat[1:-1]
                                if quote == '"':
                                    # varnishtest parses a double-quoted string before the
                                    # regex engine ever sees it, so `\\[` in the .vtc is one
                                    # backslash and a bracket by the time it is compiled.
                                    # Keeping both backslashes turns `[^:\\[ ]` into "a
                                    # literal backslash followed by the class [ ]", which
                                    # matches nothing -- every syslog assertion in the
                                    # health-check reg-tests failed on this alone.
                                    pat = _unescape_vtc_string(pat)
                            # Deliberately NOT expanded here: `${h1_pid}` is only known once
                            # the proxy has been launched, which happens after this block is
                            # parsed. SyslogRunner.unmatched() expands at match time instead.
                            expectations.append(pat)

                    runner = SyslogRunner(syslog_id, self.macro_engine, expectations,
                                          block=block, barriers=self.barriers,
                                          repeat=repeat, level=level, verbose=self.verbose)
                    runner.initialize_socket()
                    self.syslogs[syslog_id] = runner
                    runner.start()
                    if self.verbose:
                        print(f"     {Color.DIM}[syslog {syslog_id}] listening on "
                              f"127.0.0.1:{runner.port}{Color.RESET}")
                else:
                    runner = self.syslogs.get(syslog_id)
                    if not runner:
                        raise KeyError(f"Unknown syslog {syslog_id}")
                    if "-wait" in opts:
                        await runner.wait()
                        # Syslog expectations are matched by SyslogRunner's own regex path rather than
                        # through `evaluate_expectation`, so they must be counted here. Without this a
                        # test whose only assertions are syslog ones would be scored SKIP by the
                        # assertions-evaluated gate despite having asserted and held.
                        for _ in runner.expectations:
                            _note_assertion()
                        missing = runner.unmatched()
                        if missing:
                            raise RuntimeError(
                                f"syslog {syslog_id}: {len(missing)} expectation(s) never "
                                f"matched. First: {missing[0]!r}. "
                                f"Received {len(runner.received)} datagram(s): "
                                + "; ".join(repr(d) for d in runner.received[:8])
                            )

            elif cmd == "server":
                server_id = args[0]
                opts = args[1:]
                if block is not None:
                    repeat = 1
                    start_imm = False
                    idx = 0
                    while idx < len(opts):
                        if opts[idx] == "-repeat" and idx + 1 < len(opts):
                            repeat = int(opts[idx + 1])
                            idx += 1
                        elif opts[idx] == "-start":
                            start_imm = True
                        idx += 1

                    actions = parse_inner_actions(block)
                    s_block = ServerBlock(
                        server_id=server_id,
                        opts_before=[],
                        actions=actions,
                        modifiers_after=[],
                        repeat=repeat,
                        start_immediate=start_imm,
                    )
                    runner = MockServerRunner(s_block, self.macro_engine, self.barriers, verbose=self.verbose)
                    await runner.initialize_socket()
                    self.servers[server_id] = runner
                    if self.verbose:
                        print(f"     {Color.DIM}[server {server_id}] listening on 127.0.0.1:{runner.port}{Color.RESET}")
                    if start_imm:
                        runner.start()
                else:
                    runner = self.servers.get(server_id)
                    if not runner:
                        raise KeyError(f"Unknown server {server_id}")
                    if "-start" in opts:
                        runner.start()
                    if "-break" in opts:
                        runner.stop()
                        if runner.srv is not None:
                            await runner.srv.wait_closed()
                    if "-wait" in opts:
                        await runner.wait()

            elif cmd == "haproxy":
                haproxy_id = args[0]
                opts = args[1:]
                if "-cli" in opts:
                    await self._execute_haproxy_cli(haproxy_id, block or "")
                elif "-mcli" in opts:
                    await self._execute_haproxy_cli(haproxy_id, block or "", master=True)
                elif block is not None:
                    conf_type = "-conf"
                    start_imm = False
                    expect_exit = None
                    master_args: List[str] = []
                    idx = 0
                    while idx < len(opts):
                        if opts[idx] in ("-W", "-Ws"):
                            master_args.append(opts[idx])
                        elif opts[idx] == "-S":
                            master_args += ["-S", os.path.join(self.tmpdir, f"{haproxy_id}.master.sock")]
                        elif opts[idx] == "-arg" and idx + 1 < len(opts):
                            # `-L <name>` says which peer the process is. The others (`-m`,
                            # `-dMno-merge,tag`) are boilerplate and are not passed on.
                            idx += 1
                            words = opts[idx].strip('"').split()
                            if words[:1] == ["-L"]:
                                master_args += words[:2]
                        elif opts[idx] in ("-conf", "-conf-OK", "-conf-BAD"):
                            conf_type = opts[idx]
                        elif opts[idx] == "-start":
                            start_imm = True
                        elif opts[idx] == "-expectexit" and idx + 1 < len(opts):
                            # `haproxy h1 -conf {...} -start -expectexit 1`: the proxy is
                            # expected to refuse its configuration (converter/bytes.vtc).
                            expect_exit = int(opts[idx + 1])
                            idx += 1
                        idx += 1

                    rewritten_cfg, alloc_ports = preprocess_haproxy_config(
                        block, self.macro_engine, haproxy_id
                    )
                    binary = self.binary_for(rewritten_cfg)

                    # vtest writes `<tmpdir>/<id>/cfg` with three lines of its own (a
                    # `global` with two `stats socket`s) ahead of the test's block, and
                    # `last_rule_file`/`last_rule_line` reg-tests assert both. Three comment
                    # lines keep every line number where vtest's are, for any binary.
                    os.makedirs(os.path.join(self.tmpdir, haproxy_id), exist_ok=True)
                    cfg_path = os.path.join(self.tmpdir, haproxy_id, "cfg")
                    # A reg-test that expects HAProxy's own name of Alcyon gets it by
                    # Alcyon's keyword for that (T702), in place of the third prelude line.
                    third = "# vtc_runner: vtest's third prelude line"
                    if self._expects_haproxy_name(binary):
                        third = "    tune.alcyon.reported-name HAProxy"
                        print(f"     [haproxy {haproxy_id}] note: the test expects 'Name: HAProxy': "
                              "added 'tune.alcyon.reported-name HAProxy'")
                    with open(cfg_path, "w") as f:
                        # A worker-level admin socket, as vtest has, for both binaries:
                        # `-S` is the master CLI, which refuses `show stat` and the rest
                        # (T138). Several `global` sections merge (T146), so a test that
                        # opens its config with its own `global` adds to this one.
                        f.write("global\n"
                                f"    stats socket {os.path.join(self.tmpdir, haproxy_id + '.sock')} level admin\n"
                                f"{third}\n")
                        f.write(rewritten_cfg)
                        if not rewritten_cfg.endswith("\n"):
                            f.write("\n")
                    self.temp_cfgs.append(cfg_path)
                    if self.verbose:
                        print(f"     {Color.DIM}[haproxy {haproxy_id}] config {cfg_path}:{Color.RESET}")
                        for _n, _l in enumerate(rewritten_cfg.splitlines(), 1):
                            print(f"       {Color.DIM}{_n:3d}| {_l}{Color.RESET}")

                    if conf_type == "-conf-OK":
                        res = self.run_cmd([binary, "-c", "-f", cfg_path], text=True)
                        if res.returncode != 0:
                            raise AssertionError(f"Config check failed (-conf-OK):\n{res.stderr}")
                        _note_assertion()
                    elif conf_type == "-conf-BAD":
                        res = self.run_cmd([binary, "-c", "-f", cfg_path], text=True)
                        if res.returncode == 0:
                            raise AssertionError(f"Config check unexpectedly succeeded (-conf-BAD) for {haproxy_id}")
                        want = (directive.expect_stderr or "").strip()
                        if want:
                            want_expanded = self.macro_engine.expand(want)
                            if want_expanded not in (res.stdout + res.stderr):
                                raise AssertionError(f"-conf-BAD diagnostic does not match {want!r}:\n{res.stderr}")
                        _note_assertion()
                    else:
                        # vtest binds the `fd@` sockets of a block when it reads it and writes
                        # the file when the process starts, so a block can name the address of
                        # one that comes later. Here the ports are reserved by now.
                        self.pending_starts[haproxy_id] = PendingStart(
                            binary, master_args, cfg_path, list(alloc_ports.values()), expect_exit)
                        if start_imm:
                            await self._start_proxy(haproxy_id)
                else:
                    if "-start" in opts:
                        await self._start_proxy(haproxy_id)
                    elif "-stop" in opts:
                        p = self.proxies.get(haproxy_id)
                        if p and p.poll() is None:
                            p.terminate()
                            try:
                                p.wait(timeout=1.0)
                            except subprocess.TimeoutExpired:
                                kill_group(p.pid)
                                raise
                    elif "-wait" in opts:
                        p = self.proxies.get(haproxy_id)
                        # vtest's `haproxy <id> -wait` stops the proxy (SIGTERM/SIGINT)
                        # if still running, then waits for it to exit. Poll asynchronously
                        # so the test timeout still fires if a process ignores the signal.
                        if p and p.poll() is None:
                            p.terminate()
                        while p and p.poll() is None:
                            await asyncio.sleep(0.02)

            elif cmd == "process":
                proc_id = args[0]
                opts = args[1:]
                if proc_id not in self.processes and opts and not opts[0].startswith("-"):
                    cmd_str = opts[0]
                    opts = opts[1:]
                    runner = ProcessRunner(proc_id, cmd_str, self.macro_engine, env=self.shell_env(), verbose=self.verbose)
                    self.processes[proc_id] = runner
                else:
                    runner = self.processes.get(proc_id)
                    if not runner:
                        raise KeyError(f"Unknown process {proc_id}")
                idx = 0
                while idx < len(opts):
                    opt = opts[idx]
                    if opt == "-start":
                        runner.start()
                    elif opt == "-expect-text" and idx + 3 < len(opts):
                        row = int(opts[idx + 1])
                        col = int(opts[idx + 2])
                        text = opts[idx + 3]
                        idx += 3
                        await runner.expect_text(row, col, text, timeout=self.timeout)
                    elif opt == "-wait":
                        exp_exit = None
                        if idx + 2 < len(opts) and opts[idx + 1] == "-expect-exit":
                            exp_exit = int(opts[idx + 2])
                            idx += 2
                        await runner.wait(expect_exit=exp_exit, timeout=self.timeout)
                    elif opt in ("-stop", "-kill", "-terminate"):
                        runner.stop()
                    idx += 1

            elif cmd == "client":
                client_id = args[0]
                opts = args[1:]
                if block is not None:
                    connect_target = ""
                    repeat = 1
                    run_imm = False
                    start_imm = False
                    proxy_spec: Optional[Tuple[int, str]] = None

                    idx = 0
                    while idx < len(opts):
                        if opts[idx] == "-connect" and idx + 1 < len(opts):
                            connect_target = opts[idx + 1]
                            idx += 1
                        elif opts[idx] == "-repeat" and idx + 1 < len(opts):
                            repeat = int(opts[idx + 1])
                            idx += 1
                        elif opts[idx] in ("-proxy1", "-proxy2") and idx + 1 < len(opts):
                            proxy_spec = (1 if opts[idx] == "-proxy1" else 2, opts[idx + 1])
                            idx += 1
                        elif opts[idx] == "-run":
                            run_imm = True
                        elif opts[idx] == "-start":
                            start_imm = True
                        idx += 1

                    actions = parse_inner_actions(block)
                    c_block = ClientBlock(
                        client_id=client_id,
                        opts_before=[],
                        actions=actions,
                        modifiers_after=[],
                        connect_target=connect_target,
                        repeat=repeat,
                        start_immediate=start_imm,
                        run_immediate=run_imm,
                        proxy_spec=proxy_spec,
                    )
                    runner = MockClientRunner(c_block, self.macro_engine, self.barriers, verbose=self.verbose)
                    self.clients[client_id] = runner
                    if self.verbose:
                        print(f"     {Color.DIM}[client {client_id}] configured connect={connect_target}{Color.RESET}")

                    if run_imm:
                        runner.start()
                        await runner.wait()
                    elif start_imm:
                        runner.start()
                        await asyncio.sleep(0.02)
                else:
                    runner = self.clients.get(client_id)
                    if not runner:
                        raise KeyError(f"Unknown client {client_id}")
                    if "-run" in opts:
                        runner.start()
                        await runner.wait()
                    elif "-start" in opts:
                        runner.start()
                        await asyncio.sleep(0.02)
                    elif "-wait" in opts:
                        await runner.wait()


# ---------------------------------------------------------------------------
# CLI & Test Suite Driver
# ---------------------------------------------------------------------------

def find_vtc_files(paths: List[str]) -> List[str]:
    """Find all .vtc files from given file or directory paths."""
    vtc_files = []
    for p in paths:
        if os.path.isfile(p) and p.endswith(".vtc"):
            vtc_files.append(os.path.abspath(p))
        elif os.path.isdir(p):
            found = glob.glob(os.path.join(p, "**", "*.vtc"), recursive=True)
            vtc_files.extend(sorted([os.path.abspath(f) for f in found]))
    return sorted(list(set(vtc_files)))


class TriageIndex:
    """Maps a .vtc path to its bucket in `data/regtests.json`.

    The suite contains 114 tests for features this project declined in `tradeoff.md` 4.2 --
    Lua, QUIC, filters, the cache, SPOE, FCGI. Counting those as failures measures a
    decision as debt: thirteen `cache-use` failures said nothing about Alcyon except that it
    does not have a cache, which was already written down.

    Out-of-scope tests are still **run**, not skipped. This project has already been bitten
    once by a status that meant "nobody asked", when 84 tests hid behind a skip and the
    board read better than the truth. Running them costs a second and buys two things: a
    declined feature that unexpectedly works is reported rather than hidden, and the
    failure text stays available for anyone who wants to look.
    """

    def __init__(self, triage_file: Optional[str] = None):
        self.by_suffix: Dict[str, str] = {}
        if triage_file is None:
            here = os.path.dirname(os.path.abspath(__file__))
            triage_file = os.path.join(here, "..", "data", "regtests.json")
        try:
            with open(triage_file, "r", encoding="utf-8") as f:
                rows = json.load(f)
        except Exception:
            return
        for row in rows:
            path = (row.get("path") or "").replace("\\", "/")
            bucket = row.get("triage_bucket") or "UNTRIAGED"
            if path:
                self.by_suffix[path] = bucket

    def bucket_for(self, vtc_path: str) -> str:
        norm = os.path.abspath(vtc_path).replace("\\", "/")
        for suffix, bucket in self.by_suffix.items():
            if norm.endswith("/" + suffix) or norm.endswith(suffix):
                return bucket
        return "UNTRIAGED"


async def run_suite(
    vtc_files: List[str],
    binary_path: str,
    timeout: float,
    verbose: bool,
    fail_fast: bool = False,
    triage: Optional["TriageIndex"] = None,
    quic_client_binary: Optional[str] = None,
    force_features: bool = False,
) -> List[TestResult]:
    results: List[TestResult] = []
    triage = triage or TriageIndex()

    for vtc_file in vtc_files:
        try:
            with open(vtc_file, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception as e:
            results.append(
                TestResult(
                    test_name=os.path.basename(vtc_file),
                    file_path=vtc_file,
                    status="FAIL",
                    elapsed_sec=0.0,
                    error_message=f"Failed to read file: {e}",
                )
            )
            continue

        parser = VtcParser(content, vtc_file)
        try:
            parser.parse()
        except Exception as e:
            results.append(
                TestResult(
                    test_name=os.path.basename(vtc_file),
                    file_path=vtc_file,
                    status="FAIL",
                    elapsed_sec=0.0,
                    error_message=f"Parse error: {e}",
                )
            )
            continue

        executor = VtcExecutor(
            parser=parser,
            target_binary=binary_path,
            timeout=timeout,
            verbose=verbose,
            quic_client_binary=quic_client_binary,
            force_features=force_features,
        )

        res = await executor.execute()
        classify(res, triage)
        results.append(res)

        rel_path = os.path.relpath(vtc_file, os.getcwd())
        if res.status == "OUT_OF_SCOPE":
            print(f" {Color.yellow('[SCOPE]')} {rel_path} - {res.test_name}")
            if verbose and res.error_message:
                print(f"        {Color.DIM}declined in tradeoff.md 4.2:{Color.RESET} "
                      f"{res.error_message.splitlines()[0]}")
        elif res.status == "PASS":
            status_badge = Color.green("[PASS]")
            print(f" {status_badge} {rel_path} ({res.elapsed_sec:.2f}s) - {res.test_name}")
        elif res.status == "SKIP":
            status_badge = Color.yellow("[SKIP]")
            print(f" {status_badge} {rel_path} - {res.test_name}")
            if verbose and res.error_message:
                print(f"        {Color.yellow('Reason:')} {res.error_message}")
        else:
            status_badge = Color.red("[FAIL]")
            print(f" {status_badge} {rel_path} ({res.elapsed_sec:.2f}s) - {res.test_name}")
            if res.error_message:
                for line in res.error_message.splitlines():
                    print(f"        {line}")

        if fail_fast and res.status == "FAIL":
            break

    return results


def classify(r: TestResult, triage: "TriageIndex") -> None:
    """Reclassify one result against the declared scope, in place.

    A failure in a declined area becomes `OUT_OF_SCOPE`: it is still recorded, with its
    error text, but it is not debt. A **pass** in a declined area keeps its `PASS` and is
    flagged, because a feature we decided not to build and which works anyway is either
    good news or a wrong triage entry, and both are worth surfacing.
    """
    r.triage = triage.bucket_for(r.file_path)
    if r.triage != "OUT_OF_SCOPE":
        return
    if r.status == "FAIL":
        r.status = "OUT_OF_SCOPE"
    elif r.status == "PASS":
        r.unexpected_pass = True


def print_summary(results: List[TestResult], total_elapsed: float) -> int:
    """Print clean summary report and return process exit code."""
    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    skipped = sum(1 for r in results if r.status == "SKIP")
    out_of_scope = sum(1 for r in results if r.status == "OUT_OF_SCOPE")
    unexpected = [r for r in results if r.unexpected_pass]
    total = len(results)
    # In scope *and actually run*: a skip is gated off by an `.if feature()` the build does
    # not satisfy, which is no more debt than a declined feature is. Counting either in the
    # denominator makes the board look worse than the position warrants.
    in_scope_run = total - out_of_scope - skipped

    print("\n" + Color.bold("=" * 72))
    print(Color.bold(" Alcyon VTC Regression Test Suite Execution Summary"))
    print(Color.bold("=" * 72))
    print(f" Total Tests:   {total}")
    print(f" {Color.green('Passed:')}        {passed}")
    print(f" {Color.red('Failed:')}        {failed}")
    print(f" {Color.yellow('Skipped:')}       {skipped}")
    print(f" Out of scope:  {out_of_scope}   (declined in tradeoff.md 4.2; run, not counted)")
    print(f" Duration:      {total_elapsed:.2f}s")
    if in_scope_run:
        print(f" In scope, run: {passed}/{in_scope_run} passing"
              f"  ({100.0 * passed / in_scope_run:.1f}%)")
    if unexpected:
        print(Color.bold(f"\n Passing although declared out of scope ({len(unexpected)}) --"
                         " good news, or a stale triage entry:"))
        for r in unexpected:
            print(f"   {r.file_path}")
    print(Color.bold("=" * 72))

    if failed > 0:
        print(Color.bold(Color.red("\nFailed Tests:")))
        for r in results:
            if r.status == "FAIL":
                rel = os.path.relpath(r.file_path, os.getcwd())
                print(f" - {Color.red(rel)}: {r.test_name}")
                if r.error_message:
                    for line in r.error_message.splitlines()[:10]:
                        print(f"     {line}")
        return 1

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Alcyon Standalone VTC Regression Test Runner")
    parser.add_argument("paths", nargs="+", help="Path(s) to .vtc file(s) or directories containing .vtc files")
    parser.add_argument(
        "--binary",
        default=os.path.join(os.environ.get("CARGO_TARGET_DIR") or "target", "debug", "alcyon"),
        help="Path to Alcyon proxy binary (default: $CARGO_TARGET_DIR/debug/alcyon, else target/debug/alcyon)",
    )
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-test timeout in seconds (default: 15s)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose execution trace")
    parser.add_argument("--fail-fast", action="store_true", help="Stop suite execution on first failed test")
    parser.add_argument("--json", help="Export test results to specified JSON file")
    parser.add_argument("--no-triage", action="store_true",
                        help="Report the raw PASS/FAIL of every test, without data/regtests.json's "
                             "OUT_OF_SCOPE reclassification (T528: the QUIC tests are triaged "
                             "out, which hides what they do)")

    parser.add_argument("--force-features", action="store_true",
                        help="Do not evaluate `feature cmd` conditions (T528: run the tests the "
                             "rustls build skips for `ssllib_name_startswith(OpenSSL)`)")

    args = parser.parse_args()

    vtc_files = find_vtc_files(args.paths)
    if not vtc_files:
        print(f"{Color.red('Error:')} No .vtc test files found in specified paths: {args.paths}")
        sys.exit(1)

    if not os.path.isfile(args.binary):
        print(f"{Color.red('Error:')} Target proxy binary not found: {args.binary}")
        print("Build it first using: cargo build --bin alcyon")
        sys.exit(1)

    print(f"{Color.bold('Running Alcyon VTC Runner')} on {len(vtc_files)} test file(s)...")
    print(f"Target Binary: {args.binary}\n")

    install_exit_handlers()
    suite_start = time.monotonic()
    results = asyncio.run(
        run_suite(
            vtc_files=vtc_files,
            binary_path=args.binary,
            timeout=args.timeout,
            verbose=args.verbose,
            fail_fast=args.fail_fast,
            force_features=args.force_features,
            triage=TriageIndex(os.devnull) if args.no_triage else None,
            quic_client_binary=os.environ.get("VTC_QUIC_CLIENT_BINARY", DEFAULT_QUIC_CLIENT_BINARY),
        )
    )
    total_elapsed = time.monotonic() - suite_start

    if args.json:
        out_data = {
            "total": len(results),
            "passed": sum(1 for r in results if r.status == "PASS"),
            "failed": sum(1 for r in results if r.status == "FAIL"),
            "skipped": sum(1 for r in results if r.status == "SKIP"),
            "out_of_scope": sum(1 for r in results if r.status == "OUT_OF_SCOPE"),
            "in_scope_run": sum(
                1 for r in results if r.status not in ("OUT_OF_SCOPE", "SKIP")
            ),
            "duration": total_elapsed,
            "results": [dataclasses.asdict(r) for r in results],
        }
        with open(args.json, "w") as jf:
            json.dump(out_data, jf, indent=2)
        print(f"\nJSON results written to {args.json}")

    exit_code = print_summary(results, total_elapsed)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
