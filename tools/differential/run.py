#!/usr/bin/env python3
"""Differential test against ASP.NET Core (#5). Loopback only.

Sends each edge case directly to an ASP.NET Core minimal API that mirrors
examples/openapi.yaml, and through Firewizz (enforce mode) to the same
backend. Whenever Firewizz forwards a request, the backend must accept it,
receive the exact request target, and bind the values a strict reading of
the raw request gives (the reading Firewizz validates). Anything else is a
divergence and fails the run. Cases Firewizz rejects but the backend would
accept are expected (Firewizz is stricter) and only reported.

Usage: run.py FIREWIZZ_PORT BACKEND_PORT [--markdown]
"""
import json
import re
import socket
import sys

FW_PORT, BE_PORT = int(sys.argv[1]), int(sys.argv[2])
MARKDOWN = "--markdown" in sys.argv[3:]


def exchange(port, raw):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        # No half-close: Hyper and Kestrel both abort a request whose client
        # half-closes. Each request asks for Connection: close instead.
        sock.sendall(raw)
        data = b""
        while chunk := sock.recv(65536):
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    parts = head.split(b"\r\n", 1)[0].split()
    status = int(parts[1]) if len(parts) > 1 else 0
    if b"transfer-encoding: chunked" in head.lower():
        body = dechunk(body)
    try:
        echo = json.loads(body)
    except ValueError:
        echo = None
    if not (isinstance(echo, dict) and echo.get("backend") is True):
        echo = None
    return status, echo


def dechunk(body):
    out = b""
    while body:
        size, _, rest = body.partition(b"\r\n")
        length = int(size.split(b";")[0], 16)
        if length == 0:
            break
        out += rest[:length]
        body = rest[length + 2 :]
    return out


def get(target, headers=(("X-Tenant", "alpha"),)):
    lines = [f"GET {target} HTTP/1.1", "Host: app.example", "Connection: close"]
    lines += [f"{name}: {value}" for name, value in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def post(body, content_type="application/json"):
    if isinstance(body, str):
        body = body.encode("utf-8")
    head = (
        "POST /api/items HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n"
        f"Content-Type: {content_type}\r\nContent-Length: {len(body)}\r\n\r\n"
    )
    return head.encode("latin-1") + body


# Strict reading of the raw request, the way Firewizz's documented profile
# reads it: no decoding, no case folding, canonical numbers, no duplicates.
def strict_get(raw):
    head = raw.decode("latin-1").split("\r\n")
    target = head[0].split(" ")[1]
    path, _, query = target.partition("?")
    match = re.fullmatch(r"/api/items/([1-9][0-9]*)", path)
    if not match:
        return None
    meaning = {"id": int(match.group(1)), "verbose": None}
    if query:
        if query not in ("verbose=true", "verbose=false"):
            return None
        meaning["verbose"] = query == "verbose=true"
    tenants = [line.split(":", 1)[1].strip(" \t") for line in head[1:] if line.lower().startswith("x-tenant:")]
    if len(tenants) != 1:
        return None
    meaning["tenant"] = tenants[0]
    return meaning


def strict_post(raw):
    body = raw.split(b"\r\n\r\n", 1)[1]

    def pairs(items):
        keys = [key for key, _ in items]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key")
        return dict(items)

    def constant(name):
        raise ValueError(name)

    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except ValueError:
        return None
    if not isinstance(value, dict):
        return None
    return {"name": value.get("name"), "quantity": value.get("quantity"), "tags": value.get("tags")}


CASES = [
    # (label, raw request, strict reading)
    ("baseline GET", get("/api/items/7?verbose=true"), strict_get),
    ("no query", get("/api/items/7"), strict_get),
    ("leading zero id", get("/api/items/007"), strict_get),
    ("signed id", get("/api/items/+7"), strict_get),
    ("percent-encoded id", get("/api/items/%37"), strict_get),
    ("encoded space after id", get("/api/items/7%20"), strict_get),
    ("fractional id", get("/api/items/7.0"), strict_get),
    ("id above maximum", get("/api/items/10000"), strict_get),
    ("id beyond int32", get("/api/items/2147483648"), strict_get),
    ("trailing slash", get("/api/items/7/"), strict_get),
    ("double slash", get("/api//items/7"), strict_get),
    ("dot segment", get("/api/items/../items/7"), strict_get),
    ("encoded dot segment", get("/api/items/%2e%2e/items/7"), strict_get),
    ("encoded slash", get("/api/items/7%2f8"), strict_get),
    ("matrix parameter", get("/api/items/7;x=1"), strict_get),
    ("upper-case route", get("/API/ITEMS/7"), strict_get),
    ("boolean True", get("/api/items/7?verbose=True"), strict_get),
    ("boolean 1", get("/api/items/7?verbose=1"), strict_get),
    ("upper-case query key", get("/api/items/7?Verbose=true"), strict_get),
    ("repeated query key", get("/api/items/7?verbose=true&verbose=false"), strict_get),
    ("percent-encoded value", get("/api/items/7?verbose=%74rue"), strict_get),
    ("percent-encoded key", get("/api/items/7?%76erbose=true"), strict_get),
    ("unknown query key", get("/api/items/7?verbose=true&extra=1"), strict_get),
    ("empty query value", get("/api/items/7?verbose="), strict_get),
    ("query key without value", get("/api/items/7?verbose"), strict_get),
    ("semicolon in query", get("/api/items/7?verbose=true;x=1"), strict_get),
    ("plus in value", get("/api/items/7?verbose=true+"), strict_get),
    ("repeated header", get("/api/items/7", (("X-Tenant", "alpha"), ("X-Tenant", "beta"))), strict_get),
    ("lower-case header name", get("/api/items/7", (("x-tenant", "alpha"),)), strict_get),
    ("header with comma", get("/api/items/7", (("X-Tenant", "alpha,beta"),)), strict_get),
    ("empty header", get("/api/items/7", (("X-Tenant", ""),)), strict_get),
    ("underscore header", get("/api/items/7", (("X_Tenant", "alpha"),)), strict_get),
    ("baseline POST", post('{"name":"a","quantity":1,"tags":["x"]}'), strict_post),
    ("duplicate key", post('{"name":"a","name":"b","quantity":1}'), strict_post),
    ("case-variant key", post('{"Name":"a","quantity":1}'), strict_post),
    ("key and case variant", post('{"name":"a","Name":"b","quantity":1}'), strict_post),
    ("escaped key", post('{"n\\u0061me":"a","quantity":1}'), strict_post),
    ("number as string", post('{"name":"a","quantity":"5"}'), strict_post),
    ("fractional zero", post('{"name":"a","quantity":1.0}'), strict_post),
    ("exponent", post('{"name":"a","quantity":1e1}'), strict_post),
    ("fraction", post('{"name":"a","quantity":1.5}'), strict_post),
    ("double rounding to bound", post('{"name":"a","quantity":100.00000000000000001}'), strict_post),
    ("negative zero", post('{"name":"a","quantity":-0}'), strict_post),
    ("huge exponent", post('{"name":"a","quantity":1e400}'), strict_post),
    ("NaN", post('{"name":"a","quantity":NaN}'), strict_post),
    ("null tags", post('{"name":"a","quantity":1,"tags":null}'), strict_post),
    ("trailing comma", post('{"name":"a","quantity":1,}'), strict_post),
    ("comment", post('{"name":"a",/* x */"quantity":1}'), strict_post),
    ("trailing data", post('{"name":"a","quantity":1} x'), strict_post),
    ("two documents", post('{"name":"a","quantity":1}{"name":"b","quantity":2}'), strict_post),
    ("byte order mark", post(b'\xef\xbb\xbf{"name":"a","quantity":1}'), strict_post),
    ("lone surrogate", post('{"name":"\\ud800","quantity":1}'), strict_post),
    ("NUL escape", post('{"name":"a\\u0000","quantity":1}'), strict_post),
    ("invalid UTF-8", post(b'{"name":"\xff","quantity":1}'), strict_post),
    ("UTF-16 body", post('{"name":"a","quantity":1}'.encode("utf-16"), "application/json; charset=utf-16"), strict_post),
    ("text/json", post('{"name":"a","quantity":1}', "text/json"), strict_post),
    ("upper-case media type", post('{"name":"a","quantity":1}', "Application/JSON"), strict_post),
]


def target_of(raw):
    return raw.split(b" ", 2)[1].decode("latin-1")


def matches(meaning, echo):
    return all(echo.get(key) == value for key, value in meaning.items())


rows, divergences = [], 0
for label, raw, strict in CASES:
    direct_status, direct_echo = exchange(BE_PORT, raw)
    proxied_status, proxied_echo = exchange(FW_PORT, raw)
    meaning = strict(raw)
    if proxied_echo is None:
        verdict = "Firewizz rejects"
        if direct_echo is not None:
            verdict += "; backend would accept"
    elif not 200 <= proxied_status < 300:
        verdict = "DIVERGENT: forwarded, backend rejects"
        divergences += 1
    elif proxied_echo.get("target") != target_of(raw):
        verdict = "DIVERGENT: target changed"
        divergences += 1
    elif meaning is None or not matches(meaning, proxied_echo):
        verdict = f"DIVERGENT: backend bound {proxied_echo}"
        divergences += 1
    else:
        verdict = "consistent"
    rows.append((label, direct_status, proxied_status, verdict))

if MARKDOWN:
    print("| case | backend direct | through Firewizz | result |")
    print("|---|---:|---:|---|")
    for row in rows:
        print("| " + " | ".join(str(cell) for cell in row) + " |")
else:
    for row in rows:
        print("%-28s direct=%s proxied=%s %s" % row)
print(f"\n{len(rows)} cases, {divergences} divergent", file=sys.stderr)
sys.exit(1 if divergences else 0)
