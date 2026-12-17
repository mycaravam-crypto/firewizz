#!/usr/bin/env python3
"""Slow-client phase of the benchmark (#5): N concurrent connections each send
the same valid maximum-size JSON body in small pieces spread over SECONDS, staying
inside the body read timeout. Prints a JSON object with status counts.

Usage: slow_clients.py PORT PATH CLIENTS BODY_FILE SECONDS
"""
import asyncio
import json
import sys
from collections import Counter


async def client(port, path, body, seconds, pieces):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    head = (
        f"PUT {path} HTTP/1.1\r\nHost: bench.test\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    ).encode()
    writer.write(head)
    step = -(-len(body) // pieces)
    for start in range(0, len(body), step):
        writer.write(body[start : start + step])
        await writer.drain()
        await asyncio.sleep(seconds / pieces)
    response = await asyncio.wait_for(reader.read(), timeout=30)
    writer.close()
    line = response.split(b"\r\n", 1)[0].split()
    return line[1].decode() if len(line) > 1 else "closed"


async def main():
    port, path = int(sys.argv[1]), sys.argv[2]
    clients, seconds = int(sys.argv[3]), float(sys.argv[5])
    with open(sys.argv[4], "rb") as file:
        body = file.read()
    results = await asyncio.gather(
        *(client(port, path, body, seconds, 40) for _ in range(clients)),
        return_exceptions=True,
    )
    counts = Counter(r if isinstance(r, str) else type(r).__name__ for r in results)
    print(json.dumps(dict(counts)))


asyncio.run(main())
