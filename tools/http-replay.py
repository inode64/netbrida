#!/usr/bin/env python3
"""Convert reviewed HTTP JSON fixtures to a native mitmproxy server replay file.

Input deliberately carries only method, path, status, content_type and body, with
no recorded connection metadata, URLs, credentials or session headers. Bodies and
paths must still be sanitized and reviewed before entering the public repository.
"""

import json
from pathlib import Path
import sys

from mitmproxy import connection, http, io


def main():
    records = json.loads(Path(sys.argv[1]).read_text())
    with open(sys.argv[2], "xb") as output:
        writer = io.FlowWriter(output)
        for record in records:
            if set(record) != {"method", "path", "status", "content_type", "body"}:
                raise ValueError("unexpected HTTP fixture fields")
            path = record["path"]
            if not path.startswith("/") or path.startswith("//"):
                raise ValueError("fixture path must be relative to the device")
            flow = http.HTTPFlow(
                connection.Client(peername=("127.0.0.1", 12345), sockname=("127.0.0.1", 8080)),
                connection.Server(address=("fixture.invalid", 80)),
            )
            flow.request = http.Request.make(record["method"], "http://fixture.invalid" + path)
            flow.response = http.Response.make(record["status"], record["body"].encode(),
                                                {"content-type": record["content_type"]})
            writer.add(flow)


if __name__ == "__main__":
    main()
