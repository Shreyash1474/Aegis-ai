#!/usr/bin/env python3
"""AEGIS-AI authorized HTTP access-log connector."""

import argparse
import getpass
import json
import os
import re
import time

from pathlib import Path
from urllib.request import (
    Request,
    build_opener,
    HTTPRedirectHandler,
    ProxyHandler,
)
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit


BATCH_SIZE = 50
MAX_LINE_LENGTH = 8192
MAX_BODY_SIZE = 1024 * 1024
POLL_INTERVAL = 2


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        return None


OPENER = build_opener(
    ProxyHandler({}),
    NoRedirect(),
)


def validate_endpoint(endpoint):
    parsed = urlsplit(endpoint)

    if any(c.isspace() for c in endpoint):
        raise ValueError("Invalid endpoint")

    if parsed.username or parsed.password:
        raise ValueError("Credentials must not appear in URLs")

    if parsed.query or parsed.fragment:
        raise ValueError("Invalid endpoint")

    if parsed.path not in (
        "/ingest/connector",
        "/api/ingest/connector",
    ):
        raise ValueError("Invalid connector endpoint path")

    _ = parsed.port

    if parsed.scheme == "https" and parsed.hostname:
        return

    if (
        parsed.scheme == "http"
        and parsed.hostname in (
            "localhost", "127.0.0.1", "::1"
        )
    ):
        return

    raise ValueError(
        "HTTPS required except for local development"
    )


def encode_batch(lines):
    return json.dumps(
        {"lines": lines},
        ensure_ascii=False,
    ).encode("utf-8")


def deliver(endpoint, key, lines):
    delay = 2

    while lines:
        count = min(BATCH_SIZE, len(lines))

        while count:
            body = encode_batch(lines[:count])

            if len(body) <= MAX_BODY_SIZE:
                break

            count //= 2

        if not count:
            raise RuntimeError("Log record exceeds body limit")

        request = Request(
            endpoint,
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-Integration-Key": key,
            },
            method="POST",
        )

        try:
            with OPENER.open(request, timeout=20) as response:
                if response.status != 202:
                    raise RuntimeError(
                        "Unexpected server response"
                    )

                result = json.loads(response.read(65536))

            queued = result.get("queued")

            if type(queued) is not int or not 0 <= queued <= count:
                raise RuntimeError(
                    "Invalid server acknowledgement"
                )

            if queued:
                print(
                    f"Accepted {queued} log lines",
                    flush=True,
                )

                lines = lines[queued:]
                delay = 2

            if queued < count:
                time.sleep(delay)
                delay = min(delay * 2, 60)

        except HTTPError as error:
            if error.code in (401, 403):
                raise RuntimeError(
                    "Integration credential rejected. "
                    "Check source status or rotate the key."
                ) from None

            if error.code not in (
                408, 429, 500, 502, 503, 504
            ):
                raise RuntimeError(
                    f"Connector request rejected: HTTP {error.code}"
                ) from None

            retry = error.headers.get("Retry-After", "")

            wait = (
                min(int(retry), 300)
                if retry.isdigit()
                else delay
            )

            print(
                f"Server busy; retrying in {wait}s",
                flush=True,
            )

            time.sleep(max(wait, 1))
            delay = min(delay * 2, 60)

        except (URLError, TimeoutError, OSError):
            print(
                f"Connection unavailable; retrying in {delay}s",
                flush=True,
            )

            time.sleep(delay)
            delay = min(delay * 2, 60)


def monitor(path, endpoint, key, from_start, once):
    with path.open("rb") as log:
        if not from_start:
            log.seek(0, os.SEEK_END)

        print("AEGIS-AI connector started", flush=True)

        while True:
            batch = []

            for _ in range(BATCH_SIZE):
                position = log.tell()

                raw = log.readline(
                    MAX_LINE_LENGTH * 4 + 2
                )

                if not raw:
                    break

                if not raw.endswith(b"\n"):
                    if len(raw) >= MAX_LINE_LENGTH * 4 + 2:
                        raise RuntimeError(
                            "Oversized log record"
                        )

                    log.seek(position)
                    break

                line = raw.decode(
                    "utf-8", errors="replace"
                ).rstrip("\r\n")

                if 0 < len(line) <= MAX_LINE_LENGTH:
                    batch.append(line)

                elif line:
                    print(
                        "Skipped oversized log record",
                        flush=True,
                    )

            if batch:
                deliver(endpoint, key, batch)
                continue

            if once:
                return

            try:
                current = path.stat()

            except FileNotFoundError:
                time.sleep(POLL_INTERVAL)
                continue

            opened = os.fstat(log.fileno())

            if (
                current.st_ino != opened.st_ino
                or current.st_dev != opened.st_dev
            ):
                print(
                    "Log rotation detected; reopening",
                    flush=True,
                )

                return "reopen"

            if current.st_size < log.tell():
                log.seek(0)

            time.sleep(POLL_INTERVAL)


def main():
    parser = argparse.ArgumentParser(
        description="AEGIS-AI infrastructure connector"
    )

    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--log-file", required=True)
    parser.add_argument("--from-start", action="store_true")
    parser.add_argument("--once", action="store_true")

    args = parser.parse_args()

    validate_endpoint(args.endpoint)

    key = os.environ.get("AEGIS_INTEGRATION_KEY")

    if not key:
        key = getpass.getpass("Integration key: ")

    if not re.fullmatch(
        r"aegis_src_[A-Za-z0-9_-]{43}", key
    ):
        raise ValueError("Invalid integration key format")

    path = Path(args.log_file)
    from_start = args.from_start or args.once

    while True:
        result = monitor(
            path,
            args.endpoint,
            key,
            from_start,
            args.once,
        )

        if result != "reopen":
            break

        from_start = True


if __name__ == "__main__":
    try:
        main()

    except KeyboardInterrupt:
        print("\nAEGIS-AI connector stopped")

    except (ValueError, RuntimeError, OSError) as error:
        raise SystemExit(str(error)) from None
