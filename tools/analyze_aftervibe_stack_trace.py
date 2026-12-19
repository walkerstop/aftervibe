#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re


LINE = re.compile(
    r"^\s*(?P<task>.+)-(?P<tid>\d+)\s+\[\d+\].*?\s"
    r"(?P<timestamp>\d+\.\d+):\s+(?P<event>av_[a-z_]+):\s+(?P<body>.*)$"
)
FIELD = re.compile(r"(?P<name>[a-z_]+)=(?:0x(?P<hex>[0-9a-f]+)|(?P<dec>-?\d+))")

BINDER_THREAD_WRITE_FRAME = 0x150
REQUEST_TO_EFFECT = 0xB0


def parse(path: Path) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        match = LINE.match(raw)
        if not match:
            continue
        fields: dict[str, int] = {}
        for field in FIELD.finditer(match.group("body")):
            fields[field.group("name")] = int(
                field.group("hex") or field.group("dec"),
                16 if field.group("hex") else 10,
            )
        events.append(
            {
                "task": match.group("task").strip(),
                "tid": int(match.group("tid")),
                "timestamp": float(match.group("timestamp")),
                "event": match.group("event"),
                "fields": fields,
            }
        )
    return events


def hex64(value: int | None) -> str | None:
    return None if value is None else f"0x{value:016x}"


def summarize(events: list[dict[str, object]]) -> dict[str, object]:
    requests = [event for event in events if event["event"] == "av_req"]
    releases = [event for event in events if event["event"] == "av_release"]
    returns = [event for event in events if event["event"] == "av_submit_return"]
    rows: list[dict[str, object]] = []
    for request in requests:
        tid = int(request["tid"])
        stamp = float(request["timestamp"])
        request_fields = request["fields"]
        assert isinstance(request_fields, dict)
        req = int(request_fields["req"])
        following = [
            event
            for event in events
            if int(event["tid"]) == tid
            and float(event["timestamp"]) > stamp
            and event["event"] in {
                "av_submit_return",
                "av_binder_ioctl",
                "av_binder_write",
                "av_binder_read",
            }
        ]
        first_by_kind: dict[str, dict[str, object]] = {}
        for event in following:
            first_by_kind.setdefault(str(event["event"]), event)
        binder_write = first_by_kind.get("av_binder_write")
        row: dict[str, object] = {
            "tid": tid,
            "task": request["task"],
            "timestamp": stamp,
            "request": hex64(req),
            "uinput_sp": hex64(int(request_fields["sp"])),
        }
        if binder_write is not None:
            binder_fields = binder_write["fields"]
            assert isinstance(binder_fields, dict)
            entry_sp = int(binder_fields["sp"])
            local_sp = entry_sp - BINDER_THREAD_WRITE_FRAME
            effect = req + REQUEST_TO_EFFECT
            row.update(
                {
                    "next_binder_write_timestamp": binder_write["timestamp"],
                    "next_binder_write_entry_sp": hex64(entry_sp),
                    "next_binder_write_local_sp": hex64(local_sp),
                    "request_from_entry_sp": req - entry_sp,
                    "request_from_local_sp": req - local_sp,
                    "stale_effect_pointer": hex64(effect),
                    "effect_from_local_sp": effect - local_sp,
                }
            )
        rows.append(row)
    by_tid: dict[str, dict[str, object]] = {}
    for row in rows:
        key = str(row["tid"])
        entry = by_tid.setdefault(key, {"count": 0, "requests": []})
        entry["count"] = int(entry["count"]) + 1
        request_list = entry["requests"]
        assert isinstance(request_list, list)
        if row["request"] not in request_list:
            request_list.append(row["request"])
    return {
        "status": "PASS_PARSED_AFTERVIBE_STACK_TRACE",
        "request_events": len(requests),
        "release_events": len(releases),
        "submit_return_events": len(returns),
        "by_tid": by_tid,
        "requests": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("trace", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = summarize(parse(args.trace))
    encoded = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    else:
        print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
