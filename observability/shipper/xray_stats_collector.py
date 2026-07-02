#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
import time
import urllib.request


SERVER_NAME = os.environ.get("SERVER_NAME", "unknown")
LOKI_URL = os.environ.get("LOKI_URL", "http://127.0.0.1:3100/loki/api/v1/push")
XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
XRAY_CWD = os.environ.get("XRAY_CWD", "")
API_SERVER = os.environ.get("XRAY_API_SERVER", "127.0.0.1:62789")
INTERVAL_SECONDS = float(os.environ.get("INTERVAL_SECONDS", "30"))
PATTERN = os.environ.get("STATS_PATTERN", "user>>>")

USER_STAT_RE = re.compile(r"^user>>>(?P<user>.+?)>>>traffic>>>(?P<direction>uplink|downlink)$")


def label_value(value):
    value = str(value or "unknown").strip()
    return re.sub(r"[^A-Za-z0-9_.:-]", "_", value)[:80] or "unknown"


def query_stats():
    proc = subprocess.run(
        [XRAY_BIN, "api", "statsquery", f"--server={API_SERVER}", "-pattern", PATTERN, "-reset"],
        cwd=XRAY_CWD or None,
        universal_newlines=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=8,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stdout[-1000:])
    return json.loads(proc.stdout or "{}").get("stat", [])


def push_stats(stats):
    now = str(int(time.time() * 1_000_000_000))
    streams = {}
    for stat in stats:
        name = stat.get("name", "")
        value = int(stat.get("value") or 0)
        if value <= 0:
            continue
        m = USER_STAT_RE.match(name)
        if not m:
            continue
        user = label_value(m.group("user"))
        direction = label_value(m.group("direction"))
        labels = {"job": "xray_stats", "server": label_value(SERVER_NAME), "user": user, "direction": direction}
        key = tuple(sorted(labels.items()))
        line = json.dumps(
            {"server": SERVER_NAME, "user": user, "direction": direction, "bytes": value},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        streams.setdefault(key, {"stream": labels, "values": []})["values"].append([now, line])
    if not streams:
        return 0
    data = json.dumps({"streams": list(streams.values())}).encode("utf-8")
    req = urllib.request.Request(LOKI_URL, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        if resp.status // 100 != 2:
            raise RuntimeError("unexpected loki status %s" % resp.status)
    return sum(len(v["values"]) for v in streams.values())


def main():
    while True:
        try:
            pushed = push_stats(query_stats())
            if pushed:
                print(f"pushed {pushed} stats", flush=True)
        except Exception as exc:
            print(f"stats collection failed: {exc}", file=sys.stderr, flush=True)
        time.sleep(INTERVAL_SECONDS)


if __name__ == "__main__":
    main()

