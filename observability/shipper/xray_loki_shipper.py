#!/usr/bin/env python3
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.request


LOKI_URL = os.environ.get("LOKI_URL", "http://127.0.0.1:3100/loki/api/v1/push")
SERVER_NAME = os.environ.get("SERVER_NAME", "unknown")
BACKFILL_LINES = int(os.environ.get("BACKFILL_LINES", "300"))
BATCH_SIZE = int(os.environ.get("BATCH_SIZE", "50"))
FLUSH_SECONDS = float(os.environ.get("FLUSH_SECONDS", "1.5"))
JOURNAL_UNIT = os.environ.get("JOURNAL_UNIT", "xray")
LOG_FILE = os.environ.get("LOG_FILE", "")

EMAIL_RE = re.compile(r"email:\s*([^\s]+)")
ROUTE_RE = re.compile(r"\[([^\]]+)\]")
ACCEPTED_RE = re.compile(r"\baccepted\b")


def label_value(value):
    if not value:
        return "unknown"
    value = str(value).strip()
    return re.sub(r"[^A-Za-z0-9_.:-]", "_", value)[:80] or "unknown"


def classify(line):
    user = "unknown"
    m = EMAIL_RE.search(line)
    if m:
        user = m.group(1)
    action = "other"
    route = ""
    rm = ROUTE_RE.search(line)
    if rm:
        route = rm.group(1)
        lower = route.lower()
        if "block" in lower or "blocked" in lower:
            action = "block"
        elif "direct" in lower:
            action = "direct"
        elif "warp" in lower:
            action = "warp"
        elif "gopron" in lower:
            action = "gopron"
        elif "gonetflix" in lower:
            action = "gonetflix"
        else:
            action = "proxy"
    elif ACCEPTED_RE.search(line):
        action = "accepted"
    return {
        "job": "xray",
        "server": label_value(SERVER_NAME),
        "user": label_value(user),
        "action": label_value(action),
    }


def push(batch):
    streams = {}
    for ts, line in batch:
        labels = classify(line)
        key = tuple(sorted(labels.items()))
        streams.setdefault(key, {"stream": labels, "values": []})["values"].append([str(ts), line])
    data = json.dumps({"streams": list(streams.values())}).encode("utf-8")
    req = urllib.request.Request(LOKI_URL, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        if resp.status // 100 != 2:
            raise RuntimeError("unexpected loki status %s" % resp.status)


def follow_journal():
    cmd = ["journalctl", "-u", JOURNAL_UNIT, "-n", str(BACKFILL_LINES), "-f", "-o", "cat"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, bufsize=1)
    while True:
        line = proc.stdout.readline()
        if line:
            yield line.rstrip("\n")
        if proc.poll() is not None:
            raise SystemExit(proc.returncode)


def follow_file():
    while not os.path.exists(LOG_FILE):
        time.sleep(1)
    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()[-BACKFILL_LINES:]
        for line in lines:
            yield line.rstrip("\n")
        fh.seek(0, os.SEEK_END)
        while True:
            line = fh.readline()
            if line:
                yield line.rstrip("\n")
            else:
                time.sleep(0.5)


def main():
    source = follow_file() if LOG_FILE else follow_journal()
    batch = []
    last = time.time()
    for line in source:
        now = time.time()
        if line:
            batch.append((int(time.time() * 1_000_000_000), line))
        if batch and (len(batch) >= BATCH_SIZE or now - last >= FLUSH_SECONDS):
            try:
                push(batch)
                batch = []
                last = now
            except Exception as exc:
                print("push failed: %s" % exc, file=sys.stderr, flush=True)
                time.sleep(3)


if __name__ == "__main__":
    main()
