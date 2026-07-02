#!/usr/bin/env python3
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


CONFIG_PATH = Path(os.environ.get("XRAY_CONFIG", "/usr/local/etc/xray/config.json"))
XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
XRAY_CWD = os.environ.get("XRAY_CWD")
SERVICE_NAME = os.environ.get("XRAY_SERVICE", "xray.service")
RESTRICTED_SEED = "default-restricted"
EMAIL_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,80}$")


def fail(message, code=1):
    print(json.dumps({"ok": False, "error": message}, ensure_ascii=False))
    raise SystemExit(code)


def load_config():
    with CONFIG_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def save_config(config):
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False, suffix=".json") as fh:
        json.dump(config, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
        tmp_path = Path(fh.name)
    try:
        check = subprocess.run(
            [XRAY_BIN, "run", "-test", "-config", str(tmp_path)],
            cwd=XRAY_CWD or None,
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=20,
        )
        if check.returncode != 0:
            fail("xray config test failed: " + check.stdout[-1200:])
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup = CONFIG_PATH.with_name(f"config.json.bak-account-{stamp}")
        shutil.copy2(CONFIG_PATH, backup)
        shutil.move(str(tmp_path), CONFIG_PATH)
        restart = subprocess.run(
            ["systemctl", "restart", SERVICE_NAME],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=20,
        )
        if restart.returncode != 0:
            shutil.copy2(backup, CONFIG_PATH)
            subprocess.run(["systemctl", "restart", SERVICE_NAME], timeout=20)
            fail("xray restart failed, rolled back: " + restart.stdout[-1200:])
        active = subprocess.run(
            ["systemctl", "is-active", SERVICE_NAME],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=10,
        )
        if active.stdout.strip() != "active":
            shutil.copy2(backup, CONFIG_PATH)
            subprocess.run(["systemctl", "restart", SERVICE_NAME], timeout=20)
            fail("xray is not active after restart, rolled back")
        return str(backup)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass


def validate_email(email):
    email = (email or "").strip()
    if not EMAIL_RE.match(email):
        fail("invalid account name: use A-Z a-z 0-9 _ . @ : -, max length 80")
    if email in {"unknown", RESTRICTED_SEED}:
        fail("reserved account name")
    return email


def validate_uuid(value):
    try:
        return str(uuid.UUID(str(value)))
    except Exception:
        fail("invalid UUID")


def restricted_users(config):
    users = set()
    for rule in config.get("routing", {}).get("rules", []):
        rule_users = rule.get("user") or []
        if RESTRICTED_SEED in rule_users:
            users.update(rule_users)
    return users


def client_emails(config):
    emails = set()
    for inbound in config.get("inbounds", []):
        for client in inbound.get("settings", {}).get("clients", []):
            email = client.get("email")
            if email:
                emails.add(email)
    return emails


def summarize():
    config = load_config()
    restricted = restricted_users(config)
    accounts = {}
    for inbound in config.get("inbounds", []):
        protocol = inbound.get("protocol", "unknown")
        for client in inbound.get("settings", {}).get("clients", []):
            email = client.get("email") or "unknown"
            row = accounts.setdefault(
                email,
                {
                    "email": email,
                    "group": "restricted" if email in restricted else "unrestricted",
                    "protocols": set(),
                    "inbounds": 0,
                },
            )
            row["protocols"].add(protocol)
            row["inbounds"] += 1
    rows = []
    for row in accounts.values():
        row["protocols"] = sorted(row["protocols"])
        rows.append(row)
    rows.sort(key=lambda r: (r["group"] != "restricted", r["email"]))
    return {"ok": True, "accounts": rows}


def make_client(template, protocol, email, user_uuid, trojan_password):
    client = {k: v for k, v in template.items() if k not in {"email", "id", "password"}}
    client["email"] = email
    if protocol == "trojan":
        client["password"] = trojan_password
    else:
        client["id"] = user_uuid
    return client


def create_account(payload):
    email = validate_email(payload.get("email"))
    group = payload.get("group")
    if group not in {"restricted", "unrestricted"}:
        fail("group must be restricted or unrestricted")
    user_uuid = validate_uuid(payload.get("uuid") or str(uuid.uuid4()))
    trojan_password = str(payload.get("trojan_password") or str(uuid.uuid4())).strip()
    if not EMAIL_RE.match(trojan_password):
        fail("invalid Trojan password: use A-Z a-z 0-9 _ . @ : -, max length 80")

    config = load_config()
    if email in client_emails(config):
        fail(f"account {email} already exists")

    added = []
    for inbound in config.get("inbounds", []):
        protocol = inbound.get("protocol")
        clients = inbound.setdefault("settings", {}).setdefault("clients", [])
        if protocol not in {"vless", "vmess", "trojan"} or not clients:
            continue
        clients.append(make_client(clients[0], protocol, email, user_uuid, trojan_password))
        added.append({"protocol": protocol, "port": inbound.get("port"), "listen": inbound.get("listen")})

    if not added:
        fail("no compatible inbound found")

    restricted_rule_count = 0
    if group == "restricted":
        for rule in config.get("routing", {}).get("rules", []):
            rule_users = rule.get("user")
            if isinstance(rule_users, list) and RESTRICTED_SEED in rule_users and email not in rule_users:
                rule_users.append(email)
                restricted_rule_count += 1

    backup = save_config(config)
    return {
        "ok": True,
        "email": email,
        "group": group,
        "uuid": user_uuid,
        "trojan_password": trojan_password,
        "clients_added": added,
        "restricted_rules_updated": restricted_rule_count,
        "backup": backup,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["summary", "create"])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        if args.command == "summary":
            result = summarize()
        else:
            payload = json.load(sys.stdin) if args.json else {}
            result = create_account(payload)
        print(json.dumps(result, ensure_ascii=False))
    except SystemExit:
        raise
    except Exception as exc:
        fail(str(exc))


if __name__ == "__main__":
    main()

