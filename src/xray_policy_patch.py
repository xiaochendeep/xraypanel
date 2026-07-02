#!/usr/bin/env python3
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


CONFIG_PATH = Path(os.environ.get("XRAY_CONFIG", "/usr/local/etc/xray/config.json"))
SERVICE_NAME = os.environ.get("XRAY_SERVICE", "xray.service")
XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
XRAY_CWD = os.environ.get("XRAY_CWD")
SERVER_NAME = os.environ.get("SERVER_NAME", "unknown")
ACCESS_LOG = os.environ.get("XRAY_ACCESS_LOG", "")

DEFAULT_EMAIL = os.environ.get("XRAY_DEFAULT_RESTRICTED_EMAIL", "default-restricted")
ADMIN_EMAIL = os.environ.get("XRAY_ADMIN_EMAIL", "")
ADMIN_UUID = os.environ.get("XRAY_ADMIN_UUID", "")
ADMIN_TROJAN_PASSWORD = os.environ.get("XRAY_ADMIN_TROJAN_PASSWORD", "")

ALLOW_DOMAINS = [
    "geosite:google",
    "geosite:youtube",
    "geosite:github",
    "geosite:openai",
    "domain:google.com",
    "domain:googleapis.com",
    "domain:gstatic.com",
    "domain:googleusercontent.com",
    "domain:ggpht.com",
    "domain:youtube.com",
    "domain:youtu.be",
    "domain:ytimg.com",
    "domain:googlevideo.com",
    "domain:youtube-nocookie.com",
    "domain:youtubei.googleapis.com",
    "domain:github.com",
    "domain:githubusercontent.com",
    "domain:githubassets.com",
    "domain:github.io",
    "domain:githubapp.com",
    "domain:chatgpt.com",
    "domain:openai.com",
    "domain:oaistatic.com",
    "domain:oaiusercontent.com",
]

PRIVATE_IPS = [
    "geoip:private",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
]


def load_config():
    with CONFIG_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def blackhole_tag(config):
    for outbound in config.get("outbounds", []):
        if outbound.get("protocol") == "blackhole" and outbound.get("tag"):
            return outbound["tag"]
    config.setdefault("outbounds", []).insert(0, {"tag": "block", "protocol": "blackhole", "settings": {}})
    return "block"


def direct_tag(config):
    for outbound in config.get("outbounds", []):
        if outbound.get("tag") == "direct":
            return "direct"
    for outbound in config.get("outbounds", []):
        if outbound.get("protocol") == "freedom" and outbound.get("tag"):
            return outbound["tag"]
    config.setdefault("outbounds", []).append({"tag": "direct", "protocol": "freedom", "settings": {}})
    return "direct"


def restricted_users(config):
    users = {DEFAULT_EMAIL}
    for rule in config.get("routing", {}).get("rules", []):
        rule_users = rule.get("user") or []
        if DEFAULT_EMAIL in rule_users:
            users.update(rule_users)
    return sorted(users)


def ensure_stats(config):
    config["stats"] = config.get("stats") or {}
    api = config.setdefault("api", {})
    api["tag"] = "api"
    services = set(api.get("services") or [])
    services.add("StatsService")
    api["services"] = sorted(services)

    policy = config.setdefault("policy", {})
    levels = policy.setdefault("levels", {})
    level0 = levels.setdefault("0", {})
    level0["statsUserUplink"] = True
    level0["statsUserDownlink"] = True
    system = policy.setdefault("system", {})
    system["statsInboundUplink"] = True
    system["statsInboundDownlink"] = True
    system["statsOutboundUplink"] = True
    system["statsOutboundDownlink"] = True

    inbounds = config.setdefault("inbounds", [])
    if not any(ib.get("tag") == "api" for ib in inbounds):
        inbounds.insert(
            0,
            {
                "tag": "api",
                "listen": "127.0.0.1",
                "port": 62789,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            },
        )
    routing = config.setdefault("routing", {})
    rules = routing.setdefault("rules", [])
    if not any("api" in (r.get("inboundTag") or []) and r.get("outboundTag") == "api" for r in rules):
        rules.insert(0, {"type": "field", "inboundTag": ["api"], "outboundTag": "api"})


def client_emails(config):
    emails = set()
    for inbound in config.get("inbounds", []):
        for client in inbound.get("settings", {}).get("clients", []) or []:
            email = client.get("email")
            if email:
                emails.add(email)
    return emails


def add_admin_clients(config):
    emails = client_emails(config)
    touched = []
    for inbound in config.get("inbounds", []):
        protocol = inbound.get("protocol")
        if protocol not in {"vless", "vmess", "trojan"}:
            continue
        clients = inbound.setdefault("settings", {}).setdefault("clients", [])
        if not clients:
            continue
        if len(clients) == 1 and not clients[0].get("email") and DEFAULT_EMAIL not in emails:
            clients[0]["email"] = DEFAULT_EMAIL
            clients[0].setdefault("level", 0)
            emails.add(DEFAULT_EMAIL)
            touched.append(f"default-email:{protocol}:{inbound.get('port')}")
        if not ADMIN_EMAIL or ADMIN_EMAIL in {c.get("email") for c in clients}:
            continue
        if protocol == "trojan" and not ADMIN_TROJAN_PASSWORD:
            continue
        if protocol != "trojan" and not ADMIN_UUID:
            continue
        if ADMIN_EMAIL not in {c.get("email") for c in clients}:
            template = {k: v for k, v in clients[0].items() if k not in {"email", "id", "password"}}
            template["email"] = ADMIN_EMAIL
            template.setdefault("level", 0)
            if protocol == "trojan":
                template["password"] = ADMIN_TROJAN_PASSWORD
            else:
                template["id"] = ADMIN_UUID
            clients.append(template)
            touched.append(f"admin:{protocol}:{inbound.get('port')}")
    return touched


def rule_has_default_user(rule):
    return DEFAULT_EMAIL in (rule.get("user") or [])


def is_api_rule(rule):
    return "api" in (rule.get("inboundTag") or [])


def ensure_restricted_policy(config):
    restricted = restricted_users(config)
    btag = blackhole_tag(config)
    dtag = direct_tag(config)
    routing = config.setdefault("routing", {})
    old_rules = routing.setdefault("rules", [])

    kept = []
    for rule in old_rules:
        if is_api_rule(rule):
            kept.append(rule)
            continue
        if rule_has_default_user(rule):
            continue
        if rule.get("outboundTag") == btag and not rule.get("user"):
            rule = dict(rule)
            rule["user"] = restricted
        kept.append(rule)

    managed = [
        {"type": "field", "user": restricted, "ip": PRIVATE_IPS, "outboundTag": btag},
        {"type": "field", "user": restricted, "domain": ALLOW_DOMAINS, "outboundTag": dtag},
        {"type": "field", "user": restricted, "domain": ["geosite:category-porn"], "outboundTag": btag},
        {"type": "field", "user": restricted, "outboundTag": btag},
    ]
    api_rules = [r for r in kept if is_api_rule(r)]
    rest_rules = [r for r in kept if not is_api_rule(r)]
    routing["rules"] = api_rules + managed + rest_rules
    return restricted


def ensure_access_log(config):
    if not ACCESS_LOG:
        return
    log = config.setdefault("log", {})
    log.setdefault("loglevel", "warning")
    log["access"] = ACCESS_LOG


def test_config():
    cmd = [XRAY_BIN, "run", "-test", "-config", str(CONFIG_PATH)]
    proc = subprocess.run(
        cmd,
        cwd=XRAY_CWD or None,
        universal_newlines=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=25,
    )
    if proc.returncode != 0:
        print(proc.stdout[-3000:])
        raise SystemExit(proc.returncode)


def restart_service():
    subprocess.run(["systemctl", "restart", SERVICE_NAME], check=True, timeout=30)
    active = subprocess.check_output(["systemctl", "is-active", SERVICE_NAME], universal_newlines=True, timeout=10).strip()
    if active != "active":
        raise RuntimeError(f"{SERVICE_NAME} is {active}")


def main():
    config = load_config()
    touched = add_admin_clients(config)
    ensure_stats(config)
    ensure_access_log(config)
    restricted = ensure_restricted_policy(config)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = CONFIG_PATH.with_name(f"{CONFIG_PATH.name}.bak-policy-{stamp}")
    shutil.copy2(CONFIG_PATH, backup)
    with CONFIG_PATH.open("w", encoding="utf-8") as fh:
        json.dump(config, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    try:
        test_config()
        restart_service()
    except Exception:
        shutil.copy2(backup, CONFIG_PATH)
        try:
            restart_service()
        except Exception:
            pass
        raise
    print(
        json.dumps(
            {
                "ok": True,
                "server": SERVER_NAME,
                "backup": str(backup),
                "restricted_users": restricted,
                "client_changes": touched,
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()

