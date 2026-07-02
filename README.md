# Xray Audit Console

This repository contains the source extracted from the Xray audit console that listens on port `3331`.

## Layout

- `src/xray_audit_console.py` - the web console served by `ThreadingHTTPServer`.
- `src/xray_account_tool.py` - local account summary/create helper.
- `src/xray_policy_patch.py` - Xray policy/stats/access-log patch helper.
- `deploy/systemd/` - example systemd units for the console and observability services.
- `observability/` - Loki, Grafana provisioning, and log/stat shipper scripts.
- `config/device_map.example.json` - sample device-name mapping.

## Run Locally

```bash
python3 src/xray_audit_console.py
```

By default the console binds to `127.0.0.1:3331` and reads Loki from `http://127.0.0.1:3100`.

## Important Environment Variables

- `BIND_HOST` - host to bind, default `127.0.0.1`.
- `PORT` - HTTP port, default `3331`.
- `LOKI_URL` - Loki query endpoint base URL.
- `DEVICE_MAP_PATH` - device map JSON path.
- `ACCOUNT_TOOL_PATH` - path to `xray_account_tool.py`.
- `JP_SSH_KEY`, `JP_SSH_TARGET`, `KR_SSH_KEY`, `KR_SSH_TARGET` - optional remote account-management SSH settings.
- `UK_DOMAIN`, `JP_DOMAIN`, `KR_DOMAIN` - domains used when generating VLESS links.
- `XRAY_ADMIN_EMAIL`, `XRAY_ADMIN_UUID`, `XRAY_ADMIN_TROJAN_PASSWORD` - optional admin account values for `xray_policy_patch.py`.

Secrets, private SSH keys, live account audit logs, and production device maps are intentionally not included.

