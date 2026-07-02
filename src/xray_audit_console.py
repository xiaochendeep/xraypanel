#!/usr/bin/env python3
import json
import os
import re
import shlex
import subprocess
import time
import urllib.parse
import urllib.error
import urllib.request
import uuid
from collections import Counter, defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


LOKI_URL = os.environ.get("LOKI_URL", "http://127.0.0.1:3100")
DEVICE_MAP_PATH = os.environ.get("DEVICE_MAP_PATH", "/opt/xray-audit-console/device_map.json")
MAX_LOGS = min(int(os.environ.get("MAX_LOGS", "5000")), 5000)
ACCOUNT_TOOL_PATH = os.environ.get("ACCOUNT_TOOL_PATH", "/opt/xray-audit-console/xray_account_tool.py")
JP_SSH_KEY = os.environ.get("JP_SSH_KEY", "")
JP_SSH_TARGET = os.environ.get("JP_SSH_TARGET", "")
KR_SSH_KEY = os.environ.get("KR_SSH_KEY", "")
KR_SSH_TARGET = os.environ.get("KR_SSH_TARGET", "")
ACCOUNT_AUDIT_PATH = os.environ.get("ACCOUNT_AUDIT_PATH", "/opt/xray-audit-console/account_audit.jsonl")
SERVER_DOMAINS = {
    "uk": os.environ.get("UK_DOMAIN", "uk.example.com"),
    "jp": os.environ.get("JP_DOMAIN", "jp.example.com"),
    "kr": os.environ.get("KR_DOMAIN", "kr.example.com"),
}

EVENT_RE = re.compile(
    r"(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<src_port>\d+)\s+accepted\s+"
    r"(?P<network>tcp|udp):(?P<target>\S+)"
)
EMAIL_RE = re.compile(r"email:\s*(?P<email>\S+)")
ROUTE_RE = re.compile(r"\[(?P<route>[^\]]+)\]")
TIME_RE = re.compile(r"^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})")


HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Xray Audit Console</title>
  <style>
    :root {
      --bg: #f6f7f8;
      --panel: #ffffff;
      --ink: #172026;
      --muted: #66717a;
      --line: #dfe5e8;
      --blue: #2457a7;
      --green: #16735b;
      --red: #b33535;
      --amber: #a86412;
      --teal: #1e6f78;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font: 14px/1.45 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    header {
      background: #ffffff;
      border-bottom: 1px solid var(--line);
      padding: 16px 22px 12px;
      position: sticky;
      top: 0;
      z-index: 2;
    }
    h1 {
      margin: 0 0 10px;
      font-size: 20px;
      font-weight: 680;
      letter-spacing: 0;
    }
    .toolbar {
      display: grid;
      grid-template-columns: repeat(5, minmax(130px, 1fr)) auto;
      gap: 10px;
      align-items: end;
    }
    label { color: var(--muted); font-size: 12px; display: grid; gap: 4px; }
    select, input, button {
      height: 34px;
      border: 1px solid var(--line);
      border-radius: 6px;
      background: white;
      color: var(--ink);
      padding: 0 10px;
      font: inherit;
    }
    button {
      background: var(--blue);
      border-color: var(--blue);
      color: #fff;
      cursor: pointer;
      min-width: 86px;
    }
    main { padding: 18px 22px 32px; }
    .notice {
      margin: 0 0 14px;
      padding: 10px 12px;
      border: 1px solid #e7d8a9;
      background: #fff8df;
      color: #58410f;
      border-radius: 6px;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(6, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 14px;
    }
    .metric {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 12px;
      min-height: 82px;
    }
    .metric .k { color: var(--muted); font-size: 12px; }
    .metric .v { font-size: 26px; font-weight: 720; margin-top: 6px; }
    .metric .s { color: var(--muted); font-size: 12px; margin-top: 2px; }
    .tabs {
      display: flex;
      gap: 6px;
      margin: 16px 0 12px;
      flex-wrap: wrap;
    }
    .tab {
      height: 34px;
      border: 1px solid var(--line);
      color: var(--ink);
      background: #fff;
      border-radius: 6px;
      min-width: 0;
    }
    .tab.active { background: #e8f0fe; border-color: #bfd0f3; color: var(--blue); }
    section {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      overflow: hidden;
    }
    .section-head {
      padding: 12px 14px;
      border-bottom: 1px solid var(--line);
      display: flex;
      justify-content: space-between;
      gap: 12px;
      align-items: center;
    }
    .section-head h2 { margin: 0; font-size: 15px; letter-spacing: 0; }
    .hint { color: var(--muted); font-size: 12px; }
    table {
      width: 100%;
      border-collapse: collapse;
    }
    th, td {
      padding: 9px 10px;
      border-bottom: 1px solid var(--line);
      text-align: left;
      vertical-align: top;
      white-space: nowrap;
    }
    th { color: var(--muted); font-size: 12px; font-weight: 650; background: #fbfcfd; }
    td.wrap { white-space: normal; word-break: break-word; }
    tr:last-child td { border-bottom: 0; }
    .bar {
      height: 7px;
      background: #edf1f3;
      border-radius: 999px;
      overflow: hidden;
      min-width: 100px;
    }
    .bar span { display: block; height: 100%; background: var(--teal); }
    .pill {
      display: inline-flex;
      align-items: center;
      height: 22px;
      padding: 0 7px;
      border-radius: 999px;
      background: #eef2f4;
      color: #34424b;
      font-size: 12px;
      margin: 0 4px 4px 0;
    }
    .pill.block { background: #fdeaea; color: var(--red); }
    .pill.direct { background: #e7f5ef; color: var(--green); }
    .pill.download { background: #fff1df; color: var(--amber); }
    .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }
    .hidden { display: none; }
    .status { color: var(--muted); min-height: 22px; margin-top: 10px; }
    .policy-form {
      display: grid;
      grid-template-columns: repeat(4, minmax(150px, 1fr)) auto;
      gap: 10px;
      padding: 14px;
      border-bottom: 1px solid var(--line);
      align-items: end;
    }
    .policy-form button { height: 34px; }
    .result {
      margin: 12px 14px;
      padding: 10px 12px;
      border-radius: 6px;
      border: 1px solid var(--line);
      background: #fbfcfd;
    }
    .result.ok { border-color: #c7e6d8; background: #f1fbf6; }
    .result.err { border-color: #f0caca; background: #fff3f3; color: var(--red); }
    textarea.account-links {
      width: 100%;
      min-height: 90px;
      resize: vertical;
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 8px;
      font: 12px/1.4 ui-monospace, SFMono-Regular, Consolas, monospace;
    }
    @media (max-width: 960px) {
      .toolbar { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .policy-form { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      th, td { white-space: normal; }
    }
  </style>
</head>
<body>
  <header>
    <h1>Xray Audit Console</h1>
    <div class="toolbar">
      <label>时间范围
        <select id="range">
          <option value="15m" selected>15 分钟</option>
          <option value="1h">1 小时</option>
          <option value="6h">6 小时</option>
          <option value="24h">24 小时</option>
          <option value="7d">7 天</option>
        </select>
      </label>
      <label>服务器
        <select id="server"><option value="all">全部</option></select>
      </label>
      <label>用户
        <select id="user"><option value="all">全部</option></select>
      </label>
      <label>动作
        <select id="action"><option value="all">全部</option></select>
      </label>
      <label>搜索目标 / IP
        <input id="search" placeholder="domain, IP, user" />
      </label>
      <button id="refresh">刷新</button>
    </div>
    <div class="status" id="status"></div>
  </header>
  <main>
    <p class="notice">HTTPS 下无法看到完整 URL、文件名或页面内容。本页面展示 Xray 能审计到的元数据：用户、来源 IP、目标域名/IP、出站动作、日志事件量，以及 Xray stats 汇总的用户上传/下载字节。</p>
    <div class="grid" id="metrics"></div>
    <div class="tabs">
      <button class="tab active" data-view="users">用户</button>
      <button class="tab" data-view="devices">设备 / 来源 IP</button>
      <button class="tab" data-view="targets">访问目标</button>
      <button class="tab" data-view="downloads">下载线索</button>
      <button class="tab" data-view="raw">原始日志</button>
      <button class="tab" data-view="policy">策略中心</button>
    </div>
    <section>
      <div class="section-head">
        <h2 id="section-title">用户</h2>
        <div class="hint" id="section-hint"></div>
      </div>
      <div id="table"></div>
    </section>
  </main>
  <script>
    const state = { data: null, view: "users", accounts: null, accountAudit: null, accountResult: null, accountsLoading: false };
    const titles = {
      users: ["用户", "按 Xray email 聚合，适合看默认用户与管理员账号差异"],
      devices: ["设备 / 来源 IP", "设备名来自映射；没有映射时使用用户和来源 IP"],
      targets: ["访问目标", "按目标域名/IP 聚合，包含 block/direct/proxy 等动作"],
      downloads: ["下载线索", "按域名模式和连接热度推断，不能代表真实文件名"],
      raw: ["原始日志", "最近匹配的 Xray 日志"],
      policy: ["策略中心", "一键创建 Xray 账号，并选择加入限制组或非限制组"]
    };

    function fmt(n) { return Number(n || 0).toLocaleString("zh-CN"); }
    function fmtBytes(n) {
      n = Number(n || 0);
      const units = ["B","KB","MB","GB","TB"];
      let i = 0;
      while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
      return `${n >= 10 || i === 0 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
    }
    function pct(n, d) { return d ? Math.round((n / d) * 100) : 0; }
    function pill(text, cls="") { return `<span class="pill ${cls}">${escapeHtml(text)}</span>`; }
    function escapeHtml(s) {
      return String(s ?? "").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    function options(id, values) {
      const el = document.getElementById(id);
      const cur = el.value;
      el.innerHTML = `<option value="all">全部</option>` + values.map(v => `<option value="${escapeHtml(v)}">${escapeHtml(v)}</option>`).join("");
      if ([...el.options].some(o => o.value === cur)) el.value = cur;
    }
    async function load() {
      const q = new URLSearchParams({
        range: document.getElementById("range").value,
        server: document.getElementById("server").value,
        user: document.getElementById("user").value,
        action: document.getElementById("action").value,
        search: document.getElementById("search").value.trim()
      });
      document.getElementById("status").textContent = "正在读取日志...";
      const res = await fetch(`/api/audit?${q}`);
      if (!res.ok) throw new Error(await res.text());
      state.data = await res.json();
      options("server", state.data.filters.servers);
      options("user", state.data.filters.users);
      options("action", state.data.filters.actions);
      render();
      document.getElementById("status").textContent =
        `已加载 ${fmt(state.data.meta.returned)} 条日志，范围 ${state.data.meta.range_label}，生成于 ${state.data.meta.generated_at}`;
    }
    function renderMetrics() {
      const s = state.data.summary;
      const items = [
        ["日志事件", s.events, `查询上限 ${fmt(state.data.meta.limit)}`],
        ["阻断事件", s.blocked, `${pct(s.blocked, s.events)}%`],
        ["用户数", s.users, "Xray email"],
        ["来源 IP", s.source_ips, "公网来源"],
        ["访问目标", s.targets, "域名/IP:端口"],
        ["下载流量", fmtBytes(s.downlink_bytes), "Xray stats"],
        ["上传流量", fmtBytes(s.uplink_bytes), "Xray stats"],
        ["下载线索", s.download_clues, "按模式/热度推断"]
      ];
      document.getElementById("metrics").innerHTML = items.map(([k,v,sub]) =>
        `<div class="metric"><div class="k">${k}</div><div class="v">${typeof v === "string" ? escapeHtml(v) : fmt(v)}</div><div class="s">${sub}</div></div>`
      ).join("");
    }
    function renderTable(headers, rows) {
      document.getElementById("table").innerHTML =
        `<table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("") || `<tr><td colspan="${headers.length}" class="hint">没有匹配数据</td></tr>`}</tbody></table>`;
    }
    function renderUsers() {
      const max = Math.max(1, ...state.data.users.map(r => r.events));
      renderTable(["用户", "事件", "阻断", "下载", "上传", "来源 IP", "Top 目标", "热度"], state.data.users.map(r => `
        <tr>
          <td class="mono">${escapeHtml(r.user)}</td>
          <td>${fmt(r.events)}</td>
          <td>${fmt(r.blocked)}</td>
          <td>${fmtBytes(r.downlink_bytes)}</td>
          <td>${fmtBytes(r.uplink_bytes)}</td>
          <td class="wrap">${r.source_ips.map(x => pill(x)).join("")}</td>
          <td class="wrap">${r.top_targets.map(x => pill(x)).join("")}</td>
          <td><div class="bar"><span style="width:${pct(r.events, max)}%"></span></div></td>
        </tr>`));
    }
    function renderDevices() {
      const max = Math.max(1, ...state.data.devices.map(r => r.events));
      renderTable(["设备", "用户", "来源 IP", "事件", "阻断", "Top 目标", "热度"], state.data.devices.map(r => `
        <tr>
          <td>${escapeHtml(r.device)}</td>
          <td class="mono">${escapeHtml(r.user)}</td>
          <td class="mono">${escapeHtml(r.source_ip)}</td>
          <td>${fmt(r.events)}</td>
          <td>${fmt(r.blocked)}</td>
          <td class="wrap">${r.top_targets.map(x => pill(x)).join("")}</td>
          <td><div class="bar"><span style="width:${pct(r.events, max)}%"></span></div></td>
        </tr>`));
    }
    function renderTargets() {
      const max = Math.max(1, ...state.data.targets.map(r => r.events));
      renderTable(["目标", "端口", "事件", "动作", "用户", "来源 IP", "热度"], state.data.targets.map(r => `
        <tr>
          <td class="wrap mono">${escapeHtml(r.host)}</td>
          <td>${escapeHtml(r.port || "")}</td>
          <td>${fmt(r.events)}</td>
          <td class="wrap">${Object.entries(r.actions).map(([k,v]) => pill(`${k}:${v}`, k === "block" ? "block" : k === "direct" ? "direct" : "")).join("")}</td>
          <td class="wrap">${r.users.map(x => pill(x)).join("")}</td>
          <td class="wrap">${r.source_ips.map(x => pill(x)).join("")}</td>
          <td><div class="bar"><span style="width:${pct(r.events, max)}%"></span></div></td>
        </tr>`));
    }
    function renderDownloads() {
      const max = Math.max(1, ...state.data.downloads.map(r => r.score));
      renderTable(["线索目标", "评分", "原因", "事件", "用户", "来源 IP", "热度"], state.data.downloads.map(r => `
        <tr>
          <td class="wrap mono">${escapeHtml(r.host)}</td>
          <td>${fmt(r.score)}</td>
          <td class="wrap">${r.reasons.map(x => pill(x, "download")).join("")}</td>
          <td>${fmt(r.events)}</td>
          <td class="wrap">${r.users.map(x => pill(x)).join("")}</td>
          <td class="wrap">${r.source_ips.map(x => pill(x)).join("")}</td>
          <td><div class="bar"><span style="width:${pct(r.score, max)}%"></span></div></td>
        </tr>`));
    }
    function renderRaw() {
      renderTable(["时间", "服务器", "用户", "来源 IP", "目标", "动作", "原始行"], state.data.raw.map(r => `
        <tr>
          <td class="mono">${escapeHtml(r.time)}</td>
          <td>${escapeHtml(r.server)}</td>
          <td class="mono">${escapeHtml(r.user)}</td>
          <td class="mono">${escapeHtml(r.source_ip)}</td>
          <td class="wrap mono">${escapeHtml(r.target)}</td>
          <td>${pill(r.action, r.action === "block" ? "block" : r.action === "direct" ? "direct" : "")}</td>
          <td class="wrap mono">${escapeHtml(r.line)}</td>
        </tr>`));
    }
    function updateAccountList() {
      const el = document.getElementById("account-list");
      if (!el) return;
      if (state.accountsLoading) {
        el.innerHTML = `<div class="result">正在读取账号列表...</div>`;
        return;
      }
      if (!state.accounts) {
        el.innerHTML = `<div class="result err">账号列表还没有加载</div>`;
        return;
      }
      const rows = [];
      for (const server of state.accounts.servers || []) {
        if (!server.ok) {
          rows.push(`<tr><td>${escapeHtml(server.server)}</td><td colspan="4" class="wrap">${escapeHtml(server.error || "读取失败")}</td></tr>`);
          continue;
        }
        for (const account of server.accounts || []) {
          rows.push(`<tr>
            <td>${escapeHtml(server.server)}</td>
            <td class="mono">${escapeHtml(account.email)}</td>
            <td>${account.group === "restricted" ? pill("限制组", "block") : pill("非限制组", "direct")}</td>
            <td>${fmt(account.inbounds)}</td>
            <td class="wrap">${(account.protocols || []).map(x => pill(x)).join("")}</td>
          </tr>`);
        }
      }
      document.getElementById("account-list").innerHTML =
        `<table><thead><tr><th>服务器</th><th>账号</th><th>策略</th><th>Inbound</th><th>协议</th></tr></thead><tbody>${rows.join("") || `<tr><td colspan="5" class="hint">没有账号</td></tr>`}</tbody></table>`;
    }
    function updateAccountAudit() {
      const el = document.getElementById("account-audit");
      if (!el) return;
      const records = state.accountAudit?.records || [];
      const rows = records.map(r => `
        <tr>
          <td class="mono">${escapeHtml(r.time)}</td>
          <td class="mono">${escapeHtml(r.email)}</td>
          <td>${r.group === "restricted" ? pill("限制组", "block") : pill("非限制组", "direct")}</td>
          <td>${escapeHtml(r.requested_server)}</td>
          <td class="wrap">${(r.servers || []).map(s => pill(`${s.server}:${s.ok ? "ok" : "fail"}`, s.ok ? "direct" : "block")).join("")}</td>
        </tr>`).join("");
      el.innerHTML = `<div class="section-head"><h2>账号创建审计</h2><div class="hint">不记录密码，只记录创建动作和结果</div></div>
        <table><thead><tr><th>时间</th><th>账号</th><th>策略</th><th>目标</th><th>结果</th></tr></thead><tbody>${rows || `<tr><td colspan="5" class="hint">暂无创建记录</td></tr>`}</tbody></table>`;
    }
    async function loadAccounts() {
      state.accountsLoading = true;
      updateAccountList();
      try {
        const [accountsRes, auditRes] = await Promise.all([fetch("/api/accounts"), fetch("/api/account-audit")]);
        state.accounts = await accountsRes.json();
        state.accountAudit = await auditRes.json();
      } catch (e) {
        state.accounts = { servers: [{ server: "all", ok: false, error: e.message }] };
        state.accountAudit = { records: [] };
      } finally {
        state.accountsLoading = false;
        updateAccountList();
        updateAccountAudit();
      }
    }
    function renderAccountResult() {
      if (!state.accountResult) return "";
      if (!state.accountResult.ok) {
        return `<div class="result err">${escapeHtml(state.accountResult.error || "创建失败")}</div>`;
      }
      const links = [];
      const rows = (state.accountResult.results || []).map(r => {
        if (!r.ok) {
          return `<tr><td>${escapeHtml(r.server)}</td><td colspan="5" class="wrap">${escapeHtml(r.error || "创建失败")}</td></tr>`;
        }
        if (r.vless_url) links.push(r.vless_url);
        return `<tr>
          <td>${escapeHtml(r.server)}</td>
          <td>${pill(r.group === "restricted" ? "限制组" : "非限制组", r.group === "restricted" ? "block" : "direct")}</td>
          <td class="mono wrap">${escapeHtml(r.uuid)}</td>
          <td class="mono wrap">${escapeHtml(r.trojan_password)}</td>
          <td>${fmt((r.clients_added || []).length)}</td>
          <td>${fmt(r.restricted_rules_updated || 0)}</td>
        </tr>`;
      }).join("");
      return `<div class="result ok">
        <div style="margin-bottom:8px;">账号 ${escapeHtml(state.accountResult.email)} 创建完成</div>
        <table><thead><tr><th>服务器</th><th>策略</th><th>UUID</th><th>Trojan password</th><th>客户端</th><th>规则</th></tr></thead><tbody>${rows}</tbody></table>
        <div class="hint" style="margin:10px 0 6px;">VLESS 443 链接</div>
        <textarea class="account-links" readonly>${escapeHtml(links.join("\n"))}</textarea>
      </div>`;
    }
    async function createAccount() {
      const email = document.getElementById("account-email").value.trim();
      const server = document.getElementById("account-server").value;
      const group = document.getElementById("account-group").value;
      const btn = document.getElementById("create-account");
      btn.disabled = true;
      btn.textContent = "创建中...";
      try {
        const res = await fetch("/api/accounts", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({ email, server, group })
        });
        state.accountResult = await res.json();
        render();
        if (state.accountResult.ok) await loadAccounts();
      } catch (e) {
        state.accountResult = { ok: false, error: e.message };
        render();
      } finally {
        const fresh = document.getElementById("create-account");
        if (fresh) {
          fresh.disabled = false;
          fresh.textContent = "创建账号";
        }
      }
    }
    function renderPolicy() {
      document.getElementById("table").innerHTML = `
        <div class="policy-form">
          <label>账号 / email
            <input id="account-email" placeholder="example-user" autocomplete="off" />
          </label>
          <label>服务器
            <select id="account-server">
              <option value="all">UK + JP + KR</option>
              <option value="uk">UK</option>
              <option value="jp">JP</option>
              <option value="kr">KR</option>
            </select>
          </label>
          <label>策略组
            <select id="account-group">
              <option value="restricted">限制组</option>
              <option value="unrestricted">非限制组</option>
            </select>
          </label>
          <label>密码
            <input value="自动生成 UUID / Trojan password" disabled />
          </label>
          <button id="create-account">创建账号</button>
        </div>
        <div class="hint" style="padding:10px 14px;">限制组会继承 default-restricted 的允许列表和阻断策略；非限制组只加入客户端，不进入限制路由规则。</div>
        <div id="account-result">${renderAccountResult()}</div>
        <div id="account-list"></div>
        <div id="account-audit"></div>`;
      document.getElementById("create-account").addEventListener("click", () => createAccount());
      updateAccountList();
      updateAccountAudit();
      if (!state.accounts && !state.accountsLoading) loadAccounts();
    }
    function render() {
      if (!state.data) return;
      renderMetrics();
      const [title, hint] = titles[state.view];
      document.getElementById("section-title").textContent = title;
      document.getElementById("section-hint").textContent = hint;
      if (state.view === "policy") {
        renderPolicy();
      } else {
        ({users: renderUsers, devices: renderDevices, targets: renderTargets, downloads: renderDownloads, raw: renderRaw}[state.view])();
      }
    }
    document.querySelectorAll(".tab").forEach(btn => btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      state.view = btn.dataset.view;
      render();
    }));
    document.getElementById("refresh").addEventListener("click", () => load().catch(e => document.getElementById("status").textContent = e.message));
    ["range","server","user","action"].forEach(id => document.getElementById(id).addEventListener("change", () => load().catch(e => document.getElementById("status").textContent = e.message)));
    document.getElementById("search").addEventListener("keydown", e => { if (e.key === "Enter") load().catch(err => document.getElementById("status").textContent = err.message); });
    load().catch(e => document.getElementById("status").textContent = e.message);
  </script>
</body>
</html>"""


def parse_range(label):
    units = {"m": 60, "h": 3600, "d": 86400}
    if not label:
        return 6 * 3600, "6 小时"
    try:
        return int(label[:-1]) * units[label[-1]], label
    except Exception:
        return 6 * 3600, "6 小时"


def load_device_map():
    try:
        with open(DEVICE_MAP_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def loki_query_range(seconds, selector, limit):
    now_ns = int(time.time() * 1_000_000_000)
    start_ns = now_ns - int(seconds * 1_000_000_000)
    params = urllib.parse.urlencode(
        {
            "query": selector,
            "start": str(start_ns),
            "end": str(now_ns),
            "limit": str(limit),
            "direction": "backward",
        }
    )
    url = f"{LOKI_URL.rstrip('/')}/loki/api/v1/query_range?{params}"
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        body = exc.read(2000).decode("utf-8", "replace")
        raise RuntimeError(f"Loki query failed {exc.code}: {body}") from exc


def label_values(label):
    params = urllib.parse.urlencode({})
    url = f"{LOKI_URL.rstrip('/')}/loki/api/v1/label/{urllib.parse.quote(label)}/values?{params}"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return sorted(json.load(resp).get("data", []))
    except Exception:
        return []


def loki_stats(seconds, server_filter="all", user_filter="all"):
    selector_parts = ['job="xray_stats"']
    if server_filter and server_filter != "all":
        selector_parts.append(f'server="{server_filter}"')
    if user_filter and user_filter != "all":
        selector_parts.append(f'user="{user_filter}"')
    data = loki_query_range(seconds, "{" + ",".join(selector_parts) + "}", MAX_LOGS)
    totals = defaultdict(lambda: {"uplink_bytes": 0, "downlink_bytes": 0})
    total_up = 0
    total_down = 0
    for stream in data.get("data", {}).get("result", []):
        labels = stream.get("stream", {})
        user = labels.get("user", "unknown")
        direction = labels.get("direction", "")
        for _ts, line in stream.get("values", []):
            try:
                value = int(json.loads(line).get("bytes") or 0)
            except Exception:
                continue
            if direction == "uplink":
                totals[user]["uplink_bytes"] += value
                total_up += value
            elif direction == "downlink":
                totals[user]["downlink_bytes"] += value
                total_down += value
    return totals, total_up, total_down


def split_target(target):
    if not target:
        return "unknown", ""
    if "://" in target:
        parsed = urllib.parse.urlsplit(target)
        return parsed.hostname or target, str(parsed.port or "")
    if target.startswith("[") and "]:" in target:
        host, port = target.rsplit(":", 1)
        return host.strip("[]"), port
    if ":" in target:
        host, port = target.rsplit(":", 1)
        if port.isdigit():
            return host, port
    return target, ""


def normalize_action(stream_action, route):
    if stream_action and stream_action != "other":
        return stream_action
    route_lower = (route or "").lower()
    if "block" in route_lower:
        return "block"
    if "direct" in route_lower:
        return "direct"
    if "warp" in route_lower:
        return "warp"
    if "gopron" in route_lower:
        return "gopron"
    if "gonetflix" in route_lower:
        return "gonetflix"
    if route:
        return "proxy"
    return stream_action or "accepted"


def event_from_line(ts_ns, stream, line):
    m = EVENT_RE.search(line)
    email = EMAIL_RE.search(line)
    route_m = ROUTE_RE.search(line)
    time_m = TIME_RE.search(line)
    target = m.group("target") if m else ""
    host, port = split_target(target)
    user = stream.get("user") or (email.group("email") if email else "unknown")
    route = route_m.group("route") if route_m else ""
    return {
        "ts_ns": int(ts_ns),
        "time": time_m.group("ts") if time_m else "",
        "server": stream.get("server", "unknown"),
        "user": user,
        "source_ip": m.group("src_ip") if m else "unknown",
        "source_port": m.group("src_port") if m else "",
        "network": m.group("network") if m else "",
        "target": target,
        "host": host,
        "port": port,
        "route": route,
        "action": normalize_action(stream.get("action"), route),
        "line": line,
    }


def device_for(event, device_map):
    devices = device_map.get("devices", {}) if isinstance(device_map, dict) else {}
    keys = [
        f"{event['user']}@{event['source_ip']}",
        event["source_ip"],
        event["user"],
    ]
    for key in keys:
        if key in devices:
            return devices[key]
    if event["user"] not in ("unknown", "love_example.com", "love@example.com"):
        return event["user"]
    return event["source_ip"]


def download_reasons(host, count):
    h = (host or "").lower()
    reasons = []
    patterns = [
        ("googlevideo", "视频分片/CDN"),
        ("youtube", "视频/媒体"),
        ("ytimg", "视频资源"),
        ("githubusercontent", "代码/发布资源"),
        ("githubassets", "GitHub 资源"),
        ("objects.githubusercontent.com", "GitHub 下载"),
        ("download", "下载域名"),
        ("update", "更新服务"),
        ("windowsupdate", "系统更新"),
        ("office", "Office 资源"),
        ("cloudfront", "CDN"),
        ("akamai", "CDN"),
        ("fastly", "CDN"),
        ("cdn", "CDN"),
    ]
    for needle, reason in patterns:
        if needle in h and reason not in reasons:
            reasons.append(reason)
    if count >= 50:
        reasons.append("高频连接")
    elif count >= 20:
        reasons.append("中高频连接")
    return reasons


def aggregate(events, traffic_by_user=None):
    traffic_by_user = traffic_by_user or {}
    users = defaultdict(lambda: {"events": 0, "blocked": 0, "source_ips": Counter(), "targets": Counter()})
    devices = defaultdict(lambda: {"events": 0, "blocked": 0, "targets": Counter()})
    targets = defaultdict(lambda: {"events": 0, "actions": Counter(), "users": Counter(), "source_ips": Counter(), "port": ""})
    device_map = load_device_map()

    for ev in events:
        user = ev["user"]
        users[user]["events"] += 1
        users[user]["blocked"] += int(ev["action"] == "block")
        users[user]["source_ips"][ev["source_ip"]] += 1
        users[user]["targets"][ev["host"]] += 1

        device = device_for(ev, device_map)
        dkey = (device, user, ev["source_ip"])
        devices[dkey]["events"] += 1
        devices[dkey]["blocked"] += int(ev["action"] == "block")
        devices[dkey]["targets"][ev["host"]] += 1

        host = ev["host"] or "unknown"
        targets[host]["events"] += 1
        targets[host]["actions"][ev["action"]] += 1
        targets[host]["users"][user] += 1
        targets[host]["source_ips"][ev["source_ip"]] += 1
        if not targets[host]["port"] and ev["port"]:
            targets[host]["port"] = ev["port"]

    user_rows = [
        {
            "user": user,
            "events": row["events"],
            "blocked": row["blocked"],
            "uplink_bytes": traffic_by_user.get(user, {}).get("uplink_bytes", 0),
            "downlink_bytes": traffic_by_user.get(user, {}).get("downlink_bytes", 0),
            "source_ips": [x for x, _ in row["source_ips"].most_common(5)],
            "top_targets": [x for x, _ in row["targets"].most_common(5)],
        }
        for user, row in users.items()
    ]
    for user, bytes_row in traffic_by_user.items():
        if user in users:
            continue
        user_rows.append(
            {
                "user": user,
                "events": 0,
                "blocked": 0,
                "uplink_bytes": bytes_row.get("uplink_bytes", 0),
                "downlink_bytes": bytes_row.get("downlink_bytes", 0),
                "source_ips": [],
                "top_targets": [],
            }
        )
    device_rows = [
        {
            "device": key[0],
            "user": key[1],
            "source_ip": key[2],
            "events": row["events"],
            "blocked": row["blocked"],
            "top_targets": [x for x, _ in row["targets"].most_common(5)],
        }
        for key, row in devices.items()
    ]
    target_rows = [
        {
            "host": host,
            "port": row["port"],
            "events": row["events"],
            "actions": dict(row["actions"].most_common()),
            "users": [x for x, _ in row["users"].most_common(5)],
            "source_ips": [x for x, _ in row["source_ips"].most_common(5)],
        }
        for host, row in targets.items()
    ]
    download_rows = []
    for host, row in targets.items():
        reasons = download_reasons(host, row["events"])
        if not reasons:
            continue
        score = row["events"] + 25 * sum(1 for r in reasons if "CDN" in r or "下载" in r or "视频" in r)
        download_rows.append(
            {
                "host": host,
                "score": score,
                "reasons": reasons,
                "events": row["events"],
                "users": [x for x, _ in row["users"].most_common(5)],
                "source_ips": [x for x, _ in row["source_ips"].most_common(5)],
            }
        )

    user_rows.sort(key=lambda r: r["events"], reverse=True)
    device_rows.sort(key=lambda r: r["events"], reverse=True)
    target_rows.sort(key=lambda r: r["events"], reverse=True)
    download_rows.sort(key=lambda r: r["score"], reverse=True)
    return user_rows[:80], device_rows[:120], target_rows[:150], download_rows[:80]


def build_selector(server, user, action):
    parts = ['job="xray"']
    if server and server != "all":
        parts.append(f'server="{server}"')
    if user and user != "all":
        parts.append(f'user="{user}"')
    if action and action != "all":
        parts.append(f'action="{action}"')
    return "{" + ",".join(parts) + "}"


def audit_response(query):
    seconds, range_label = parse_range(query.get("range", ["15m"])[0])
    server = query.get("server", ["all"])[0]
    user = query.get("user", ["all"])[0]
    action = query.get("action", ["all"])[0]
    search = query.get("search", [""])[0].lower().strip()
    selector = build_selector(server, user, action)
    data = loki_query_range(seconds, selector, MAX_LOGS)
    events = []
    for stream in data.get("data", {}).get("result", []):
        labels = stream.get("stream", {})
        for ts_ns, line in stream.get("values", []):
            ev = event_from_line(ts_ns, labels, line)
            if search:
                hay = " ".join(
                    [
                        ev["server"],
                        ev["user"],
                        ev["source_ip"],
                        ev["target"],
                        ev["host"],
                        ev["action"],
                        ev["line"],
                    ]
                ).lower()
                if search not in hay:
                    continue
            events.append(ev)
    events.sort(key=lambda e: e["ts_ns"], reverse=True)
    traffic_by_user, total_up, total_down = loki_stats(seconds, server, user)
    user_rows, device_rows, target_rows, download_rows = aggregate(events, traffic_by_user)
    source_ips = {e["source_ip"] for e in events if e["source_ip"] != "unknown"}
    targets = {e["host"] for e in events if e["host"] and e["host"] != "unknown"}
    users = {e["user"] for e in events if e["user"] != "unknown"} | {u for u in traffic_by_user if u != "unknown"}
    actions = {e["action"] for e in events if e["action"] != "other"}
    if user != "all":
        users.add(user)
    if action != "all":
        actions.add(action)
    blocked = sum(1 for e in events if e["action"] == "block")
    return {
        "meta": {
            "range_label": range_label,
            "limit": MAX_LOGS,
            "returned": len(events),
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "bytes_available": True,
            "note": "Xray stats 提供按用户聚合的上传/下载字节；HTTPS 仍不能展示完整 URL 或文件名。",
        },
        "filters": {
            "servers": label_values("server"),
            "users": sorted(users),
            "actions": sorted(actions),
        },
        "summary": {
            "events": len(events),
            "blocked": blocked,
            "users": len(users),
            "source_ips": len(source_ips),
            "targets": len(targets),
            "download_clues": len(download_rows),
            "uplink_bytes": total_up,
            "downlink_bytes": total_down,
        },
        "users": user_rows,
        "devices": device_rows,
        "targets": target_rows,
        "downloads": download_rows,
        "raw": events[:300],
    }


def parse_tool_output(proc):
    text = (proc.stdout or "").strip()
    payload = None
    for line in reversed(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
            break
        except json.JSONDecodeError:
            continue
    if payload is None:
        payload = {"ok": False, "error": text[-1200:] or f"tool exited {proc.returncode}"}
    if proc.returncode != 0 and payload.get("ok") is not False:
        payload = {"ok": False, "error": text[-1200:] or f"tool exited {proc.returncode}"}
    return payload


def run_account_tool(server, command, payload=None):
    stdin = json.dumps(payload or {}, ensure_ascii=False) if payload is not None else None
    if server == "uk":
        cmd = ["/usr/bin/python3", ACCOUNT_TOOL_PATH, command]
        if payload is not None:
            cmd.append("--json")
    elif server in {"jp", "kr"}:
        ssh_key = JP_SSH_KEY if server == "jp" else KR_SSH_KEY
        ssh_target = JP_SSH_TARGET if server == "jp" else KR_SSH_TARGET
        if not ssh_target:
            return {"ok": False, "error": f"{server.upper()} SSH target is not configured"}
        if not os.path.exists(ssh_key):
            return {"ok": False, "error": f"{server.upper()} SSH key missing: {ssh_key}"}
        env = ""
        if server == "kr":
            env = (
                "XRAY_CONFIG=/usr/local/x-ui/bin/config.json "
                "XRAY_SERVICE=xray.service "
                "XRAY_BIN=/usr/local/x-ui/bin/xray-linux-amd64 "
                "XRAY_CWD=/usr/local/x-ui "
            )
        remote_cmd = f"sudo -n env {env}/usr/bin/python3 {shlex.quote(ACCOUNT_TOOL_PATH)} {command}"
        if payload is not None:
            remote_cmd += " --json"
        cmd = [
            "ssh",
            "-i",
            ssh_key,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=8",
            ssh_target,
            remote_cmd,
        ]
    else:
        return {"ok": False, "error": f"unknown server: {server}"}
    try:
        proc = subprocess.run(
            cmd,
            input=stdin,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=45,
        )
        result = parse_tool_output(proc)
    except Exception as exc:
        result = {"ok": False, "error": str(exc)}
    result["server"] = server
    return result


def account_summary_response():
    return {"ok": True, "servers": [run_account_tool("uk", "summary"), run_account_tool("jp", "summary"), run_account_tool("kr", "summary")]}


def vless_url(server, email, account_uuid):
    domain = SERVER_DOMAINS.get(server, server)
    tag = urllib.parse.quote(f"{email}-{server}")
    if server == "kr":
        query = urllib.parse.urlencode(
            {
                "encryption": "none",
                "security": "tls",
                "type": "ws",
                "host": domain,
                "path": "/",
                "sni": domain,
            }
        )
        return f"vless://{account_uuid}@{domain}:443?{query}#{tag}"
    query = urllib.parse.urlencode(
        {
            "encryption": "none",
            "security": "tls",
            "type": "tcp",
            "flow": "xtls-rprx-direct",
            "sni": domain,
            "alpn": "http/1.1",
        }
    )
    return f"vless://{account_uuid}@{domain}:443?{query}#{tag}"


def append_account_audit(record):
    try:
        os.makedirs(os.path.dirname(ACCOUNT_AUDIT_PATH), exist_ok=True)
        with open(ACCOUNT_AUDIT_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    except Exception:
        pass


def account_audit_response(limit=80):
    try:
        with open(ACCOUNT_AUDIT_PATH, "r", encoding="utf-8") as fh:
            lines = fh.readlines()[-limit:]
    except Exception:
        lines = []
    rows = []
    for line in reversed(lines):
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return {"ok": True, "records": rows}


def create_account_response(payload):
    email = (payload.get("email") or "").strip()
    group = payload.get("group")
    server = payload.get("server", "all")
    if not re.match(r"^[A-Za-z0-9_.@:-]{1,80}$", email):
        return {"ok": False, "error": "账号名只能包含 A-Z a-z 0-9 _ . @ : -，长度最多 80"}
    if group not in {"restricted", "unrestricted"}:
        return {"ok": False, "error": "请选择限制组或非限制组"}
    servers = ["uk", "jp", "kr"] if server == "all" else [server]
    if any(s not in SERVER_DOMAINS for s in servers):
        return {"ok": False, "error": "服务器只能选择 UK、JP、KR 或全部"}

    summaries = [run_account_tool(s, "summary") for s in servers]
    for summary in summaries:
        if not summary.get("ok"):
            return {"ok": False, "error": f"{summary.get('server')} 读取账号失败: {summary.get('error')}"}
        if any(row.get("email") == email for row in summary.get("accounts", [])):
            return {"ok": False, "error": f"{summary.get('server')} 已存在账号 {email}"}

    account_uuid = str(uuid.uuid4())
    trojan_password = str(uuid.uuid4())
    req = {
        "email": email,
        "group": group,
        "uuid": account_uuid,
        "trojan_password": trojan_password,
    }
    results = []
    for srv in servers:
        result = run_account_tool(srv, "create", req)
        if result.get("ok"):
            result["vless_url"] = vless_url(srv, email, account_uuid)
        results.append(result)
    response = {
        "ok": all(r.get("ok") for r in results),
        "email": email,
        "group": group,
        "uuid": account_uuid,
        "trojan_password": trojan_password,
        "results": results,
    }
    append_account_audit(
        {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "email": email,
            "group": group,
            "requested_server": server,
            "servers": [
                {
                    "server": r.get("server"),
                    "ok": bool(r.get("ok")),
                    "backup": r.get("backup"),
                    "clients_added": len(r.get("clients_added") or []),
                    "restricted_rules_updated": r.get("restricted_rules_updated", 0),
                    "error": r.get("error"),
                }
                for r in results
            ],
        }
    )
    return response


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 64 * 1024))
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/":
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path == "/api/health":
            self.send_json({"ok": True, "loki": LOKI_URL})
            return
        if parsed.path == "/api/audit":
            try:
                payload = audit_response(urllib.parse.parse_qs(parsed.query))
                self.send_json(payload)
            except Exception as exc:
                self.send_json({"error": str(exc)}, status=500)
            return
        if parsed.path == "/api/accounts":
            self.send_json(account_summary_response())
            return
        if parsed.path == "/api/account-audit":
            self.send_json(account_audit_response())
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/api/accounts":
            try:
                self.send_json(create_account_response(self.read_json()))
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, status=500)
            return
        self.send_response(404)
        self.end_headers()


def main():
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "3331"))
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"Xray Audit Console listening on http://{host}:{port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
