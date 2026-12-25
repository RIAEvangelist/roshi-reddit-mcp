"""Roshi's Reddit Studio — Local-First HTTP Dashboard & REST API (`https://roshi.reddit.local/`).

Implements the unified Roshi Studio UX standard:
  - Deep midnight-navy (#08101c), metallic gold (#d4a853), sky-cyan (#38bdf8)
  - Resizable & collapsible side rails, Theater Mode (T), and Immersive Fullscreen (F)
  - Animated Zen Mokugyo & Mallet loader (`/assets/mokugyo.png`, `/assets/mokugyo-mallet.png`)
  - Dedicated Subreddit Rules & Flair Inspector, Organic Relevance Radar, Drafts & Cadence Queue,
    Traction & Karma Analytics, Vault FTS5 Search, and Hosting / Offline QR Sharing panels
  - Strict Local-Only default (`127.0.0.1`) + opt-in Intranet (LAN) read-only access (`lan_share.py`)
  - Origin-guarded PWA manifest, `/sw.js`, and Install Local Desktop App modal
"""

from __future__ import annotations

import json
import mimetypes
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_SURFACES, __version__
from .cadence import plan_and_enqueue_cadence
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .hosting import (
    authorize_request,
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    is_loopback_request,
    load_hosting_config,
    rotate_token,
)
from .lan_share import bind_http_server_with_fallback, wrap_handler_with_lan_share
from .live_browser import RedditBrowserController, get_browser_diagnostics
from .policy import load_policy
from .radar import run_enabled_watch_rules, scan_organic_radar
from .reddit_api import RedditOAuthClient
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .rules_inspector import inspect_subreddit_rules
from .vault import RedditVault

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


STUDIO_HTML = """<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Roshi's Reddit Studio</title>
<link rel="icon" type="image/png" href="/assets/logo.png" />
<link rel="manifest" href="/manifest.webmanifest" />
<meta name="theme-color" content="#08101c" />
<style>
  :root {
    --bg: #08101c; --panel: #0e192c; --panel2: #122139; --border: rgba(212,168,83,.22);
    --gold: #d4a853; --cyan: #38bdf8; --ok: #34d399; --warn: #f59e0b; --err: #fb7185;
    --text: #eef4fb; --muted: #b6c5d8;
    --left-w: 256px; --right-w: 312px;
  }
  * { box-sizing: border-box; }
  html { color-scheme: dark; }
  html, body { margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--text); font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; overflow: hidden; }
  .sr-only {
    position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
  }
  .skip-link {
    position: absolute; inset-inline-start: 12px; top: -120px; z-index: 200;
    padding: 9px 14px; border-radius: 9px; background: #f4d489; color: #08101c;
    font-weight: 800; text-decoration: none; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.65);
  }
  .skip-link:focus, .skip-link:focus-visible { top: 10px; }
  a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, [tabindex]:focus-visible {
    outline: 3px solid #f4d489; outline-offset: 2px;
  }
  .lang-select {
    width: auto; min-width: 96px; padding: 5px 8px; font-size: 12px;
    background: #07101f; color: var(--text); border: 1px solid var(--border); border-radius: 8px;
  }
  body.theater .rail-left, body.theater .rail-right, body.theater .splitter { display: none !important; }
  .app { display: flex; flex-direction: column; height: 100vh; }
  header.topbar {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 8px 14px; background: linear-gradient(180deg, #0c1729, #08101c);
    border-bottom: 1px solid var(--border); flex-shrink: 0;
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand img { width: 32px; height: 32px; object-fit: contain; }
  .brand h1 { margin: 0; font-size: 16px; color: var(--gold); letter-spacing: .3px; }
  .brand span.ver { font-size: 11px; color: var(--cyan); background: rgba(56,189,248,.12); padding: 2px 7px; border-radius: 999px; }
  .top-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .badge { font-size: 11px; font-weight: 600; padding: 3px 9px; border-radius: 999px; border: 1px solid var(--border); }
  .badge.local { color: var(--ok); background: rgba(52,211,153,.12); border-color: rgba(52,211,153,.35); }
  .badge.lan { color: var(--warn); background: rgba(245,158,11,.14); border-color: rgba(245,158,11,.4); }
  .btn {
    background: var(--panel2); color: var(--text); border: 1px solid var(--border);
    padding: 6px 11px; border-radius: 8px; font-size: 12px; cursor: pointer;
  }
  .btn:hover { border-color: var(--cyan); color: #fff; }
  .btn.primary { background: linear-gradient(135deg, rgba(212,168,83,.25), rgba(56,189,248,.22)); border-color: var(--gold); color: #fff; }
  .workspace { display: flex; flex: 1; min-height: 0; overflow: hidden; }
  aside.rail-left { width: var(--left-w); min-width: 180px; max-width: 380px; background: var(--panel); border-right: 1px solid var(--border); padding: 12px; overflow-y: auto; flex-shrink: 0; }
  aside.rail-right { width: var(--right-w); min-width: 220px; max-width: 440px; background: var(--panel); border-left: 1px solid var(--border); padding: 12px; overflow-y: auto; flex-shrink: 0; }
  aside.collapsed { display: none !important; }
  .splitter { width: 5px; cursor: col-resize; background: transparent; flex-shrink: 0; transition: background .15s; }
  .splitter:hover { background: rgba(56,189,248,.35); }
  main.stage { flex: 1; min-width: 0; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; }
  .nav-btn {
    width: 100%; text-align: left; background: transparent; border: 1px solid transparent;
    color: var(--text); padding: 8px 10px; border-radius: 8px; cursor: pointer; font-size: 13px; margin-bottom: 4px;
    display: flex; align-items: center; justify-content: space-between;
  }
  .nav-btn:hover { background: rgba(56,189,248,.08); }
  .nav-btn.active { background: rgba(212,168,83,.15); border-color: var(--gold); color: var(--gold); font-weight: 600; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px; }
  .card h2, .card h3 { margin: 0 0 10px 0; color: var(--gold); font-size: 15px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; }
  .stat { background: var(--panel2); border: 1px solid rgba(255,255,255,.06); border-radius: 10px; padding: 10px; }
  .stat .k { font-size: 11px; color: var(--muted); }
  .stat .v { font-size: 20px; font-weight: 700; color: var(--cyan); margin-top: 2px; }
  .hero { border-radius: 12px; overflow: hidden; border: 1px solid var(--border); background: #050a12; }
  .hero img { width: 100%; max-height: 220px; object-fit: contain; display: block; margin: 0 auto; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  input, select, textarea {
    background: #07101f; color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 9px; font-size: 12px; font-family: inherit;
  }
  textarea { width: 100%; min-height: 80px; }
  .list-item { background: var(--panel2); border: 1px solid rgba(255,255,255,.07); border-radius: 10px; padding: 10px; margin-bottom: 8px; }
  .pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: rgba(56,189,248,.14); color: var(--cyan); display: inline-block; margin-right: 6px; }
  .pill.gold { background: rgba(212,168,83,.18); color: var(--gold); }
  .pill.ok { background: rgba(52,211,153,.16); color: var(--ok); }
  .pill.warn { background: rgba(245,158,11,.18); color: var(--warn); }
  .pill.err { background: rgba(251,113,133,.18); color: var(--err); }
  .muted { color: var(--muted); font-size: 12px; }
  pre { background: #050b16; border: 1px solid var(--border); border-radius: 8px; padding: 10px; overflow: auto; font-size: 11px; color: #cbd5e1; max-height: 260px; }
  /* Zen Mokugyo & Mallet Loader */
  .mokugyo-loader { display: none; align-items: center; gap: 12px; padding: 10px 14px; border-radius: 10px; background: rgba(14,25,44,.9); border: 1px solid var(--gold); }
  .mokugyo-loader.active { display: flex; }
  .mokugyo-stage { position: relative; width: 44px; height: 44px; flex-shrink: 0; }
  .mokugyo-stage img.m-drum { width: 38px; height: 38px; position: absolute; bottom: 0; left: 2px; object-fit: contain; }
  .mokugyo-stage img.m-mallet { width: 28px; height: 28px; position: absolute; top: 0; right: 0; transform-origin: bottom right; animation: tapMallet 1.05s ease-in-out infinite; object-fit: contain; }
  @keyframes tapMallet { 0%, 100% { transform: rotate(16deg); } 45% { transform: rotate(-18deg); } }
  /* Install App Modal */
  .modal-backdrop { position: fixed; inset: 0; background: rgba(4,8,16,.76); display: none; align-items: center; justify-content: center; z-index: 999; padding: 16px; }
  .modal-backdrop.open { display: flex; }
  .modal { background: var(--panel); border: 1px solid var(--gold); border-radius: 14px; padding: 20px; max-width: 420px; width: 92%; }
  @media (max-width: 960px) {
    html, body { height: auto; min-height: 100%; overflow-y: auto; overflow-x: hidden; }
    .app { height: auto; min-height: 100vh; }
    header.topbar { flex-wrap: wrap; padding: 10px 12px; }
    .workspace { flex-direction: column; overflow: visible; }
    aside.rail-left, aside.rail-right { width: 100%; max-width: 100%; min-width: 0; border: none; border-bottom: 1px solid var(--border); overflow: visible; }
    .splitter { display: none; }
    main.stage { padding: 12px; overflow: visible; }
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
      animation-duration: 0.01ms !important; animation-iteration-count: 1 !important; transition-duration: 0.01ms !important;
    }
  }
</style>
</head>
<body>
<a class="skip-link" href="#mainStage" id="skipToMain" data-i18n="skip_main">Skip to live Reddit Studio workspace</a>
<div id="studioLiveStatus" class="sr-only" role="status" aria-live="polite"></div>
<div class="app">
  <header class="topbar" role="banner">
    <div class="brand">
      <img src="/assets/logo.png" alt="Roshi's Reddit MCP" />
      <h1 data-i18n="studio_title">Roshi's Reddit Studio</h1>
      <span class="ver">v0.1.0</span>
    </div>
    <div class="top-actions">
      <label for="studioLangSelect" class="sr-only">Language</label>
      <select id="studioLangSelect" class="lang-select" aria-label="Select studio language">
        <option value="en">English</option><option value="es">Español</option><option value="fr">Français</option><option value="de">Deutsch</option><option value="ja">日本語</option><option value="ko">한국어</option><option value="zh">中文</option><option value="ar">العربية</option><option value="pt">Português</option><option value="hi">हिन्दी</option>
      </select>
      <span id="hostingBadge" class="badge local">LOCAL ONLY</span>
      <button type="button" class="btn" id="toggleLeftBtn" aria-expanded="true" aria-controls="railLeft" onclick="toggleRail('left')" title="Toggle Left Rail">Panels ◀</button>
      <button type="button" class="btn" id="toggleRightBtn" aria-expanded="true" aria-controls="railRight" onclick="toggleRail('right')" title="Toggle Inspector">Inspector ▶</button>
      <button type="button" class="btn" id="toggleTheaterBtn" aria-pressed="false" onclick="toggleTheater()" title="Theater Mode (T)">Theater (T)</button>
      <button type="button" class="btn" id="toggleFullscreenBtn" aria-pressed="false" onclick="toggleFullscreen()" title="Fullscreen (F)">Fullscreen (F)</button>
      <button type="button" id="installAppBtn" class="btn primary" style="display:none" onclick="openInstallModal()">Install App</button>
    </div>
  </header>

  <div class="workspace">
    <aside id="railLeft" class="rail-left" aria-label="Studio workspace navigation and safety">
      <div class="muted" style="margin-bottom:8px;text-transform:uppercase;letter-spacing:.7px">Studio Views</div>
      <div id="leftTabList" role="tablist" aria-orientation="vertical" aria-label="Studio views">
        <button id="tab-btn-overview" type="button" role="tab" aria-selected="true" aria-controls="tab-overview" tabindex="0" class="nav-btn active" data-tab="overview" onclick="switchTab('overview', this)">Overview &amp; Traction</button>
        <button id="tab-btn-rules" type="button" role="tab" aria-selected="false" aria-controls="tab-rules" tabindex="-1" class="nav-btn" data-tab="rules" onclick="switchTab('rules', this)">Subreddit Rules &amp; Flairs</button>
        <button id="tab-btn-radar" type="button" role="tab" aria-selected="false" aria-controls="tab-radar" tabindex="-1" class="nav-btn" data-tab="radar" onclick="switchTab('radar', this)">Organic Relevance Radar</button>
        <button id="tab-btn-drafts" type="button" role="tab" aria-selected="false" aria-controls="tab-drafts" tabindex="-1" class="nav-btn" data-tab="drafts" onclick="switchTab('drafts', this)">Drafts &amp; Safety Queue</button>
        <button id="tab-btn-cadence" type="button" role="tab" aria-selected="false" aria-controls="tab-cadence" tabindex="-1" class="nav-btn" data-tab="cadence" onclick="switchTab('cadence', this)">Cadence Planner</button>
        <button id="tab-btn-vault" type="button" role="tab" aria-selected="false" aria-controls="tab-vault" tabindex="-1" class="nav-btn" data-tab="vault" onclick="switchTab('vault', this)">SHA-256 FTS5 Vault</button>
        <button id="tab-btn-hosting" type="button" role="tab" aria-selected="false" aria-controls="tab-hosting" tabindex="-1" class="nav-btn" data-tab="hosting" onclick="switchTab('hosting', this)">Hosting, LAN QR &amp; Connect</button>
      </div>

      <div style="margin-top:16px" class="card">
        <h3>Safety Guardrails</h3>
        <div id="safetySummary" class="muted">Loading policy...</div>
      </div>
    </aside>

    <div id="splitLeft" class="splitter" role="separator" aria-orientation="vertical" aria-label="Resize left navigation panel" tabindex="0" title="Drag to resize; double-click to reset"></div>

    <main id="mainStage" class="stage" tabindex="-1">
      <div id="mokugyoLoader" class="mokugyo-loader">
        <div class="mokugyo-stage">
          <img class="m-drum" src="/assets/mokugyo.png" alt="" />
          <img class="m-mallet" src="/assets/mokugyo-mallet.png" alt="" />
        </div>
        <div>
          <strong style="color:var(--gold)">Roshi's Reddit Studio</strong>
          <div id="loaderMsg" class="muted">Syncing local vault...</div>
        </div>
      </div>

      <section id="tab-overview" class="tab-panel" role="tabpanel" aria-labelledby="tab-btn-overview">
        <div class="hero"><img src="/assets/roshi-reddit-mcp-header.png" alt="Roshi's Reddit MCP Sanctuary" /></div>
        <div class="grid" id="statsGrid" style="margin-top:12px"></div>
        <div class="card" style="margin-top:12px">
          <h2>Subreddit Traction &amp; Karma Breakdown</h2>
          <div id="tractionList" class="muted">No synced posts yet. Sync via TWiN's Bridge, OAuth2, or GDPR export.</div>
        </div>
      </section>

      <section id="tab-rules" class="tab-panel" role="tabpanel" aria-labelledby="tab-btn-rules" style="display:none" hidden>
        <div class="card">
          <h2>Subreddit Rules &amp; Flair Inspector</h2>
          <div class="row" style="margin-bottom:10px">
            <label for="ruleSubInput" class="sr-only">Subreddit name</label>
            <input id="ruleSubInput" aria-label="Subreddit name" placeholder="e.g. LocalLLaMA, mcp, selfhosted" style="flex:1 1 180px" />
            <button type="button" class="btn primary" onclick="inspectSubreddit()">Inspect Rules &amp; Flairs</button>
          </div>
          <div id="subredditsList" class="muted">No subreddits cached yet.</div>
        </div>
      </section>

      <section id="tab-radar" class="tab-panel" role="tabpanel" aria-labelledby="tab-btn-radar" style="display:none" hidden>
        <div class="card">
          <h2>Organic Relevance Radar</h2>
          <div class="row" style="margin-bottom:10px">
            <label for="radarSubs" class="sr-only">Subreddits list</label>
            <input id="radarSubs" aria-label="Subreddits list" placeholder="Subreddits (comma-separated, e.g. LocalLLaMA,mcp,selfhosted)" style="flex:1 1 180px" />
            <label for="radarKws" class="sr-only">Keywords list</label>
            <input id="radarKws" aria-label="Keywords list" placeholder="Keywords (comma-separated, e.g. mcp,local ai,benchmark)" style="flex:1 1 180px" />
            <button type="button" class="btn primary" onclick="runRadarScan()">Scan Radar</button>
          </div>
          <div id="radarList" class="muted">Run a radar scan to surface high-relevance organic threads.</div>
        </div>
      </section>

      <section id="tab-drafts" class="tab-panel" role="tabpanel" aria-labelledby="tab-btn-drafts" style="display:none" hidden>
        <div class="card">
          <h2>Stage a Dry-Run-Safe Reddit Draft</h2>
          <div class="row" style="margin-bottom:8px">
            <label for="draftSub" class="sr-only">Subreddit</label>
            <input id="draftSub" aria-label="Subreddit" placeholder="Subreddit (e.g. LocalLLaMA)" />
            <label for="draftFlair" class="sr-only">Flair</label>
            <input id="draftFlair" aria-label="Flair" placeholder="Flair (optional)" />
            <label for="draftKind" class="sr-only">Post kind</label>
            <select id="draftKind" aria-label="Post kind">
              <option value="self">Text (self)</option>
              <option value="link">Link</option>
              <option value="image">Image</option>
              <option value="video">Video</option>
              <option value="crosspost">Crosspost</option>
              <option value="comment">Comment</option>
            </select>
            <label class="muted"><input type="checkbox" id="draftPromo" /> Self-promo</label>
          </div>
          <label for="draftTitle" class="sr-only">Post title</label>
          <input id="draftTitle" aria-label="Post title" placeholder="Post title (<= 300 chars)" style="width:100%;margin-bottom:8px" />
          <label for="draftUrl" class="sr-only">Optional link URL</label>
          <input id="draftUrl" aria-label="Optional link URL" placeholder="Optional link URL" style="width:100%;margin-bottom:8px" />
          <label for="draftBody" class="sr-only">Draft body</label>
          <textarea id="draftBody" aria-label="Draft body" placeholder="Draft body (Markdown)..."></textarea>
          <div class="row" style="margin-top:8px">
            <button type="button" class="btn primary" onclick="createDraft()">Stage Draft + Run Safety Check</button>
          </div>
        </div>
        <div class="card" style="margin-top:12px">
          <h2>Staged Drafts</h2>
          <div id="draftsList" class="muted">No drafts staged yet.</div>
        </div>
      </section>

      <section id="tab-cadence" class="tab-panel" role="tabpanel" aria-labelledby="tab-btn-cadence" style="display:none" hidden>
        <div class="card">
          <h2>Recurring Staggered Cadences</h2>
          <div id="cadenceList" class="muted">No cadences configured yet.</div>
        </div>
      </section>

      <section id="tab-vault" class="tab-panel" role="tabpanel" aria-labelledby="tab-btn-vault" style="display:none" hidden>
        <div class="card">
          <h2>SHA-256 SQLite FTS5 Vault Search</h2>
          <div class="row" style="margin-bottom:10px">
            <label for="searchQuery" class="sr-only">Search Reddit vault</label>
            <input id="searchQuery" aria-label="Search Reddit vault" placeholder="Search posts, comments, messages, drafts, rules..." style="flex:1 1 180px" onkeydown="if(event.key==='Enter')searchVault()" />
            <button type="button" class="btn primary" onclick="searchVault()">Search</button>
          </div>
          <div id="searchResults" class="muted">Enter a search query above.</div>
        </div>
      </section>

      <section id="tab-hosting" class="tab-panel" role="tabpanel" aria-labelledby="tab-btn-hosting" style="display:none" hidden>
        <div class="card">
          <h2>Hosting, Intranet (LAN) QR &amp; Multi-AI Connect</h2>
          <div id="hostingPanel" class="muted">Loading hosting status...</div>
          <div id="lanQrBox" style="margin-top:12px"></div>
          <h3 style="margin-top:14px">Connect Any AI Host (Hermes, Antigravity, Claude, Codex, OpenClaw, VS Code)</h3>
          <pre>{
  "mcpServers": {
    "roshi-reddit-mcp": {
      "command": "python",
      "args": ["/path/to/roshi-reddit-mcp/bootstrap_mcp.py"]
    }
  }
}</pre>
        </div>
      </section>
    </main>

    <div id="splitRight" class="splitter" role="separator" aria-orientation="vertical" aria-label="Resize right inspector panel" tabindex="0" title="Drag to resize; double-click to reset"></div>

    <aside id="railRight" class="rail-right" aria-label="Connected accounts and ecosystem">
      <div class="card">
        <h3>Connected Accounts</h3>
        <div id="accountsPanel" class="muted">No accounts connected yet.</div>
      </div>
      <div class="card" style="margin-top:10px">
        <h3>Roshi Ecosystem</h3>
        <div id="ecoPanel" class="muted">Checking sibling MCPs...</div>
      </div>
    </aside>
  </div>
</div>

<div id="installModal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="installModalTitle" hidden onclick="if(event.target===this)dismissInstall()">
  <div class="modal">
    <h2 id="installModalTitle" style="margin-top:0;color:var(--gold)">Install Roshi's Reddit Studio</h2>
    <p class="muted">Install as a standalone local desktop app on <strong>https://roshi.reddit.local/</strong> with auto-wake support.</p>
    <div class="row" style="justify-content:flex-end;margin-top:14px">
      <button type="button" class="btn" onclick="dismissInstall()">Not now</button>
      <button type="button" class="btn primary" onclick="triggerInstall()">Install Desktop App</button>
    </div>
  </div>
</div>

<script>
let deferredPrompt = null;
const isCanonicalOrigin = location.protocol === 'https:' && location.hostname.toLowerCase() === 'roshi.reddit.local';

function setLoading(on, msg) {
  const el = document.getElementById('mokugyoLoader');
  el.classList.toggle('active', !!on);
  if (msg) document.getElementById('loaderMsg').textContent = msg;
}
function esc(s) { return String(s || '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }
function switchTab(id, btn, focusTab) {
  document.querySelectorAll('.tab-panel').forEach(p => {
    const active = p.id === 'tab-' + id;
    p.style.display = active ? 'block' : 'none';
    p.hidden = !active;
  });
  document.querySelectorAll('#leftTabList .nav-btn').forEach(b => {
    const active = b === btn || b.dataset.tab === id;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', active ? 'true' : 'false');
    b.setAttribute('tabindex', active ? '0' : '-1');
    if (active && focusTab) b.focus();
  });
}
(function wireLeftTabs() {
  const bar = document.getElementById('leftTabList');
  if (!bar) return;
  bar.addEventListener('keydown', (e) => {
    const tabs = Array.from(bar.querySelectorAll('[role="tab"]'));
    const idx = tabs.indexOf(document.activeElement);
    if (idx === -1) return;
    let nextIdx = -1;
    if (e.key === 'ArrowDown' || e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = tabs.length - 1;
    if (nextIdx >= 0) { e.preventDefault(); switchTab(tabs[nextIdx].dataset.tab, tabs[nextIdx], true); }
  });
})();
function toggleRail(side) {
  const el = document.getElementById(side === 'left' ? 'railLeft' : 'railRight');
  const collapsed = el.classList.toggle('collapsed');
  const b = document.getElementById(side === 'left' ? 'toggleLeftBtn' : 'toggleRightBtn');
  if (b) b.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
}
function toggleTheater() {
  const on = document.body.classList.toggle('theater');
  const b = document.getElementById('toggleTheaterBtn');
  if (b) b.setAttribute('aria-pressed', on ? 'true' : 'false');
}
function toggleFullscreen() {
  if (!document.fullscreenElement) {
    document.body.classList.add('theater');
    document.documentElement.requestFullscreen?.().catch(() => {});
  } else {
    document.exitFullscreen?.().catch(() => {});
  }
}
document.addEventListener('fullscreenchange', () => {
  if (!document.fullscreenElement) document.body.classList.remove('theater');
});
let modalLastFocus = null;
document.addEventListener('keydown', (e) => {
  const m = document.getElementById('installModal');
  if (m && m.classList.contains('open')) {
    if (e.key === 'Escape') { e.preventDefault(); dismissInstall(); return; }
    if (e.key === 'Tab') {
      const f = Array.from(m.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'));
      if (f.length) {
        if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
        else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
      }
      return;
    }
  }
  if (['INPUT','TEXTAREA','SELECT'].includes(document.activeElement?.tagName)) return;
  if (e.key === 't' || e.key === 'T') toggleTheater();
  if (e.key === 'f' || e.key === 'F') toggleFullscreen();
});

// Resizable side splitters with localStorage persistence
function bindSplitter(id, varName, side, defW, minW, maxW) {
  const saved = localStorage.getItem('roshi_reddit_' + varName);
  if (saved) document.documentElement.style.setProperty(varName, saved + 'px');
  const el = document.getElementById(id);
  el.addEventListener('dblclick', () => {
    document.documentElement.style.setProperty(varName, defW + 'px');
    localStorage.setItem('roshi_reddit_' + varName, String(defW));
  });
  el.addEventListener('mousedown', (ev) => {
    ev.preventDefault();
    const onMove = (m) => {
      const w = side === 'left' ? m.clientX : (window.innerWidth - m.clientX);
      const clamped = Math.max(minW, Math.min(maxW, w));
      document.documentElement.style.setProperty(varName, clamped + 'px');
      localStorage.setItem('roshi_reddit_' + varName, String(Math.round(clamped)));
    };
    const onUp = () => { window.removeEventListener('mousemove', onMove); window.removeEventListener('mouseup', onUp); };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  });
}
bindSplitter('splitLeft', '--left-w', 'left', 256, 180, 380);
bindSplitter('splitRight', '--right-w', 'right', 312, 220, 440);

async function api(path, opts) {
  const res = await fetch(path, opts);
  return await res.json();
}

async function refreshAll() {
  setLoading(true, 'Refreshing Roshi Reddit Studio...');
  try {
    const [ov, rules, radar, drafts, cads, host] = await Promise.all([
      api('/api/v1/overview'),
      api('/api/v1/subreddits'),
      api('/api/v1/radar'),
      api('/api/v1/drafts'),
      api('/api/v1/cadences'),
      api('/api/v1/hosting'),
    ]);
    const st = ov.vault || {};
    document.getElementById('statsGrid').innerHTML = [
      ['Accounts', st.accounts || 0],
      ['Subreddits Cached', st.subreddits || 0],
      ['Posts', st.posts || 0],
      ['Comments', st.comments || 0],
      ['Radar Hits', st.radar_opportunities || 0],
      ['Drafts', st.drafts || 0],
    ].map(([k, v]) => `<div class="stat"><div class="k">${esc(k)}</div><div class="v">${v}</div></div>`).join('');

    const an = ov.analytics || {};
    const subs = an.subreddit_breakdown || [];
    document.getElementById('tractionList').innerHTML = subs.length
      ? subs.map(s => `<div class="list-item"><span class="pill gold">r/${esc(s.subreddit)}</span> <span class="pill">Score ${s.total_score}</span> <span class="pill ok">Posts ${s.posts}</span> <span class="pill">Comments ${s.comments}</span> <span class="muted">Avg upvote ratio: ${Math.round((s.avg_upvote_ratio||0)*100)}%</span></div>`).join('')
      : '<div class="muted">No synced posts yet. Sync via TWiN\\'s Bridge, OAuth2, or GDPR export.</div>';

    const pol = ov.policy || {};
    document.getElementById('safetySummary').innerHTML = `
      <div>Subreddit cooldown: <strong>${pol.subreddit_cooldown_hours || 24}h</strong></div>
      <div>Self-promo cap: <strong>${Math.round((pol.max_self_promo_ratio || 0.1)*100)}%</strong> (${pol.self_promo_window_days || 30}d)</div>
      <div>Read-only: <strong>${pol.read_only_mode ? 'ON' : 'OFF'}</strong> | Locked: <strong>${pol.locked ? 'YES' : 'NO'}</strong></div>
    `;

    const accts = ov.accounts || [];
    document.getElementById('accountsPanel').innerHTML = accts.length
      ? accts.map(a => `<div class="list-item"><strong>${esc(a.display_name || a.account_id)}</strong><div class="muted">${esc(a.auth_mode)} · Karma ${a.total_karma || 0} · ${esc(a.status)}</div></div>`).join('')
      : '<div class="muted">No accounts connected yet. Run <code>connect_reddit_browser</code>.</div>';

    const eco = ov.ecosystem || {};
    document.getElementById('ecoPanel').innerHTML = [
      ['Server Manager', eco.server_manager_online],
      ['Agent Board', eco.agent_board_online],
      ['Model Manager', eco.model_manager_online],
      ['Environment', eco.environment_online],
      ['Speech MCP', eco.speech_daemon_online],
    ].map(([n, ok]) => `<div class="row" style="justify-content:space-between;margin-bottom:4px"><span>${esc(n)}</span><span class="pill ${ok?'ok':'muted'}">${ok?'online':'offline'}</span></div>`).join('');

    const subList = rules.subreddits || [];
    document.getElementById('subredditsList').innerHTML = subList.length
      ? subList.map(s => `<div class="list-item"><strong>r/${esc(s.name)}</strong> <span class="pill">${(s.rules||[]).length} rules</span> <span class="pill gold">${(s.flairs||[]).length} flairs</span> ${s.link_flair_required ? '<span class="pill warn">Flair Required</span>' : ''}<div class="muted" style="margin-top:4px">${esc(s.self_promo_policy || s.public_description || 'No self-promo restriction noted.')}</div></div>`).join('')
      : '<div class="muted">No subreddits cached yet.</div>';

    const rList = radar.opportunities || [];
    document.getElementById('radarList').innerHTML = rList.length
      ? rList.map(o => `<div class="list-item"><span class="pill gold">Score ${o.relevance_score}</span><span class="pill">r/${esc(o.subreddit)}</span><strong>${esc(o.title)}</strong><div class="muted" style="margin-top:4px">${esc(o.suggested_angle)}</div></div>`).join('')
      : '<div class="muted">No radar opportunities yet.</div>';

    const dList = drafts.drafts || [];
    document.getElementById('draftsList').innerHTML = dList.length
      ? dList.map(d => {
          const rc = d.rule_check || {};
          const cls = rc.risk_level === 'blocked' ? 'err' : (rc.risk_level === 'caution' ? 'warn' : 'ok');
          return `<div class="list-item"><span class="pill gold">r/${esc(d.subreddit)}</span><span class="pill ${cls}">${esc(rc.risk_level || 'checked')}</span><strong>${esc(d.title || '(comment draft)')}</strong><div class="muted" style="margin-top:4px">${esc((d.body||'').slice(0,220))}</div>${(rc.warnings||[]).length ? '<div class="muted" style="color:var(--warn);margin-top:4px">⚠ ' + esc(rc.warnings.join(' | ')) + '</div>' : ''}</div>`;
        }).join('')
      : '<div class="muted">No drafts staged yet.</div>';

    const cList = cads.cadences || [];
    document.getElementById('cadenceList').innerHTML = cList.length
      ? cList.map(c => `<div class="list-item"><strong>${esc(c.name)}</strong> <span class="pill">${esc(c.slug)}</span> <span class="pill gold">${c.item_count} items</span><div class="muted">${esc((c.weekdays||[]).join(', '))} @ ${esc(c.post_time_local)} ${esc(c.timezone)}</div></div>`).join('')
      : '<div class="muted">No cadences configured yet.</div>';

    const badge = document.getElementById('hostingBadge');
    const isLan = host.mode === 'intranet';
    badge.className = 'badge ' + (isLan ? 'lan' : 'local');
    badge.textContent = isLan ? 'INTRANET (LAN)' : 'LOCAL ONLY';
    document.getElementById('hostingPanel').innerHTML = `
      <div class="row" style="justify-content:space-between">
        <div><strong>Canonical URL:</strong> <a style="color:var(--cyan)" href="${esc(host.canonical_url)}">${esc(host.canonical_url)}</a> · Mode: <strong>${esc(host.mode)}</strong></div>
        <div class="row">
          ${isLan ? '<button class="btn" onclick="setHosting(\\'disable_intranet\\')">Switch to Local Only</button>' : '<button class="btn primary" onclick="setHosting(\\'enable_intranet\\')">Enable Intranet (LAN)</button>'}
        </div>
      </div>
    `;
  } finally {
    setLoading(false);
  }
}

async function inspectSubreddit() {
  const sub = document.getElementById('ruleSubInput').value.trim();
  if (!sub) return;
  setLoading(true, 'Inspecting r/' + sub + ' rules & flairs...');
  try {
    await api('/api/v1/subreddits/inspect', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ subreddit: sub }) });
    await refreshAll();
  } finally { setLoading(false); }
}
async function runRadarScan() {
  const subs = document.getElementById('radarSubs').value.split(',').map(s => s.trim()).filter(Boolean);
  const kws = document.getElementById('radarKws').value.split(',').map(s => s.trim()).filter(Boolean);
  if (!subs.length) return;
  setLoading(true, 'Scanning subreddits with Organic Relevance Radar...');
  try {
    await api('/api/v1/radar/scan', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ subreddits: subs, keywords: kws }) });
    await refreshAll();
  } finally { setLoading(false); }
}
async function createDraft() {
  const payload = {
    subreddit: document.getElementById('draftSub').value.trim(),
    flair_text: document.getElementById('draftFlair').value.trim(),
    kind: document.getElementById('draftKind').value,
    is_self_promo: document.getElementById('draftPromo').checked,
    title: document.getElementById('draftTitle').value.trim(),
    url: document.getElementById('draftUrl').value.trim(),
    body: document.getElementById('draftBody').value.trim(),
  };
  await api('/api/v1/drafts', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(payload) });
  await refreshAll();
}
async function searchVault() {
  const q = document.getElementById('searchQuery').value.trim();
  if (!q) return;
  const res = await api('/api/v1/search?q=' + encodeURIComponent(q));
  const items = res.results || [];
  document.getElementById('searchResults').innerHTML = items.length
    ? items.map(r => `<div class="list-item"><span class="pill gold">${esc(r.record_type)}</span><span class="pill">r/${esc(r.subreddit)}</span><strong>${esc(r.title)}</strong><div class="muted">${esc(r.snippet)}</div></div>`).join('')
    : '<div class="muted">No matches found.</div>';
}
async function setHosting(action) {
  await api('/api/v1/hosting', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ action }) });
  await refreshAll();
}

// Origin-guarded PWA install UX
function openInstallModal() {
  const m = document.getElementById('installModal');
  if (!m) return;
  modalLastFocus = document.activeElement;
  m.hidden = false; m.classList.add('open');
  const f = m.querySelector('button:not([disabled])');
  if (f) f.focus();
}
async function dismissInstall() {
  const m = document.getElementById('installModal');
  if (m) { m.classList.remove('open'); m.hidden = true; }
  if (modalLastFocus && typeof modalLastFocus.focus === 'function') { try { modalLastFocus.focus(); } catch (_) {} }
  modalLastFocus = null;
  await api('/api/v1/app/dismiss-install', { method: 'POST' });
}
async function triggerInstall() {
  if (deferredPrompt) { deferredPrompt.prompt(); await deferredPrompt.userChoice; deferredPrompt = null; }
  await api('/api/v1/app/install', { method: 'POST' });
  const m = document.getElementById('installModal');
  if (m) { m.classList.remove('open'); m.hidden = true; }
  document.getElementById('installAppBtn').style.display = 'none';
}

const STUDIO_LOCALES = ['en','es','fr','de','ja','ko','zh','ar','pt','hi'];
const STUDIO_I18N = {
  en: { skip_main: 'Skip to live Reddit Studio workspace', studio_title: "Roshi's Reddit Studio" },
  es: { skip_main: 'Saltar al espacio de trabajo Reddit', studio_title: 'Estudio Reddit de Roshi' },
  fr: { skip_main: 'Aller à l’espace de travail Reddit', studio_title: 'Studio Reddit de Roshi' },
  de: { skip_main: 'Zum Reddit-Arbeitsbereich springen', studio_title: 'Roshis Reddit Studio' },
  ja: { skip_main: 'Reddit ワークスペースへ移動', studio_title: 'Roshi Reddit スタジオ' },
  ko: { skip_main: 'Reddit 작업 공간으로 건너뛰기', studio_title: 'Roshi Reddit 스튜디오' },
  zh: { skip_main: '跳到 Reddit 工作区', studio_title: 'Roshi Reddit 工作室' },
  ar: { skip_main: 'تخطي إلى مساحة عمل Reddit', studio_title: 'استوديو Reddit من Roshi' },
  pt: { skip_main: 'Ir para o espaço de trabalho Reddit', studio_title: 'Estúdio Reddit da Roshi' },
  hi: { skip_main: 'Reddit कार्यक्षेत्र पर जाएं', studio_title: 'Roshi Reddit स्टूडियो' }
};
function normStudioLoc(t) {
  if (!t) return '';
  const raw = String(t).trim().replace(/_/g, '-');
  try {
    if (typeof Intl !== 'undefined' && typeof Intl.Locale === 'function') {
      const b = (new Intl.Locale(raw)).language.toLowerCase();
      if (STUDIO_LOCALES.includes(b)) return b;
    }
  } catch (_) {}
  const sub = raw.split('-')[0].toLowerCase();
  return STUDIO_LOCALES.includes(sub) ? sub : '';
}
function initStudioLoc() {
  try { const q = normStudioLoc(new URLSearchParams(window.location.search || '').get('lang')); if (q) return q; } catch (_) {}
  try { const sv = normStudioLoc(localStorage.getItem('roshi_locale')); if (sv) return sv; } catch (_) {}
  const arr = [...(Array.isArray(navigator.languages) ? navigator.languages : []), navigator.language].filter(Boolean);
  for (const tag of arr) { const hit = normStudioLoc(tag); if (hit) return hit; }
  return 'en';
}
function applyStudioLoc(code, announce) {
  const l = normStudioLoc(code) || 'en';
  const d = STUDIO_I18N[l] || STUDIO_I18N.en;
  document.documentElement.lang = l;
  document.documentElement.dir = l === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.getAttribute('data-i18n');
    if (k && d[k]) el.textContent = d[k];
  });
  const sel = document.getElementById('studioLangSelect');
  if (sel) sel.value = l;
  if (announce) {
    const st = document.getElementById('studioLiveStatus');
    if (st) st.textContent = 'Language switched to ' + l;
  }
}
applyStudioLoc(initStudioLoc(), false);
const langSel = document.getElementById('studioLangSelect');
if (langSel) {
  langSel.addEventListener('change', () => {
    applyStudioLoc(langSel.value, true);
    try { localStorage.setItem('roshi_locale', langSel.value); } catch (_) {}
  });
}

if (isCanonicalOrigin && 'serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').catch(() => {});
  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredPrompt = e;
    document.getElementById('installAppBtn').style.display = 'inline-block';
  });
}

refreshAll();
</script>
</body>
</html>
"""


def _make_handler(vault: RedditVault, port_box: list[int]):
    api_client = RedditOAuthClient(vault=vault)
    browser = RedditBrowserController(vault=vault)

    def _cur_port() -> int:
        return int(port_box[0])

    class RedditStudioHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, data: Any, status: int = 200) -> None:
            body = json.dumps(data, indent=2, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, data: bytes, content_type: str, status: int = 200) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2_000_000))
            try:
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except Exception:
                return {}

        def _check_auth(self, *, host_only: bool = False) -> bool:
            client_ip = self.client_address[0] if self.client_address else ""
            if host_only and not is_loopback_request(client_ip, self.headers):
                self._send_json({"error": "Host-only action blocked from LAN client."}, status=403)
                return False
            ok, reason = authorize_request(client_ip, self.headers, state_dir=vault.config_dir)
            if not ok:
                self._send_json({"error": reason}, status=403)
                return False
            return True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/api/v1/health":
                self._send_json({"status": "ok", "service_id": SERVICE_ID, "version": __version__, "canonical_url": f"{CANONICAL_URL}/"})
                return
            if path == "/manifest.webmanifest":
                self._send_bytes(json.dumps(build_web_manifest()).encode("utf-8"), "application/manifest+json")
                return
            if path == "/sw.js":
                self._send_bytes(SERVICE_WORKER_JS.encode("utf-8"), "application/javascript; charset=utf-8")
                return
            if path.startswith("/assets/"):
                fname = Path(path[len("/assets/"):]).name
                fp = ASSETS_DIR / fname
                if fp.is_file():
                    ctype, _ = mimetypes.guess_type(str(fp))
                    self._send_bytes(fp.read_bytes(), ctype or "application/octet-stream")
                    return
                self._send_json({"error": "Asset not found"}, status=404)
                return

            if not self._check_auth():
                return

            if path in ("/", "/index.html"):
                self._send_bytes(STUDIO_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/api/v1/overview":
                self._send_json(
                    {
                        "service_id": SERVICE_ID,
                        "service_name": SERVICE_NAME,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                        "supported_surfaces": list(SUPPORTED_SURFACES),
                        "vault": vault.get_stats(),
                        "accounts": vault.list_accounts(),
                        "analytics": vault.get_analytics_summary(limit=20),
                        "policy": load_policy(vault.config_dir).to_dict(),
                        "browser": get_browser_diagnostics(),
                        "ecosystem": get_ecosystem_status(),
                    }
                )
                return
            if path == "/api/v1/subreddits":
                self._send_json({"subreddits": vault.list_subreddits(limit=100)})
                return
            if path == "/api/v1/posts":
                sub = (qs.get("subreddit") or [None])[0]
                self._send_json({"posts": vault.list_posts(subreddit=sub, limit=100)})
                return
            if path == "/api/v1/radar":
                sub = (qs.get("subreddit") or [None])[0]
                self._send_json({"opportunities": vault.list_radar_opportunities(subreddit=sub, limit=100)})
                return
            if path == "/api/v1/drafts":
                self._send_json({"drafts": vault.list_drafts(limit=100)})
                return
            if path == "/api/v1/cadences":
                self._send_json({"cadences": vault.list_cadences()})
                return
            if path == "/api/v1/watch-rules":
                self._send_json({"watch_rules": vault.list_watch_rules()})
                return
            if path == "/api/v1/search":
                q = (qs.get("q") or [""])[0]
                self._send_json({"results": vault.search(q, limit=50)})
                return
            if path == "/api/v1/hosting":
                self._send_json(get_hosting_status(state_dir=vault.config_dir, port=_cur_port()))
                return
            if path == "/api/v1/app/status":
                self._send_json(get_app_install_status(state_dir=vault.config_dir))
                return
            self._send_json({"error": f"Not found: {path}"}, status=404)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._read_json()

            if path == "/api/v1/hosting":
                if not self._check_auth(host_only=True):
                    return
                act = str(body.get("action") or "status").strip().lower().replace("-", "_")
                if act == "enable_intranet":
                    self._send_json(enable_intranet(state_dir=vault.config_dir, require_auth=bool(body.get("require_auth", True)), port=_cur_port()))
                elif act == "disable_intranet":
                    self._send_json(disable_intranet(state_dir=vault.config_dir, port=_cur_port()))
                elif act == "rotate_token":
                    self._send_json(rotate_token(state_dir=vault.config_dir, port=_cur_port()))
                else:
                    self._send_json(get_hosting_status(state_dir=vault.config_dir, port=_cur_port()))
                return

            if path == "/api/v1/app/open":
                if not self._check_auth(host_only=True):
                    return
                self._send_json(open_dashboard_window(port=_cur_port(), url_path=str(body.get("url_path") or "/")))
                return
            if path == "/api/v1/app/install":
                if not self._check_auth(host_only=True):
                    return
                self._send_json(mark_app_install_state(installed=True, state_dir=vault.config_dir))
                return
            if path == "/api/v1/app/dismiss-install":
                if not self._check_auth(host_only=True):
                    return
                self._send_json(mark_app_install_state(dismissed=True, state_dir=vault.config_dir))
                return

            if not self._check_auth(host_only=True):
                return

            if path == "/api/v1/subreddits/inspect":
                sub = str(body.get("subreddit") or "").strip()
                res = inspect_subreddit_rules(
                    sub,
                    vault,
                    api_client=api_client,
                    browser_controller=browser,
                    force_refresh=bool(body.get("force_refresh", False)),
                )
                self._send_json(res)
                return
            if path == "/api/v1/radar/scan":
                res = scan_organic_radar(
                    subreddits=list(body.get("subreddits") or []),
                    keywords=list(body.get("keywords") or []),
                    vault=vault,
                    api_client=api_client,
                    browser_controller=browser,
                    use_vault_only=bool(body.get("use_vault_only", False)),
                )
                self._send_json(res)
                return
            if path == "/api/v1/watch-rules/run":
                self._send_json(run_enabled_watch_rules(vault, api_client=api_client, browser_controller=browser, use_vault_only=bool(body.get("use_vault_only", False))))
                return
            if path == "/api/v1/drafts":
                draft = vault.create_draft(
                    subreddit=str(body.get("subreddit") or ""),
                    kind=str(body.get("kind") or "self"),
                    title=str(body.get("title") or ""),
                    body=str(body.get("body") or ""),
                    url=str(body.get("url") or ""),
                    flair_text=str(body.get("flair_text") or ""),
                    is_self_promo=bool(body.get("is_self_promo", False)),
                )
                self._send_json({"draft": draft}, status=HTTPStatus.CREATED)
                return
            if path == "/api/v1/cadences/plan":
                slug = str(body.get("slug") or "")
                self._send_json(plan_and_enqueue_cadence(vault, slug=slug, dry_run=True))
                return

            self._send_json({"error": f"Not found: {path}"}, status=404)

    def _lan_state(_handler: Any) -> dict[str, Any]:
        cfg = load_hosting_config(vault.config_dir)
        return {
            "intranet_enabled": cfg.get("mode") == "intranet",
            "require_auth": bool(cfg.get("require_auth", True)),
            "bearer_token": str(cfg.get("bearer_token") or ""),
            "port": int(port_box[0]),
        }

    return wrap_handler_with_lan_share(
        RedditStudioHandler,
        service_name=SERVICE_NAME,
        local_hostname=CANONICAL_HOSTNAME,
        get_state_fn=_lan_state,
    )


def create_dashboard_server(
    *,
    vault: RedditVault | None = None,
    port: int = DEFAULT_DASHBOARD_PORT,
    host: str | None = None,
) -> tuple[ThreadingHTTPServer, int]:
    v = vault or RedditVault()
    cfg = load_hosting_config(v.config_dir)
    bind_host = host or ("0.0.0.0" if cfg.get("mode") == "intranet" else "127.0.0.1")
    port_box = [int(port)]
    handler = _make_handler(v, port_box)
    server, actual_port, _fell_back = bind_http_server_with_fallback(
        ThreadingHTTPServer,
        bind_host,
        int(port),
        handler,
    )
    port_box[0] = actual_port
    return server, actual_port


def serve_dashboard(*, port: int = DEFAULT_DASHBOARD_PORT, host: str | None = None) -> None:
    vault = RedditVault()
    server, actual_port = create_dashboard_server(vault=vault, port=port, host=host)
    cfg = load_hosting_config(vault.config_dir)
    register_with_server_manager(
        port=actual_port,
        expected_exposure="intranet" if cfg.get("mode") == "intranet" else "local_only",
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
