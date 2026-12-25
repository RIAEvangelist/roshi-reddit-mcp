<!-- mcp-name: io.github.RIAEvangelist/roshi-reddit-mcp -->

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-reddit-mcp/">
    <img src="assets/roshi-reddit-mcp-header.png" alt="Roshi's Reddit MCP — Powered by TWiN's Bridge MV3" width="100%" />
  </a>
</p>

<h1 align="center">Roshi's Reddit MCP</h1>

<p align="center">
  <strong>100% Local-First Reddit MCP Powered by TWiN's Bridge MV3</strong><br/>
  Subreddit Rules &amp; Flair Inspector · Organic Relevance Radar · Anti-Spam Cooldown Guardrails · Multi-Account Vault · Drafts &amp; Staggered Cadence · Karma &amp; Traction Analytics · Official OAuth2 API · Offline GDPR Importer · SHA-256 FTS5 Vault
</p>

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-reddit-mcp/"><strong>Documentation Site</strong></a> ·
  <a href="https://riaevangelist.github.io/roshi-reddit-mcp/surfaces.html">Surfaces &amp; Radar</a> ·
  <a href="https://riaevangelist.github.io/roshi-reddit-mcp/tools.html">MCP Tools &amp; CLI</a> ·
  <a href="https://riaevangelist.github.io/roshi-reddit-mcp/security.html">Privacy &amp; Safety</a> ·
  <a href="https://roshi.thewizardnexus.com/"><strong>Roshi Storefront</strong></a> &middot;
  <a href="https://thewizardnexus.com/"><strong>The Wizard Nexus</strong></a> &middot;
  <a href="https://github.com/RIAEvangelist/roshi-reddit-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-d4a853?style=flat-square" alt="Version 0.1.0" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square" alt="Python >=3.10" />
  <img src="https://img.shields.io/badge/MCP-2.x-d4a853?style=flat-square" alt="MCP 2.x" />
  <img src="https://img.shields.io/badge/AI%20Hosts-Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20OpenClaw%20%7C%20VS%20Code-0e192c?style=flat-square" alt="Multi-AI Hosts" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-34d399?style=flat-square" alt="Windows | macOS | Linux" />
  <img src="https://img.shields.io/badge/license-MIT-94a3b8?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <strong>Available On:</strong>
  <a href="https://github.com/RIAEvangelist/roshi-reddit-mcp">GitHub</a> ·
  <a href="https://pypi.org/project/roshi-reddit-mcp/">PyPI</a> ·
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-reddit-mcp">Official MCP Registry</a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-reddit-mcp">Glama Directory</a>
</p>


<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-reddit-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-reddit-mcp/badge" alt="Roshi's Reddit MCP on Glama" />
  </a>
</p>

> **100% Local-First Notice:** `roshi-reddit-mcp` is designed to be **installed and run locally on your own machine, device, or private server** — never a cloud SaaS. All encrypted OAuth2 tokens, SQLite FTS5 vaults, subreddit rule caches, organic radar hits, drafts, and SHA-256 archive bundles stay strictly on hardware you control (`%LOCALAPPDATA%\TWiN\Roshi-MCP\reddit\` on Windows, `~/Library/Application Support/TWiN/Roshi-MCP/reddit/` on macOS, `~/.local/share/TWiN/Roshi-MCP/reddit/` on Linux). Optional Intranet (LAN) Studio access is strictly opt-in, read-only for LAN clients, with Bearer authentication and offline QR pairing.

---

## Reddit Capability & Safety Coverage

| Capability | TWiN's Bridge MV3 (Live Browser) | Official Reddit OAuth2 API (Opt-In) | Offline GDPR Export Importer | Safety & Guardrails |
|---|---|---|---|---|
| **Subreddit Rules & Flairs** | Same-origin fetch + `shreddit` DOM rule/flair extraction | `/r/<sub>/about.json`, `rules.json`, `link_flair_v2.json` | `subscribed_subreddits.csv` | Extracts self-promo rules, required flairs, min karma & account age |
| **Organic Relevance Radar** | Live `new`/`hot`/`rising` DOM scans | OAuth2/JSON listing scans | Vault-cached scans | Deterministic 0–100 relevance scoring, exclusion filters, Agent Board alerts |
| **Posts, Comments & DMs** | Focus-safe (`activate=False`) DOM session + native composer | `/api/submit`, `/api/comment`, `/api/v1/me` | `posts.csv`, `comments.csv`, `messages.csv`, `chat_history.csv` | Mandatory `dry_run=True` + `confirm=True`, per-subreddit cooldown & 10:1 self-promo guard |
| **Drafts & Staggered Cadence** | Review & stage in Studio (`https://roshi.reddit.local/`) | Dry-run validation before submit | Exportable in SHA-256 archive | 300-char title check, media check, per-subreddit gap enforcement (`>= 48h`) |
| **Traction & Karma Analytics** | Live feed & score snapshots | `/api/v1/me` karma snapshots | Historical archive ingestion | Per-subreddit karma breakdown, upvote ratios, self-promo ratio monitor |

---

## Quick Start

### 1. Install Locally
```bash
git clone https://github.com/RIAEvangelist/roshi-reddit-mcp.git
cd roshi-reddit-mcp
pip install -e .
```

### 2. Connect to Any AI Host (Hermes, Antigravity, Claude Code, Codex, OpenClaw, goose, Cline, VS Code)
```json
{
  "mcpServers": {
    "roshi-reddit-mcp": {
      "command": "python",
      "args": ["/path/to/roshi-reddit-mcp/bootstrap_mcp.py"]
    }
  }
}
```

### 3. Standalone CLI & Studio Dashboard
```bash
roshi-reddit-cli doctor
roshi-reddit-cli connect
roshi-reddit-cli rules LocalLLaMA
roshi-reddit-cli radar --subreddits LocalLLaMA,mcp,selfhosted --keywords "local ai,mcp,benchmark"
roshi-reddit-cli safety LocalLLaMA --title "Benchmarked local models with open-source eval harness" --self-promo
roshi-reddit-cli import ~/Downloads/reddit-gdpr-export.zip
roshi-reddit-cli search "local mcp"
roshi-reddit-cli hosting open-dashboard
roshi-reddit-cli policy lock
```

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

The documentation site and local status/intranet UI ([`site/i18n.js`](site/i18n.js), [`reddit_mcp/dashboard.py`](reddit_mcp/dashboard.py), [`reddit_mcp/hosting.py`](reddit_mcp/hosting.py), [`reddit_mcp/lan_share.py`](reddit_mcp/lan_share.py)) provide accessible, localized interfaces:
- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/status announcements, responsive mobile layouts, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `fr`, `de`, `ja`, `ko`, `zh`, `ar` (RTL `dir="rtl"`), `pt`, `hi`.

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Reddit MCP** (`v0.1.0`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first Reddit archive, subreddit safety, and human-gated cadence ecosystem:
- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) | **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) | **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) | **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Documentation Site:** [https://riaevangelist.github.io/roshi-reddit-mcp/](https://riaevangelist.github.io/roshi-reddit-mcp/)

## License

MIT License. See [LICENSE](LICENSE). Commercial storefront and ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
