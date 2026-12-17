---
name: roshi-reddit-mcp
description: 100% local Reddit MCP powered by TWiN's Bridge MV3 — Subreddit Rules & Flair Inspector, Organic Relevance Radar, Karma & Traction Analytics, Multi-Account SHA-256 SQLite FTS5 Vault, Staged Drafts & Staggered Cadence Queue, DPAPI-encrypted Official Reddit OAuth2 API, Offline GDPR Data Export Importer, and dry-run-safe Studio dashboard (`https://roshi.reddit.local/`). Use when connecting Reddit via TWiN's Bridge, inspecting subreddit rules/flairs, scanning subreddits for organic discussions, checking cooldown/self-promo guardrails, staging Reddit drafts/cadences, or analyzing karma & post traction.
---

# Roshi's Reddit MCP (`roshi-reddit-mcp`)

100% local-first Reddit integration for **Hermes**, **Antigravity**, **Claude Code**, **OpenAI Codex**, **OpenClaw**, **goose**, **Cline**, **Continue**, **VS Code**, and standalone CLI/HTTP workflows.

## 1. Connect & Diagnostics
- `reddit_doctor()` — Verify TWiN's Bridge readiness, vault stats, privacy/cooldown policy, hosting mode, and Roshi ecosystem services.
- `connect_reddit_browser(surface="home")` — Focus-safe (`activate=False`) DOM session detection via TWiN's Bridge MV3 (`www.reddit.com` / `old.reddit.com` — works cleanly even when direct `/api/me.json` returns `403`).
- `store_reddit_api_credentials(...)` & `verify_reddit_api_account(account_id)` — Optional DPAPI-encrypted Official Reddit OAuth2 API setup.
- `import_reddit_gdpr_export(source_path)` — Offline import of Reddit GDPR Data Export `.zip` / CSV folders.

## 2. Subreddit Rules, Organic Radar & Anti-Spam Guardrails
- `get_subreddit_rules(subreddit)` — Fetch and cache subreddit rules, required flairs, submission type constraints, self-promotion policies, and min karma/age hints before drafting.
- `scan_organic_radar(subreddits=[...], keywords=[...])` — Score recent subreddit discussions (0–100) for authentic, helpful participation without spamming; optionally notify `roshi-agent-board-mcp` (`https://roshi.board.local/`).
- `check_posting_safety(subreddit, title=..., is_self_promo=...)` — Check per-subreddit cooldowns, global cooldown, duplicate posts, cached rules/flairs, and Reddit's organic-to-self-promo ratio (default max 10% over 30d).

## 3. Dry-Run-Safe Publishing, Drafts & Staggered Cadences
- `manage_drafts(action="create"|"list"|"update"|"delete", ...)` — Stage text, link, image, video, gallery, crosspost, or comment drafts with automatic safety/rule badges.
- `manage_cadence(action="create"|"add_item"|"plan"|"enqueue", ...)` — Schedule timezone-aware multi-subreddit rollouts honoring per-subreddit minimum gap (`min_subreddit_gap_hours`, default 48h).
- `submit_reddit_post(...)`, `comment_on_reddit(...)`, `send_reddit_dm(...)` — Always default to `dry_run=True`; require explicit user review and `dry_run=False, confirm=True`.

## 4. Vault Search, Analytics & Local-Only / Intranet Hosting
- `search_reddit_vault(query)` / `get_analytics_summary()` / `export_reddit_archive()` — FTS5 search, karma/upvote-ratio traction breakdown, and SHA-256 verified export packs.
- `open_dashboard()` / `manage_hosting(action="status"|"enable_intranet"|"disable_intranet"|"rotate_token")` — Launch Roshi's Reddit Studio at `https://roshi.reddit.local/` (`local_only` by default; opt-in LAN with Bearer auth & offline QR).
