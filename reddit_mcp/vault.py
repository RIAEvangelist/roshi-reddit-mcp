"""Local SHA-256 SQLite FTS5 Vault for Roshi's Reddit MCP.

Stores multi-account profiles, subreddits + cached rules/flairs, posts & crossposts,
nested comments, DMs & Reddit Chat messages, saved items, Organic Relevance Radar
opportunities, staged drafts, watch rules, recurring cadence series/slots, karma &
traction analytics snapshots, and an immutable audit log.

Non-destructive chain-of-custody & community safety:
  - Updates preserve `original_text` and append changes to `edit_history`.
  - Enforces `RedditPolicy` ignore lists and redaction rules on every read/search/export.
  - Evaluates per-subreddit cooldowns, global post cooldown, self-promo ratios, duplicate
    post checks, and cached subreddit rule/flair compliance before outbound submission.
  - Exports SHA-256 verified archive bundles (`SUMMARY.md`, `vault.json`, `posts.csv`,
    `comments.csv`, `MANIFEST_SHA256.json`).
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, get_default_exports_dir, get_default_vault_dir
from .policy import RedditPolicy, load_policy, normalize_subreddit, normalize_username
from .watch_delta import (
    compute_item_signature,
    compute_surface_signature,
    default_delta_snapshot_path,
    diff_delta_snapshots,
    load_delta_snapshots,
    make_auto_star_meta,
    maybe_register_emissary_cadence,
    maybe_star_conversation,
    save_delta_snapshots,
    should_unstar_for_rule,
)


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _utc_ts() -> float:
    return dt.datetime.now(dt.timezone.utc).timestamp()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_iso_ts(value: str | float | int | None) -> float:
    if value is None or value == "":
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    raw = str(value).strip()
    if not raw:
        return 0.0
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.timestamp()
    except ValueError:
        return 0.0


class RedditVault:
    """Thread-safe SQLite FTS5 vault for Reddit accounts, rules, radar, drafts, and traction."""

    def __init__(self, vault_dir: Path | None = None, *, config_dir: Path | None = None) -> None:
        self.vault_dir = ensure_private_dir(Path(vault_dir or get_default_vault_dir()))
        self.config_dir = Path(config_dir) if config_dir else get_default_config_dir()
        self.db_path = self.vault_dir / "reddit_vault.db"
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=20.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    auth_mode TEXT NOT NULL,
                    username TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    user_id TEXT DEFAULT '',
                    link_karma INTEGER DEFAULT 0,
                    comment_karma INTEGER DEFAULT 0,
                    account_created_utc REAL DEFAULT 0,
                    profile_directory TEXT DEFAULT '',
                    browser TEXT DEFAULT '',
                    status TEXT DEFAULT 'connected',
                    meta_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS subreddits (
                    name TEXT PRIMARY KEY,
                    display_name TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    public_description TEXT DEFAULT '',
                    subscribers INTEGER DEFAULT 0,
                    active_users INTEGER DEFAULT 0,
                    over18 INTEGER DEFAULT 0,
                    submission_type TEXT DEFAULT 'any',
                    allow_images INTEGER DEFAULT 1,
                    allow_videos INTEGER DEFAULT 1,
                    allow_polls INTEGER DEFAULT 1,
                    allow_crossposts INTEGER DEFAULT 1,
                    link_flair_enabled INTEGER DEFAULT 0,
                    link_flair_required INTEGER DEFAULT 0,
                    min_account_age_days INTEGER DEFAULT 0,
                    min_karma INTEGER DEFAULT 0,
                    self_promo_policy TEXT DEFAULT '',
                    rules_json TEXT DEFAULT '[]',
                    flairs_json TEXT DEFAULT '[]',
                    is_subscribed INTEGER DEFAULT 0,
                    is_moderator INTEGER DEFAULT 0,
                    fetched_at TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS posts (
                    post_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    subreddit TEXT DEFAULT '',
                    surface TEXT DEFAULT 'home',
                    author TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history TEXT DEFAULT '[]',
                    url TEXT DEFAULT '',
                    permalink TEXT DEFAULT '',
                    flair_text TEXT DEFAULT '',
                    flair_id TEXT DEFAULT '',
                    kind TEXT DEFAULT 'self',
                    is_self INTEGER DEFAULT 1,
                    is_self_promo INTEGER DEFAULT 0,
                    score INTEGER DEFAULT 0,
                    upvote_ratio REAL DEFAULT 1.0,
                    num_comments INTEGER DEFAULT 0,
                    crosspost_parent TEXT DEFAULT '',
                    created_utc REAL DEFAULT 0,
                    posted_at TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    content_sha256 TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS comments (
                    comment_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    post_id TEXT DEFAULT '',
                    parent_id TEXT DEFAULT '',
                    subreddit TEXT DEFAULT '',
                    author TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history TEXT DEFAULT '[]',
                    permalink TEXT DEFAULT '',
                    score INTEGER DEFAULT 0,
                    is_submitter INTEGER DEFAULT 0,
                    is_self_promo INTEGER DEFAULT 0,
                    created_utc REAL DEFAULT 0,
                    posted_at TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    content_sha256 TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    kind TEXT DEFAULT 'dm',
                    conversation_id TEXT DEFAULT '',
                    author TEXT DEFAULT '',
                    recipient TEXT DEFAULT '',
                    subreddit TEXT DEFAULT '',
                    subject TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history TEXT DEFAULT '[]',
                    is_unread INTEGER DEFAULT 0,
                    created_utc REAL DEFAULT 0,
                    sent_at TEXT DEFAULT '',
                    content_sha256 TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS saved_items (
                    item_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    item_kind TEXT DEFAULT 'post',
                    subreddit TEXT DEFAULT '',
                    author TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    permalink TEXT DEFAULT '',
                    saved_at TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS radar_opportunities (
                    opportunity_id TEXT PRIMARY KEY,
                    subreddit TEXT DEFAULT '',
                    post_id TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    body_excerpt TEXT DEFAULT '',
                    author TEXT DEFAULT '',
                    permalink TEXT DEFAULT '',
                    score INTEGER DEFAULT 0,
                    num_comments INTEGER DEFAULT 0,
                    upvote_ratio REAL DEFAULT 1.0,
                    created_utc REAL DEFAULT 0,
                    relevance_score REAL DEFAULT 0.0,
                    matched_keywords_json TEXT DEFAULT '[]',
                    suggested_angle TEXT DEFAULT '',
                    rule_status TEXT DEFAULT 'unknown',
                    status TEXT DEFAULT 'new',
                    detected_at TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS drafts (
                    draft_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    subreddit TEXT DEFAULT '',
                    kind TEXT DEFAULT 'self',
                    title TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    url TEXT DEFAULT '',
                    media_paths_json TEXT DEFAULT '[]',
                    flair_id TEXT DEFAULT '',
                    flair_text TEXT DEFAULT '',
                    target_id TEXT DEFAULT '',
                    is_self_promo INTEGER DEFAULT 0,
                    rule_check_json TEXT DEFAULT '{}',
                    status TEXT DEFAULT 'draft',
                    scheduled_for TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS cadences (
                    cadence_id TEXT PRIMARY KEY,
                    slug TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    subreddits_json TEXT DEFAULT '[]',
                    weekdays_json TEXT DEFAULT '["tue","thu"]',
                    post_time_local TEXT DEFAULT '09:30',
                    timezone TEXT DEFAULT 'America/Chicago',
                    min_subreddit_gap_hours REAL DEFAULT 48.0,
                    status TEXT DEFAULT 'active',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS cadence_items (
                    item_id TEXT PRIMARY KEY,
                    cadence_id TEXT NOT NULL,
                    seq INTEGER DEFAULT 1,
                    subreddit TEXT DEFAULT '',
                    kind TEXT DEFAULT 'self',
                    title TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    url TEXT DEFAULT '',
                    media_paths_json TEXT DEFAULT '[]',
                    flair_id TEXT DEFAULT '',
                    flair_text TEXT DEFAULT '',
                    is_self_promo INTEGER DEFAULT 0,
                    scheduled_for TEXT DEFAULT '',
                    status TEXT DEFAULT 'staged',
                    published_post_id TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}',
                    FOREIGN KEY (cadence_id) REFERENCES cadences(cadence_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS watch_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    subreddits_json TEXT DEFAULT '[]',
                    keywords_json TEXT DEFAULT '[]',
                    exclude_keywords_json TEXT DEFAULT '[]',
                    min_score INTEGER DEFAULT 1,
                    max_age_hours REAL DEFAULT 48.0,
                    notify_board INTEGER DEFAULT 1,
                    notify_speech INTEGER DEFAULT 0,
                    enabled INTEGER DEFAULT 1,
                    last_run_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS karma_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    username TEXT DEFAULT '',
                    link_karma INTEGER DEFAULT 0,
                    comment_karma INTEGER DEFAULT 0,
                    total_karma INTEGER DEFAULT 0,
                    post_count INTEGER DEFAULT 0,
                    comment_count INTEGER DEFAULT 0,
                    avg_upvote_ratio REAL DEFAULT 1.0,
                    captured_at TEXT NOT NULL,
                    meta_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    actor TEXT DEFAULT 'mcp',
                    details_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
                    record_type,
                    record_id,
                    subreddit,
                    author,
                    title,
                    body
                );
                """
            )

    def _policy(self) -> RedditPolicy:
        return load_policy(self.config_dir)

    def _index_fts(
        self,
        conn: sqlite3.Connection,
        *,
        record_type: str,
        record_id: str,
        subreddit: str = "",
        author: str = "",
        title: str = "",
        body: str = "",
    ) -> None:
        conn.execute(
            "DELETE FROM vault_fts WHERE record_type = ? AND record_id = ?",
            (record_type, record_id),
        )
        conn.execute(
            "INSERT INTO vault_fts(record_type, record_id, subreddit, author, title, body) VALUES (?, ?, ?, ?, ?, ?)",
            (record_type, record_id, subreddit, author, title, body),
        )

    def log_audit(self, event_type: str, details: dict[str, Any] | None = None, *, actor: str = "mcp") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_log(event_id, event_type, actor, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (
                    f"aud_{uuid.uuid4().hex[:12]}",
                    str(event_type),
                    str(actor),
                    json.dumps(details or {}, default=str),
                    _utc_now(),
                ),
            )

    # ------------------------------------------------------------------
    # Accounts (multi-account support)
    # ------------------------------------------------------------------
    def upsert_account(
        self,
        *,
        account_id: str,
        auth_mode: str,
        username: str = "",
        display_name: str = "",
        user_id: str = "",
        link_karma: int = 0,
        comment_karma: int = 0,
        account_created_utc: float = 0.0,
        profile_directory: str = "",
        browser: str = "",
        status: str = "connected",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        uname = normalize_username(username)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO accounts (
                    account_id, auth_mode, username, display_name, user_id,
                    link_karma, comment_karma, account_created_utc,
                    profile_directory, browser, status, meta_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_id) DO UPDATE SET
                    auth_mode=excluded.auth_mode,
                    username=CASE WHEN excluded.username != '' THEN excluded.username ELSE accounts.username END,
                    display_name=CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE accounts.display_name END,
                    user_id=CASE WHEN excluded.user_id != '' THEN excluded.user_id ELSE accounts.user_id END,
                    link_karma=CASE WHEN excluded.link_karma > 0 THEN excluded.link_karma ELSE accounts.link_karma END,
                    comment_karma=CASE WHEN excluded.comment_karma > 0 THEN excluded.comment_karma ELSE accounts.comment_karma END,
                    account_created_utc=CASE WHEN excluded.account_created_utc > 0 THEN excluded.account_created_utc ELSE accounts.account_created_utc END,
                    profile_directory=CASE WHEN excluded.profile_directory != '' THEN excluded.profile_directory ELSE accounts.profile_directory END,
                    browser=CASE WHEN excluded.browser != '' THEN excluded.browser ELSE accounts.browser END,
                    status=excluded.status,
                    meta_json=excluded.meta_json,
                    updated_at=excluded.updated_at
                """,
                (
                    account_id,
                    auth_mode,
                    uname,
                    display_name or (f"u/{uname}" if uname else account_id),
                    user_id,
                    int(link_karma),
                    int(comment_karma),
                    float(account_created_utc),
                    profile_directory,
                    browser,
                    status,
                    json.dumps(meta or {}, default=str),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
        return self._row_to_account(row)

    def _row_to_account(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        d["total_karma"] = int(d.get("link_karma") or 0) + int(d.get("comment_karma") or 0)
        return d

    def list_accounts(self) -> list[dict[str, Any]]:
        pol = self._policy()
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM accounts ORDER BY updated_at DESC").fetchall()
        return [
            self._row_to_account(r)
            for r in rows
            if not pol.is_account_ignored(r["account_id"]) and not pol.is_user_ignored(r["username"])
        ]

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        pol = self._policy()
        if pol.is_account_ignored(account_id):
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
            if row is None:
                uname = normalize_username(account_id)
                row = conn.execute("SELECT * FROM accounts WHERE username = ?", (uname,)).fetchone()
        if row is None:
            return None
        if pol.is_account_ignored(row["account_id"]) or pol.is_user_ignored(row["username"]):
            return None
        return self._row_to_account(row)

    # ------------------------------------------------------------------
    # Subreddits, Rules & Flairs
    # ------------------------------------------------------------------
    def upsert_subreddit(
        self,
        *,
        name: str,
        display_name: str = "",
        title: str = "",
        public_description: str = "",
        subscribers: int = 0,
        active_users: int = 0,
        over18: bool = False,
        submission_type: str = "any",
        allow_images: bool = True,
        allow_videos: bool = True,
        allow_polls: bool = True,
        allow_crossposts: bool = True,
        link_flair_enabled: bool = False,
        link_flair_required: bool = False,
        min_account_age_days: int = 0,
        min_karma: int = 0,
        self_promo_policy: str = "",
        rules: list[dict[str, Any]] | None = None,
        flairs: list[dict[str, Any]] | None = None,
        is_subscribed: bool | None = None,
        is_moderator: bool | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        slug = normalize_subreddit(name)
        if not slug:
            raise ValueError("Subreddit name is required")
        pol = self._policy()
        if pol.is_subreddit_ignored(slug):
            return {"ignored": True, "name": slug}
        now = _utc_now()
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM subreddits WHERE name = ?", (slug,)).fetchone()
            sub_flag = int(is_subscribed) if is_subscribed is not None else (int(existing["is_subscribed"]) if existing else 0)
            mod_flag = int(is_moderator) if is_moderator is not None else (int(existing["is_moderator"]) if existing else 0)
            rules_val = json.dumps(rules, default=str) if rules is not None else (existing["rules_json"] if existing else "[]")
            flairs_val = json.dumps(flairs, default=str) if flairs is not None else (existing["flairs_json"] if existing else "[]")
            conn.execute(
                """
                INSERT INTO subreddits (
                    name, display_name, title, public_description, subscribers, active_users,
                    over18, submission_type, allow_images, allow_videos, allow_polls,
                    allow_crossposts, link_flair_enabled, link_flair_required,
                    min_account_age_days, min_karma, self_promo_policy, rules_json, flairs_json,
                    is_subscribed, is_moderator, fetched_at, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    display_name=CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE subreddits.display_name END,
                    title=CASE WHEN excluded.title != '' THEN excluded.title ELSE subreddits.title END,
                    public_description=CASE WHEN excluded.public_description != '' THEN excluded.public_description ELSE subreddits.public_description END,
                    subscribers=CASE WHEN excluded.subscribers > 0 THEN excluded.subscribers ELSE subreddits.subscribers END,
                    active_users=CASE WHEN excluded.active_users > 0 THEN excluded.active_users ELSE subreddits.active_users END,
                    over18=excluded.over18,
                    submission_type=excluded.submission_type,
                    allow_images=excluded.allow_images,
                    allow_videos=excluded.allow_videos,
                    allow_polls=excluded.allow_polls,
                    allow_crossposts=excluded.allow_crossposts,
                    link_flair_enabled=excluded.link_flair_enabled,
                    link_flair_required=excluded.link_flair_required,
                    min_account_age_days=excluded.min_account_age_days,
                    min_karma=excluded.min_karma,
                    self_promo_policy=CASE WHEN excluded.self_promo_policy != '' THEN excluded.self_promo_policy ELSE subreddits.self_promo_policy END,
                    rules_json=excluded.rules_json,
                    flairs_json=excluded.flairs_json,
                    is_subscribed=excluded.is_subscribed,
                    is_moderator=excluded.is_moderator,
                    fetched_at=excluded.fetched_at,
                    meta_json=excluded.meta_json
                """,
                (
                    slug,
                    display_name or f"r/{slug}",
                    title,
                    public_description,
                    int(subscribers),
                    int(active_users),
                    int(over18),
                    submission_type or "any",
                    int(allow_images),
                    int(allow_videos),
                    int(allow_polls),
                    int(allow_crossposts),
                    int(link_flair_enabled),
                    int(link_flair_required),
                    int(min_account_age_days),
                    int(min_karma),
                    self_promo_policy,
                    rules_val,
                    flairs_val,
                    sub_flag,
                    mod_flag,
                    now,
                    json.dumps(meta or {}, default=str),
                ),
            )
            rules_text = " ".join(
                f"{r.get('short_name', '')} {r.get('description', '')}"
                for r in json.loads(rules_val or "[]")
                if isinstance(r, dict)
            )
            self._index_fts(
                conn,
                record_type="subreddit",
                record_id=slug,
                subreddit=slug,
                title=f"r/{slug} {title}",
                body=f"{public_description}\n{self_promo_policy}\n{rules_text}".strip(),
            )
            row = conn.execute("SELECT * FROM subreddits WHERE name = ?", (slug,)).fetchone()
        return self._row_to_subreddit(row)

    def _row_to_subreddit(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["rules"] = json.loads(d.pop("rules_json", "[]") or "[]")
        d["flairs"] = json.loads(d.pop("flairs_json", "[]") or "[]")
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        for b in (
            "over18",
            "allow_images",
            "allow_videos",
            "allow_polls",
            "allow_crossposts",
            "link_flair_enabled",
            "link_flair_required",
            "is_subscribed",
            "is_moderator",
        ):
            d[b] = bool(d.get(b))
        return d

    def get_subreddit(self, name: str) -> dict[str, Any] | None:
        slug = normalize_subreddit(name)
        if not slug or self._policy().is_subreddit_ignored(slug):
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM subreddits WHERE name = ?", (slug,)).fetchone()
        return self._row_to_subreddit(row) if row else None

    def list_subreddits(
        self,
        *,
        subscribed_only: bool = False,
        moderated_only: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        clauses: list[str] = []
        if subscribed_only:
            clauses.append("is_subscribed = 1")
        if moderated_only:
            clauses.append("is_moderator = 1")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM subreddits {where} ORDER BY subscribers DESC, name ASC LIMIT ?",
                (int(max(1, min(500, limit))),),
            ).fetchall()
        return [self._row_to_subreddit(r) for r in rows if not pol.is_subreddit_ignored(r["name"])]

    # ------------------------------------------------------------------
    # Posts (non-destructive chain of custody)
    # ------------------------------------------------------------------
    def upsert_post(
        self,
        *,
        post_id: str,
        subreddit: str = "",
        title: str = "",
        body: str = "",
        author: str = "",
        account_id: str = "",
        surface: str = "home",
        url: str = "",
        permalink: str = "",
        flair_text: str = "",
        flair_id: str = "",
        kind: str = "self",
        is_self: bool = True,
        is_self_promo: bool = False,
        score: int = 0,
        upvote_ratio: float = 1.0,
        num_comments: int = 0,
        crosspost_parent: str = "",
        created_utc: float = 0.0,
        posted_at: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        pol = self._policy()
        sub = normalize_subreddit(subreddit)
        auth = normalize_username(author)
        pid = str(post_id or "").strip() or f"post_{_sha256_text(f'{sub}|{title}|{permalink}')[:16]}"
        if (
            pol.is_account_ignored(account_id)
            or pol.is_subreddit_ignored(sub)
            or pol.is_user_ignored(auth)
            or pol.is_thread_ignored(pid)
            or pol.text_hits_ignored_keyword(f"{title}\n{body}")
        ):
            return {"ignored": True, "post_id": pid}

        now = _utc_now()
        ts = float(created_utc) if created_utc else _parse_iso_ts(posted_at)
        if not posted_at and ts > 0:
            posted_at = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat()
        clean_title = pol.redact_text(title)
        clean_body = pol.redact_text(body)
        digest = _sha256_text(f"{pid}|{sub}|{auth}|{clean_title}|{clean_body}")

        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM posts WHERE post_id = ?", (pid,)).fetchone()
            if existing:
                orig = existing["original_text"] or existing["body"]
                hist = json.loads(existing["edit_history"] or "[]")
                if clean_body != existing["body"]:
                    hist.append({"at": now, "previous_body": existing["body"], "new_body": clean_body})
                conn.execute(
                    """
                    UPDATE posts SET
                        account_id=CASE WHEN ? != '' THEN ? ELSE account_id END,
                        subreddit=CASE WHEN ? != '' THEN ? ELSE subreddit END,
                        surface=?, author=CASE WHEN ? != '' THEN ? ELSE author END,
                        title=?, body=?, original_text=?, edit_history=?,
                        url=CASE WHEN ? != '' THEN ? ELSE url END,
                        permalink=CASE WHEN ? != '' THEN ? ELSE permalink END,
                        flair_text=CASE WHEN ? != '' THEN ? ELSE flair_text END,
                        flair_id=CASE WHEN ? != '' THEN ? ELSE flair_id END,
                        kind=?, is_self=?, is_self_promo=MAX(is_self_promo, ?),
                        score=?, upvote_ratio=?, num_comments=?,
                        crosspost_parent=CASE WHEN ? != '' THEN ? ELSE crosspost_parent END,
                        created_utc=CASE WHEN ? > 0 THEN ? ELSE created_utc END,
                        posted_at=CASE WHEN ? != '' THEN ? ELSE posted_at END,
                        content_sha256=?, meta_json=?, updated_at=?
                    WHERE post_id=?
                    """,
                    (
                        account_id, account_id,
                        sub, sub,
                        surface,
                        auth, auth,
                        clean_title, clean_body, orig, json.dumps(hist),
                        url, url,
                        permalink, permalink,
                        flair_text, flair_text,
                        flair_id, flair_id,
                        kind, int(is_self), int(is_self_promo),
                        int(score), float(upvote_ratio), int(num_comments),
                        crosspost_parent, crosspost_parent,
                        ts, ts,
                        posted_at, posted_at,
                        digest, json.dumps(meta or {}, default=str), now,
                        pid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO posts (
                        post_id, account_id, subreddit, surface, author, title, body,
                        original_text, edit_history, url, permalink, flair_text, flair_id,
                        kind, is_self, is_self_promo, score, upvote_ratio, num_comments,
                        crosspost_parent, created_utc, posted_at, deleted_remotely_at,
                        content_sha256, meta_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)
                    """,
                    (
                        pid, account_id, sub, surface, auth, clean_title, clean_body,
                        clean_body, url, permalink, flair_text, flair_id,
                        kind, int(is_self), int(is_self_promo), int(score), float(upvote_ratio),
                        int(num_comments), crosspost_parent, ts, posted_at,
                        digest, json.dumps(meta or {}, default=str), now,
                    ),
                )
            self._index_fts(
                conn,
                record_type="post",
                record_id=pid,
                subreddit=sub,
                author=auth,
                title=clean_title,
                body=clean_body,
            )
            row = conn.execute("SELECT * FROM posts WHERE post_id = ?", (pid,)).fetchone()
        return self._row_to_post(row)

    def _row_to_post(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["edit_history"] = json.loads(d.get("edit_history") or "[]")
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        d["is_self"] = bool(d.get("is_self"))
        d["is_self_promo"] = bool(d.get("is_self_promo"))
        return d

    def list_posts(
        self,
        *,
        subreddit: str | None = None,
        account_id: str | None = None,
        author: str | None = None,
        surface: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        clauses: list[str] = []
        params: list[Any] = []
        if subreddit:
            clauses.append("subreddit = ?")
            params.append(normalize_subreddit(subreddit))
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        if author:
            clauses.append("author = ?")
            params.append(normalize_username(author))
        if surface:
            clauses.append("surface = ?")
            params.append(surface)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(max(1, min(500, limit))))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM posts {where} ORDER BY created_utc DESC, updated_at DESC LIMIT ?",
                params,
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if (
                pol.is_account_ignored(r["account_id"])
                or pol.is_subreddit_ignored(r["subreddit"])
                or pol.is_user_ignored(r["author"])
                or pol.is_thread_ignored(r["post_id"])
            ):
                continue
            item = self._row_to_post(r)
            item["title"] = pol.redact_text(item.get("title"))
            item["body"] = pol.redact_text(item.get("body"))
            out.append(item)
        return out

    # ------------------------------------------------------------------
    # Comments
    # ------------------------------------------------------------------
    def upsert_comment(
        self,
        *,
        comment_id: str,
        post_id: str = "",
        parent_id: str = "",
        subreddit: str = "",
        author: str = "",
        account_id: str = "",
        body: str = "",
        permalink: str = "",
        score: int = 0,
        is_submitter: bool = False,
        is_self_promo: bool = False,
        created_utc: float = 0.0,
        posted_at: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        pol = self._policy()
        sub = normalize_subreddit(subreddit)
        auth = normalize_username(author)
        cid = str(comment_id or "").strip() or f"cmt_{_sha256_text(f'{post_id}|{auth}|{body}')[:16]}"
        if (
            pol.is_account_ignored(account_id)
            or pol.is_subreddit_ignored(sub)
            or pol.is_user_ignored(auth)
            or pol.is_thread_ignored(post_id)
            or pol.text_hits_ignored_keyword(body)
        ):
            return {"ignored": True, "comment_id": cid}

        now = _utc_now()
        ts = float(created_utc) if created_utc else _parse_iso_ts(posted_at)
        if not posted_at and ts > 0:
            posted_at = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat()
        clean_body = pol.redact_text(body)
        digest = _sha256_text(f"{cid}|{post_id}|{sub}|{auth}|{clean_body}")

        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT * FROM comments WHERE comment_id = ?", (cid,)).fetchone()
            if existing:
                orig = existing["original_text"] or existing["body"]
                hist = json.loads(existing["edit_history"] or "[]")
                if clean_body != existing["body"]:
                    hist.append({"at": now, "previous_body": existing["body"], "new_body": clean_body})
                conn.execute(
                    """
                    UPDATE comments SET
                        account_id=CASE WHEN ? != '' THEN ? ELSE account_id END,
                        post_id=CASE WHEN ? != '' THEN ? ELSE post_id END,
                        parent_id=CASE WHEN ? != '' THEN ? ELSE parent_id END,
                        subreddit=CASE WHEN ? != '' THEN ? ELSE subreddit END,
                        author=CASE WHEN ? != '' THEN ? ELSE author END,
                        body=?, original_text=?, edit_history=?,
                        permalink=CASE WHEN ? != '' THEN ? ELSE permalink END,
                        score=?, is_submitter=?, is_self_promo=MAX(is_self_promo, ?),
                        created_utc=CASE WHEN ? > 0 THEN ? ELSE created_utc END,
                        posted_at=CASE WHEN ? != '' THEN ? ELSE posted_at END,
                        content_sha256=?, meta_json=?, updated_at=?
                    WHERE comment_id=?
                    """,
                    (
                        account_id, account_id,
                        post_id, post_id,
                        parent_id, parent_id,
                        sub, sub,
                        auth, auth,
                        clean_body, orig, json.dumps(hist),
                        permalink, permalink,
                        int(score), int(is_submitter), int(is_self_promo),
                        ts, ts,
                        posted_at, posted_at,
                        digest, json.dumps(meta or {}, default=str), now,
                        cid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO comments (
                        comment_id, account_id, post_id, parent_id, subreddit, author,
                        body, original_text, edit_history, permalink, score, is_submitter,
                        is_self_promo, created_utc, posted_at, deleted_remotely_at,
                        content_sha256, meta_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, '', ?, ?, ?)
                    """,
                    (
                        cid, account_id, post_id, parent_id, sub, auth,
                        clean_body, clean_body, permalink, int(score), int(is_submitter),
                        int(is_self_promo), ts, posted_at,
                        digest, json.dumps(meta or {}, default=str), now,
                    ),
                )
            self._index_fts(
                conn,
                record_type="comment",
                record_id=cid,
                subreddit=sub,
                author=auth,
                title=post_id,
                body=clean_body,
            )
            row = conn.execute("SELECT * FROM comments WHERE comment_id = ?", (cid,)).fetchone()
        return self._row_to_comment(row)

    def _row_to_comment(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["edit_history"] = json.loads(d.get("edit_history") or "[]")
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        d["is_submitter"] = bool(d.get("is_submitter"))
        d["is_self_promo"] = bool(d.get("is_self_promo"))
        return d

    def list_comments(
        self,
        *,
        post_id: str | None = None,
        subreddit: str | None = None,
        author: str | None = None,
        account_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        clauses: list[str] = []
        params: list[Any] = []
        if post_id:
            clauses.append("post_id = ?")
            params.append(post_id)
        if subreddit:
            clauses.append("subreddit = ?")
            params.append(normalize_subreddit(subreddit))
        if author:
            clauses.append("author = ?")
            params.append(normalize_username(author))
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(max(1, min(500, limit))))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM comments {where} ORDER BY created_utc DESC, updated_at DESC LIMIT ?",
                params,
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if (
                pol.is_account_ignored(r["account_id"])
                or pol.is_subreddit_ignored(r["subreddit"])
                or pol.is_user_ignored(r["author"])
                or pol.is_thread_ignored(r["post_id"])
            ):
                continue
            item = self._row_to_comment(r)
            item["body"] = pol.redact_text(item.get("body"))
            out.append(item)
        return out

    # ------------------------------------------------------------------
    # Messages / Inbox / Modmail / Chat
    # ------------------------------------------------------------------
    def upsert_message(
        self,
        *,
        message_id: str,
        account_id: str = "",
        kind: str = "dm",
        conversation_id: str = "",
        author: str = "",
        recipient: str = "",
        subreddit: str = "",
        subject: str = "",
        body: str = "",
        is_unread: bool = False,
        created_utc: float = 0.0,
        sent_at: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        pol = self._policy()
        sub = normalize_subreddit(subreddit)
        auth = normalize_username(author)
        recip = normalize_username(recipient)
        mid = str(message_id or "").strip() or f"msg_{_sha256_text(f'{auth}|{recip}|{subject}|{body}')[:16]}"
        if (
            pol.is_account_ignored(account_id)
            or pol.is_subreddit_ignored(sub)
            or pol.is_user_ignored(auth)
            or pol.is_user_ignored(recip)
            or pol.text_hits_ignored_keyword(f"{subject}\n{body}")
        ):
            return {"ignored": True, "message_id": mid}

        now = _utc_now()
        ts = float(created_utc) if created_utc else _parse_iso_ts(sent_at)
        if not sent_at and ts > 0:
            sent_at = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat()
        clean_subj = pol.redact_text(subject)
        clean_body = pol.redact_text(body)
        digest = _sha256_text(f"{mid}|{kind}|{auth}|{recip}|{clean_subj}|{clean_body}")

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO messages (
                    message_id, account_id, kind, conversation_id, author, recipient,
                    subreddit, subject, body, original_text, edit_history, is_unread,
                    created_utc, sent_at, content_sha256, meta_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?)
                ON CONFLICT(message_id) DO UPDATE SET
                    subject=excluded.subject,
                    body=excluded.body,
                    is_unread=excluded.is_unread,
                    content_sha256=excluded.content_sha256,
                    meta_json=excluded.meta_json,
                    updated_at=excluded.updated_at
                """,
                (
                    mid, account_id, kind, conversation_id or mid, auth, recip,
                    sub, clean_subj, clean_body, clean_body, int(is_unread),
                    ts, sent_at, digest, json.dumps(meta or {}, default=str), now,
                ),
            )
            self._index_fts(
                conn,
                record_type="message",
                record_id=mid,
                subreddit=sub,
                author=auth,
                title=clean_subj,
                body=clean_body,
            )
            row = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
        return self._row_to_message(row)

    def _row_to_message(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["edit_history"] = json.loads(d.get("edit_history") or "[]")
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        d["is_unread"] = bool(d.get("is_unread"))
        return d

    def list_messages(
        self,
        *,
        kind: str | None = None,
        unread_only: bool = False,
        account_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        clauses: list[str] = []
        params: list[Any] = []
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        if unread_only:
            clauses.append("is_unread = 1")
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(max(1, min(500, limit))))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM messages {where} ORDER BY created_utc DESC, updated_at DESC LIMIT ?",
                params,
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if (
                pol.is_account_ignored(r["account_id"])
                or pol.is_subreddit_ignored(r["subreddit"])
                or pol.is_user_ignored(r["author"])
            ):
                continue
            item = self._row_to_message(r)
            item["subject"] = pol.redact_text(item.get("subject"))
            item["body"] = pol.redact_text(item.get("body"))
            out.append(item)
        return out

    # ------------------------------------------------------------------
    # Saved Items
    # ------------------------------------------------------------------
    def upsert_saved_item(
        self,
        *,
        item_id: str,
        account_id: str = "",
        item_kind: str = "post",
        subreddit: str = "",
        author: str = "",
        title: str = "",
        body: str = "",
        permalink: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        pol = self._policy()
        sub = normalize_subreddit(subreddit)
        if pol.is_account_ignored(account_id) or pol.is_subreddit_ignored(sub):
            return {"ignored": True, "item_id": item_id}
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO saved_items (
                    item_id, account_id, item_kind, subreddit, author, title, body, permalink, saved_at, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(item_id) DO UPDATE SET
                    title=excluded.title, body=excluded.body, permalink=excluded.permalink,
                    saved_at=excluded.saved_at, meta_json=excluded.meta_json
                """,
                (
                    item_id, account_id, item_kind, sub, normalize_username(author),
                    pol.redact_text(title), pol.redact_text(body), permalink, now,
                    json.dumps(meta or {}, default=str),
                ),
            )
            row = conn.execute("SELECT * FROM saved_items WHERE item_id = ?", (item_id,)).fetchone()
        d = dict(row)
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        return d

    def list_saved_items(self, *, item_kind: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        pol = self._policy()
        clauses = ["item_kind = ?"] if item_kind else []
        params: list[Any] = [item_kind] if item_kind else []
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(max(1, min(500, limit))))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM saved_items {where} ORDER BY saved_at DESC LIMIT ?",
                params,
            ).fetchall()
        out = []
        for r in rows:
            if pol.is_account_ignored(r["account_id"]) or pol.is_subreddit_ignored(r["subreddit"]):
                continue
            d = dict(r)
            d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
            out.append(d)
        return out

    # ------------------------------------------------------------------
    # Organic Relevance Radar Opportunities
    # ------------------------------------------------------------------
    def upsert_radar_opportunity(
        self,
        *,
        subreddit: str,
        post_id: str,
        title: str,
        body_excerpt: str = "",
        author: str = "",
        permalink: str = "",
        score: int = 0,
        num_comments: int = 0,
        upvote_ratio: float = 1.0,
        created_utc: float = 0.0,
        relevance_score: float = 0.0,
        matched_keywords: list[str] | None = None,
        suggested_angle: str = "",
        rule_status: str = "unknown",
        status: str = "new",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        sub = normalize_subreddit(subreddit)
        pol = self._policy()
        if pol.is_subreddit_ignored(sub) or pol.is_thread_ignored(post_id):
            return {"ignored": True, "post_id": post_id}
        oid = f"rad_{sub}_{post_id}" if post_id else f"rad_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO radar_opportunities (
                    opportunity_id, subreddit, post_id, title, body_excerpt, author, permalink,
                    score, num_comments, upvote_ratio, created_utc, relevance_score,
                    matched_keywords_json, suggested_angle, rule_status, status, detected_at, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(opportunity_id) DO UPDATE SET
                    score=excluded.score,
                    num_comments=excluded.num_comments,
                    upvote_ratio=excluded.upvote_ratio,
                    relevance_score=MAX(radar_opportunities.relevance_score, excluded.relevance_score),
                    matched_keywords_json=excluded.matched_keywords_json,
                    suggested_angle=CASE WHEN excluded.suggested_angle != '' THEN excluded.suggested_angle ELSE radar_opportunities.suggested_angle END,
                    rule_status=excluded.rule_status,
                    detected_at=excluded.detected_at,
                    meta_json=excluded.meta_json
                """,
                (
                    oid, sub, post_id, pol.redact_text(title), pol.redact_text(body_excerpt[:600]),
                    normalize_username(author), permalink, int(score), int(num_comments),
                    float(upvote_ratio), float(created_utc), float(relevance_score),
                    json.dumps(matched_keywords or []), suggested_angle, rule_status,
                    status, now, json.dumps(meta or {}, default=str),
                ),
            )
            self._index_fts(
                conn,
                record_type="radar",
                record_id=oid,
                subreddit=sub,
                author=normalize_username(author),
                title=title,
                body=f"{body_excerpt[:600]}\n{suggested_angle}",
            )
            row = conn.execute("SELECT * FROM radar_opportunities WHERE opportunity_id = ?", (oid,)).fetchone()
        return self._row_to_radar(row)

    def _row_to_radar(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["matched_keywords"] = json.loads(d.pop("matched_keywords_json", "[]") or "[]")
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        return d

    def list_radar_opportunities(
        self,
        *,
        subreddit: str | None = None,
        status: str | None = None,
        min_relevance: float = 0.0,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        clauses = ["relevance_score >= ?"]
        params: list[Any] = [float(min_relevance)]
        if subreddit:
            clauses.append("subreddit = ?")
            params.append(normalize_subreddit(subreddit))
        if status:
            clauses.append("status = ?")
            params.append(status)
        params.append(int(max(1, min(500, limit))))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM radar_opportunities WHERE {' AND '.join(clauses)} "
                "ORDER BY relevance_score DESC, detected_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_radar(r) for r in rows if not pol.is_subreddit_ignored(r["subreddit"])]

    def update_radar_status(self, opportunity_id: str, status: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE radar_opportunities SET status = ? WHERE opportunity_id = ?",
                (status, opportunity_id),
            )
            row = conn.execute("SELECT * FROM radar_opportunities WHERE opportunity_id = ?", (opportunity_id,)).fetchone()
        return self._row_to_radar(row)

    # ------------------------------------------------------------------
    # Drafts
    # ------------------------------------------------------------------
    def create_draft(
        self,
        *,
        subreddit: str = "",
        kind: str = "self",
        title: str = "",
        body: str = "",
        url: str = "",
        media_paths: list[str] | None = None,
        flair_id: str = "",
        flair_text: str = "",
        target_id: str = "",
        account_id: str = "",
        is_self_promo: bool = False,
        scheduled_for: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        did = f"drf_{uuid.uuid4().hex[:12]}"
        sub = normalize_subreddit(subreddit)
        safety = self.check_posting_safety(
            subreddit=sub,
            account_id=account_id,
            title=title,
            url=url,
            kind=kind,
            flair_text=flair_text,
            is_self_promo=is_self_promo,
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO drafts (
                    draft_id, account_id, subreddit, kind, title, body, url,
                    media_paths_json, flair_id, flair_text, target_id, is_self_promo,
                    rule_check_json, status, scheduled_for, created_at, updated_at, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?)
                """,
                (
                    did, account_id, sub, kind, title, body, url,
                    json.dumps(media_paths or []), flair_id, flair_text, target_id,
                    int(is_self_promo), json.dumps(safety, default=str),
                    scheduled_for, now, now, json.dumps(meta or {}, default=str),
                ),
            )
            self._index_fts(
                conn,
                record_type="draft",
                record_id=did,
                subreddit=sub,
                author=account_id,
                title=title,
                body=body,
            )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone()
        return self._row_to_draft(row)

    def _row_to_draft(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["media_paths"] = json.loads(d.pop("media_paths_json", "[]") or "[]")
        d["rule_check"] = json.loads(d.pop("rule_check_json", "{}") or "{}")
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        d["is_self_promo"] = bool(d.get("is_self_promo"))
        return d

    def list_drafts(
        self,
        *,
        status: str | None = None,
        subreddit: str | None = None,
        account_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if subreddit:
            clauses.append("subreddit = ?")
            params.append(normalize_subreddit(subreddit))
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(max(1, min(500, limit))))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM drafts {where} ORDER BY updated_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_draft(r) for r in rows]

    def get_draft(self, draft_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
        return self._row_to_draft(row) if row else None

    def update_draft(self, draft_id: str, **updates: Any) -> dict[str, Any]:
        existing = self.get_draft(draft_id)
        if not existing:
            raise KeyError(f"Draft not found: {draft_id}")
        merged = dict(existing)
        for k in (
            "account_id",
            "subreddit",
            "kind",
            "title",
            "body",
            "url",
            "media_paths",
            "flair_id",
            "flair_text",
            "target_id",
            "is_self_promo",
            "status",
            "scheduled_for",
        ):
            if k in updates and updates[k] is not None:
                merged[k] = updates[k]
        merged["subreddit"] = normalize_subreddit(merged.get("subreddit"))
        safety = self.check_posting_safety(
            subreddit=merged["subreddit"],
            account_id=str(merged.get("account_id") or ""),
            title=str(merged.get("title") or ""),
            url=str(merged.get("url") or ""),
            kind=str(merged.get("kind") or "self"),
            flair_text=str(merged.get("flair_text") or ""),
            is_self_promo=bool(merged.get("is_self_promo")),
        )
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE drafts SET
                    account_id=?, subreddit=?, kind=?, title=?, body=?, url=?,
                    media_paths_json=?, flair_id=?, flair_text=?, target_id=?,
                    is_self_promo=?, rule_check_json=?, status=?, scheduled_for=?, updated_at=?
                WHERE draft_id=?
                """,
                (
                    merged["account_id"], merged["subreddit"], merged["kind"],
                    merged["title"], merged["body"], merged["url"],
                    json.dumps(merged.get("media_paths") or []),
                    merged["flair_id"], merged["flair_text"], merged["target_id"],
                    int(bool(merged.get("is_self_promo"))),
                    json.dumps(safety, default=str),
                    merged["status"], merged["scheduled_for"], now, draft_id,
                ),
            )
            self._index_fts(
                conn,
                record_type="draft",
                record_id=draft_id,
                subreddit=merged["subreddit"],
                author=merged["account_id"],
                title=merged["title"],
                body=merged["body"],
            )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
        return self._row_to_draft(row)

    def delete_draft(self, draft_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM drafts WHERE draft_id = ?", (draft_id,))
            conn.execute("DELETE FROM vault_fts WHERE record_type = 'draft' AND record_id = ?", (draft_id,))
        return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Anti-Spam, Cooldown, Self-Promo Ratio & Subreddit Rule Compliance
    # ------------------------------------------------------------------
    def check_posting_safety(
        self,
        *,
        subreddit: str,
        account_id: str = "",
        title: str = "",
        url: str = "",
        kind: str = "self",
        flair_text: str = "",
        is_self_promo: bool = False,
    ) -> dict[str, Any]:
        """Evaluate cooldowns, self-promo ratio, duplicates, and cached subreddit rules."""
        pol = self._policy()
        sub = normalize_subreddit(subreddit)
        now_ts = _utc_ts()
        warnings: list[str] = []
        blockers: list[str] = []

        if pol.read_only_mode:
            blockers.append("read_only_mode is enabled in local Reddit policy.")
        if sub and pol.is_subreddit_ignored(sub):
            blockers.append(f"r/{sub} is in local policy ignored_subreddits.")
        if account_id and pol.is_account_ignored(account_id):
            blockers.append(f"Account {account_id!r} is in local policy ignored_accounts.")

        # 1) Subreddit & global cooldowns + duplicate check + self-promo ratio
        window_start = now_ts - (pol.self_promo_window_days * 86400.0)
        acct_clause = "AND account_id = ?" if account_id else ""
        acct_params = [account_id] if account_id else []

        sub_cooldown_remaining_h = 0.0
        global_cooldown_remaining_m = 0.0
        duplicate_matches: list[str] = []
        promo_count = 0
        total_activity = 0

        with self._lock, self._connect() as conn:
            if sub:
                last_sub = conn.execute(
                    f"SELECT post_id, created_utc, posted_at FROM posts WHERE subreddit = ? AND surface IN ('posts', 'published', 'submitted') {acct_clause} ORDER BY created_utc DESC LIMIT 1",
                    [sub, *acct_params],
                ).fetchone()
                if last_sub and float(last_sub["created_utc"] or 0) > 0:
                    elapsed_h = (now_ts - float(last_sub["created_utc"])) / 3600.0
                    if elapsed_h < pol.subreddit_cooldown_hours:
                        sub_cooldown_remaining_h = round(pol.subreddit_cooldown_hours - elapsed_h, 2)
                        warnings.append(
                            f"Subreddit cooldown active for r/{sub}: posted {elapsed_h:.1f}h ago "
                            f"(recommended wait: {pol.subreddit_cooldown_hours:.0f}h; {sub_cooldown_remaining_h:.1f}h remaining)."
                        )

                if title.strip() or url.strip():
                    dup_rows = conn.execute(
                        "SELECT post_id, title, url FROM posts WHERE subreddit = ? ORDER BY created_utc DESC LIMIT 50",
                        (sub,),
                    ).fetchall()
                    t_low = title.strip().lower()
                    u_low = url.strip().lower()
                    for dr in dup_rows:
                        if u_low and str(dr["url"] or "").strip().lower() == u_low:
                            duplicate_matches.append(f"url:{dr['post_id']}")
                        elif t_low and str(dr["title"] or "").strip().lower() == t_low:
                            duplicate_matches.append(f"title:{dr['post_id']}")
                    if duplicate_matches:
                        warnings.append(
                            f"Possible duplicate submission in r/{sub} ({', '.join(duplicate_matches[:3])})."
                        )

            last_global = conn.execute(
                f"SELECT created_utc FROM posts WHERE surface IN ('posts', 'published', 'submitted') {acct_clause} ORDER BY created_utc DESC LIMIT 1",
                acct_params,
            ).fetchone()
            if last_global and float(last_global["created_utc"] or 0) > 0:
                elapsed_m = (now_ts - float(last_global["created_utc"])) / 60.0
                if elapsed_m < pol.global_post_cooldown_minutes:
                    global_cooldown_remaining_m = round(pol.global_post_cooldown_minutes - elapsed_m, 1)
                    warnings.append(
                        f"Global post cooldown: last post was {elapsed_m:.1f}m ago "
                        f"(wait {global_cooldown_remaining_m:.1f}m more)."
                    )

            post_stats = conn.execute(
                f"SELECT COUNT(*) AS n, COALESCE(SUM(is_self_promo), 0) AS p FROM posts WHERE created_utc >= ? AND surface IN ('posts', 'published', 'submitted') {acct_clause}",
                [window_start, *acct_params],
            ).fetchone()
            cmt_stats = conn.execute(
                f"SELECT COUNT(*) AS n, COALESCE(SUM(is_self_promo), 0) AS p FROM comments WHERE created_utc >= ? {acct_clause}",
                [window_start, *acct_params],
            ).fetchone()
            total_activity = int(post_stats["n"] or 0) + int(cmt_stats["n"] or 0)
            promo_count = int(post_stats["p"] or 0) + int(cmt_stats["p"] or 0)

        projected_total = total_activity + 1
        projected_promo = promo_count + (1 if is_self_promo else 0)
        current_ratio = (promo_count / total_activity) if total_activity > 0 else 0.0
        projected_ratio = projected_promo / projected_total
        if is_self_promo and projected_ratio > pol.max_self_promo_ratio:
            warnings.append(
                f"Self-promotion ratio warning: {projected_promo}/{projected_total} ({projected_ratio:.0%}) "
                f"exceeds recommended {pol.max_self_promo_ratio:.0%} organic guideline over {pol.self_promo_window_days}d. "
                "Add genuinely helpful organic comments/discussions first to avoid AutoMod/shadowban risk."
            )

        # 2) Cached subreddit rules & flair checks
        sub_info = self.get_subreddit(sub) if sub else None
        rules_cached = bool(sub_info)
        if sub and not sub_info and pol.require_rule_check_before_post and kind != "dm":
            warnings.append(
                f"Subreddit rules for r/{sub} have not been fetched yet. Run `get_subreddit_rules('{sub}')` before publishing."
            )
        elif sub_info:
            if sub_info.get("link_flair_required") and not flair_text.strip() and kind not in ("comment", "dm"):
                warnings.append(
                    f"r/{sub} requires post flair (`link_flair_required=True`). Pick one of the available flairs before publishing."
                )
            sub_type = str(sub_info.get("submission_type") or "any").lower()
            if sub_type == "self" and kind == "link":
                blockers.append(f"r/{sub} only allows text (`self`) posts, not link posts.")
            elif sub_type == "link" and kind == "self":
                blockers.append(f"r/{sub} only allows link posts, not text (`self`) posts.")
            if kind == "image" and not sub_info.get("allow_images", True):
                blockers.append(f"r/{sub} disables image submissions.")
            if kind == "video" and not sub_info.get("allow_videos", True):
                blockers.append(f"r/{sub} disables video submissions.")
            if kind == "crosspost" and not sub_info.get("allow_crossposts", True):
                blockers.append(f"r/{sub} disables crossposts.")
            if is_self_promo and sub_info.get("self_promo_policy"):
                warnings.append(f"r/{sub} self-promo note: {sub_info['self_promo_policy']}")

            if account_id:
                acct = self.get_account(account_id)
                if acct:
                    min_k = int(sub_info.get("min_karma") or 0)
                    if min_k > 0 and acct.get("total_karma", 0) < min_k:
                        warnings.append(
                            f"r/{sub} requires ~{min_k} karma; account has {acct.get('total_karma', 0)}."
                        )
                    min_age = int(sub_info.get("min_account_age_days") or 0)
                    created_ts = float(acct.get("account_created_utc") or 0)
                    if min_age > 0 and created_ts > 0:
                        age_days = (now_ts - created_ts) / 86400.0
                        if age_days < min_age:
                            warnings.append(
                                f"r/{sub} requires account age >= {min_age}d; account is {age_days:.1f}d old."
                            )

        if blockers:
            risk = "blocked"
        elif warnings:
            risk = "caution"
        else:
            risk = "safe"

        return {
            "ok": not blockers,
            "risk_level": risk,
            "subreddit": sub,
            "rules_cached": rules_cached,
            "blockers": blockers,
            "warnings": warnings,
            "subreddit_cooldown_remaining_hours": sub_cooldown_remaining_h,
            "global_cooldown_remaining_minutes": global_cooldown_remaining_m,
            "self_promo_window_days": pol.self_promo_window_days,
            "current_self_promo_ratio": round(current_ratio, 4),
            "projected_self_promo_ratio": round(projected_ratio, 4),
            "recommended_max_self_promo_ratio": pol.max_self_promo_ratio,
            "recent_activity_count": total_activity,
            "recent_self_promo_count": promo_count,
            "duplicate_matches": duplicate_matches,
        }

    # ------------------------------------------------------------------
    # Watch Rules
    # ------------------------------------------------------------------
    def upsert_watch_rule(
        self,
        *,
        name: str,
        subreddits: list[str],
        keywords: list[str],
        exclude_keywords: list[str] | None = None,
        min_score: int = 1,
        max_age_hours: float = 48.0,
        notify_board: bool = True,
        notify_speech: bool = False,
        enabled: bool = True,
        rule_id: str = "",
        meta: dict[str, Any] | None = None,
        account_id: str = "",
        cadence: bool | dict[str, Any] = False,
        auto_star: bool = False,
        conversation_id: str | None = None,
    ) -> dict[str, Any]:
        rid = rule_id.strip() or f"wrl_{uuid.uuid4().hex[:10]}"
        subs = [normalize_subreddit(s) for s in subreddits if normalize_subreddit(s)]
        kws = [str(k).strip() for k in keywords if str(k).strip()]
        ex_kws = [str(k).strip() for k in (exclude_keywords or []) if str(k).strip()]
        now = _utc_now()
        existing_rules = self.list_watch_rules()
        existing = next((r for r in existing_rules if r["rule_id"] == rid), None)
        eff_meta: dict[str, Any] = dict((existing or {}).get("meta") or {})
        if meta:
            eff_meta.update(meta)
        if cadence:
            eff_meta["cadence"] = maybe_register_emissary_cadence(
                cadence,
                channel="reddit",
                label="Reddit",
                account=account_id or None,
                target=subs[0] if subs else None,
                target_flag="--subreddit",
                rule_name=name,
            )
        if auto_star:
            eff_meta["autoStar"] = make_auto_star_meta(conversation_id)
        elif existing is not None and isinstance(eff_meta.get("autoStar"), dict):
            ameta = dict(eff_meta["autoStar"])
            was_enabled = bool(existing.get("enabled", True))
            if was_enabled and not enabled:
                unstar_cid = should_unstar_for_rule(existing_rules, {**existing, "enabled": False})
                if unstar_cid:
                    maybe_star_conversation(unstar_cid, starred=False)
                    ameta["status"] = "unstarred"
                    ameta["autoStarred"] = False
                    eff_meta["autoStar"] = ameta
            elif not was_enabled and enabled and ameta.get("enabled") and ameta.get("conversationId") and ameta.get("status") != "starred":
                s_res = maybe_star_conversation(str(ameta["conversationId"]), starred=True)
                if s_res.get("status") == "starred":
                    ameta["status"] = "starred"
                    ameta["wasAlreadyStarred"] = bool(s_res.get("was_already_starred", False))
                    ameta["autoStarred"] = bool(s_res.get("changed", False))
                    eff_meta["autoStar"] = ameta
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO watch_rules (
                    rule_id, name, subreddits_json, keywords_json, exclude_keywords_json,
                    min_score, max_age_hours, notify_board, notify_speech, enabled,
                    last_run_at, created_at, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)
                ON CONFLICT(rule_id) DO UPDATE SET
                    name=excluded.name,
                    subreddits_json=excluded.subreddits_json,
                    keywords_json=excluded.keywords_json,
                    exclude_keywords_json=excluded.exclude_keywords_json,
                    min_score=excluded.min_score,
                    max_age_hours=excluded.max_age_hours,
                    notify_board=excluded.notify_board,
                    notify_speech=excluded.notify_speech,
                    enabled=excluded.enabled,
                    meta_json=excluded.meta_json
                """,
                (
                    rid, name, json.dumps(subs), json.dumps(kws), json.dumps(ex_kws),
                    int(min_score), float(max_age_hours), int(notify_board), int(notify_speech),
                    int(enabled), now, json.dumps(eff_meta, default=str),
                ),
            )
            row = conn.execute("SELECT * FROM watch_rules WHERE rule_id = ?", (rid,)).fetchone()
        return self._row_to_watch_rule(row)

    def _row_to_watch_rule(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["subreddits"] = json.loads(d.pop("subreddits_json", "[]") or "[]")
        d["keywords"] = json.loads(d.pop("keywords_json", "[]") or "[]")
        d["exclude_keywords"] = json.loads(d.pop("exclude_keywords_json", "[]") or "[]")
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        if isinstance(d["meta"], dict):
            if "cadence" in d["meta"]:
                d["cadence"] = d["meta"]["cadence"]
            if "autoStar" in d["meta"]:
                d["autoStar"] = d["meta"]["autoStar"]
        d["notify_board"] = bool(d.get("notify_board"))
        d["notify_speech"] = bool(d.get("notify_speech"))
        d["enabled"] = bool(d.get("enabled"))
        return d

    def list_watch_rules(self, *, enabled_only: bool = False) -> list[dict[str, Any]]:
        where = "WHERE enabled = 1" if enabled_only else ""
        with self._lock, self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM watch_rules {where} ORDER BY created_at DESC").fetchall()
        return [self._row_to_watch_rule(r) for r in rows]

    def toggle_watch_rule(self, rule_id: str, enabled: bool) -> bool:
        rules_before = self.list_watch_rules()
        target = next((r for r in rules_before if r["rule_id"] == rule_id), None)
        with self._lock, self._connect() as conn:
            cur = conn.execute("UPDATE watch_rules SET enabled = ? WHERE rule_id = ?", (1 if enabled else 0, rule_id))
            updated = cur.rowcount > 0
        if not updated or target is None:
            return updated
        meta = dict(target.get("meta") or {})
        ameta = dict(meta.get("autoStar") or {}) if isinstance(meta.get("autoStar"), dict) else {}
        if not enabled:
            unstar_cid = should_unstar_for_rule(rules_before, {**target, "enabled": False})
            if unstar_cid:
                maybe_star_conversation(unstar_cid, starred=False)
                ameta["status"] = "unstarred"
                ameta["autoStarred"] = False
                meta["autoStar"] = ameta
                with self._lock, self._connect() as conn:
                    conn.execute(
                        "UPDATE watch_rules SET meta_json = ? WHERE rule_id = ?",
                        (json.dumps(meta, default=str), rule_id),
                    )
        elif (
            not bool(target.get("enabled", True))
            and ameta.get("enabled")
            and ameta.get("conversationId")
            and ameta.get("status") != "starred"
        ):
            s_res = maybe_star_conversation(str(ameta["conversationId"]), starred=True)
            if s_res.get("status") == "starred":
                ameta["status"] = "starred"
                ameta["wasAlreadyStarred"] = bool(s_res.get("was_already_starred", False))
                ameta["autoStarred"] = bool(s_res.get("changed", False))
                meta["autoStar"] = ameta
                with self._lock, self._connect() as conn:
                    conn.execute(
                        "UPDATE watch_rules SET meta_json = ? WHERE rule_id = ?",
                        (json.dumps(meta, default=str), rule_id),
                    )
        return updated

    def delete_watch_rule(self, rule_id: str) -> bool:
        rules_before = self.list_watch_rules()
        removed = next((r for r in rules_before if r["rule_id"] == rule_id), None)
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM watch_rules WHERE rule_id = ?", (rule_id,))
            deleted = cur.rowcount > 0
        if deleted and removed is not None:
            remaining = [r for r in rules_before if r["rule_id"] != rule_id]
            unstar_cid = should_unstar_for_rule(remaining, removed)
            if unstar_cid:
                maybe_star_conversation(unstar_cid, starred=False)
        return deleted

    def delta_probe_vault(
        self,
        *,
        account_id: str | None = None,
        subreddit: str | None = None,
        limit: int = 50,
        save_snapshot: bool = True,
        force: bool = False,
    ) -> dict[str, Any]:
        """Cheap read-only SHA-256 delta probe across vaulted Reddit messages, comments, posts, and radar."""
        import time

        t0 = time.monotonic()
        pol = self._policy()
        sub = normalize_subreddit(subreddit) if subreddit else None
        acct = account_id.strip() if account_id and account_id.strip() else None
        cap = max(1, min(int(limit), 200))
        scope = "_".join(x for x in (acct or "all", sub or "all") if x)
        snap_path = default_delta_snapshot_path(self.config_dir, scope)
        previous = {} if force else load_delta_snapshots(snap_path)

        current: dict[str, dict[str, Any]] = {}
        surface_groups: dict[str, list[dict[str, Any]]] = {"messages": [], "comments": [], "posts": [], "radar": []}
        errors: list[dict[str, Any]] = []

        try:
            for m in self.list_messages(account_id=acct, limit=cap):
                if sub and normalize_subreddit(m.get("subreddit")) != sub:
                    continue
                key = f"msg:{m['message_id']}"
                sig = compute_item_signature(
                    m,
                    ("message_id", "kind", "subreddit", "author", "subject", "body", "is_unread"),
                )
                entry = {
                    "id": key,
                    "surface": "messages",
                    "hash": sig,
                    "label": pol.redact_text(str(m.get("subject") or m.get("kind") or m.get("message_id") or "")),
                    "sender": str(m.get("author") or ""),
                    "preview": pol.redact_text(str(m.get("body") or m.get("subject") or ""))[:220],
                    "timestamp": str(m.get("created_utc") or m.get("updated_at") or ""),
                }
                current[key] = entry
                surface_groups["messages"].append(entry)
        except Exception as exc:
            errors.append({"surface": "messages", "error": str(exc)})

        try:
            for cm in self.list_comments(subreddit=sub, account_id=acct, limit=cap):
                key = f"comment:{cm['comment_id']}"
                sig = compute_item_signature(
                    cm,
                    ("comment_id", "post_id", "subreddit", "author", "body", "score"),
                )
                entry = {
                    "id": key,
                    "surface": "comments",
                    "hash": sig,
                    "label": f"r/{cm.get('subreddit') or ''}",
                    "sender": str(cm.get("author") or ""),
                    "preview": pol.redact_text(str(cm.get("body") or ""))[:220],
                    "timestamp": str(cm.get("created_utc") or ""),
                }
                current[key] = entry
                surface_groups["comments"].append(entry)
        except Exception as exc:
            errors.append({"surface": "comments", "error": str(exc)})

        try:
            for p in self.list_posts(subreddit=sub, account_id=acct, limit=cap):
                key = f"post:{p['post_id']}"
                sig = compute_item_signature(
                    p,
                    ("post_id", "subreddit", "author", "title", "body", "score", "num_comments"),
                )
                entry = {
                    "id": key,
                    "surface": "posts",
                    "hash": sig,
                    "label": pol.redact_text(str(p.get("title") or p.get("post_id") or "")),
                    "sender": str(p.get("author") or ""),
                    "preview": pol.redact_text(str(p.get("title") or p.get("body") or ""))[:220],
                    "timestamp": str(p.get("created_utc") or p.get("updated_at") or ""),
                }
                current[key] = entry
                surface_groups["posts"].append(entry)
        except Exception as exc:
            errors.append({"surface": "posts", "error": str(exc)})

        try:
            for op in self.list_radar_opportunities(subreddit=sub, limit=cap):
                key = f"radar:{op['opportunity_id']}"
                sig = compute_item_signature(
                    op,
                    ("opportunity_id", "subreddit", "post_id", "title", "score", "num_comments", "relevance_score", "status"),
                )
                entry = {
                    "id": key,
                    "surface": "radar",
                    "hash": sig,
                    "label": pol.redact_text(str(op.get("title") or op.get("opportunity_id") or "")),
                    "sender": str(op.get("author") or ""),
                    "preview": pol.redact_text(str(op.get("body_excerpt") or op.get("title") or ""))[:220],
                    "timestamp": str(op.get("created_utc") or ""),
                }
                current[key] = entry
                surface_groups["radar"].append(entry)
        except Exception as exc:
            errors.append({"surface": "radar", "error": str(exc)})

        diff = diff_delta_snapshots(previous, current)
        surface_sigs = {
            name: compute_surface_signature(items, id_key="id")
            for name, items in surface_groups.items()
        }
        unseen_ids = list(diff["changed_items"][:50])
        unseen_incoming = [
            {
                "id": k,
                "surface": current[k]["surface"],
                "label": current[k]["label"],
                "sender": current[k]["sender"],
                "preview": current[k]["preview"],
                "timestamp": current[k]["timestamp"],
            }
            for k in unseen_ids
            if k in current
        ]
        if save_snapshot:
            save_delta_snapshots(snap_path, current)
        return {
            "status": "partial" if errors and current else ("error" if errors and not current else "ok"),
            "checked_at": _utc_now(),
            "elapsed_seconds": round(time.monotonic() - t0, 3),
            "checked_items": diff["checked_items"],
            "skipped_items": diff["skipped_items"],
            "changed_items": diff["changed_items"],
            "removed_items": diff["removed_items"],
            "surface_signatures": surface_sigs,
            "unseen_incoming": unseen_incoming,
            "unseen_ids": unseen_ids,
            "any_changed": diff["any_changed"],
            "new_activity": diff["new_activity"],
            "errors": errors,
        }

    def touch_watch_rule(self, rule_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE watch_rules SET last_run_at = ? WHERE rule_id = ?", (_utc_now(), rule_id))

    # ------------------------------------------------------------------
    # Cadence Series & Items
    # ------------------------------------------------------------------
    def create_cadence(
        self,
        *,
        slug: str,
        name: str,
        subreddits: list[str] | None = None,
        weekdays: list[str] | None = None,
        post_time_local: str = "09:30",
        timezone: str = "America/Chicago",
        min_subreddit_gap_hours: float = 48.0,
        account_id: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_slug = slug.strip().lower().replace(" ", "-")
        if not clean_slug:
            raise ValueError("Cadence slug is required")
        now = _utc_now()
        subs = [normalize_subreddit(s) for s in (subreddits or []) if normalize_subreddit(s)]
        wds = weekdays or ["tue", "thu"]
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT cadence_id FROM cadences WHERE slug = ?", (clean_slug,)).fetchone()
            cid = existing["cadence_id"] if existing else f"cad_{uuid.uuid4().hex[:10]}"
            conn.execute(
                """
                INSERT INTO cadences (
                    cadence_id, slug, name, account_id, subreddits_json, weekdays_json,
                    post_time_local, timezone, min_subreddit_gap_hours, status,
                    created_at, updated_at, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
                ON CONFLICT(slug) DO UPDATE SET
                    name=excluded.name,
                    account_id=excluded.account_id,
                    subreddits_json=excluded.subreddits_json,
                    weekdays_json=excluded.weekdays_json,
                    post_time_local=excluded.post_time_local,
                    timezone=excluded.timezone,
                    min_subreddit_gap_hours=excluded.min_subreddit_gap_hours,
                    updated_at=excluded.updated_at,
                    meta_json=excluded.meta_json
                """,
                (
                    cid, clean_slug, name, account_id, json.dumps(subs), json.dumps(wds),
                    post_time_local, timezone, float(min_subreddit_gap_hours),
                    now, now, json.dumps(meta or {}, default=str),
                ),
            )
            row = conn.execute("SELECT * FROM cadences WHERE cadence_id = ?", (cid,)).fetchone()
        return self._row_to_cadence(row)

    def _row_to_cadence(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["subreddits"] = json.loads(d.pop("subreddits_json", "[]") or "[]")
        d["weekdays"] = json.loads(d.pop("weekdays_json", "[]") or "[]")
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        return d

    def get_cadence(self, slug_or_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM cadences WHERE slug = ? OR cadence_id = ?",
                (slug_or_id.strip().lower(), slug_or_id.strip()),
            ).fetchone()
        return self._row_to_cadence(row) if row else None

    def list_cadences(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM cadences ORDER BY updated_at DESC").fetchall()
            out = []
            for r in rows:
                c = self._row_to_cadence(r)
                items = conn.execute(
                    "SELECT * FROM cadence_items WHERE cadence_id = ? ORDER BY seq ASC, created_at ASC",
                    (c["cadence_id"],),
                ).fetchall()
                c["items"] = [self._row_to_cadence_item(i) for i in items]
                c["item_count"] = len(c["items"])
                out.append(c)
        return out

    def _row_to_cadence_item(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["media_paths"] = json.loads(d.pop("media_paths_json", "[]") or "[]")
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        d["is_self_promo"] = bool(d.get("is_self_promo"))
        return d

    def add_cadence_item(
        self,
        *,
        cadence_slug_or_id: str,
        subreddit: str,
        title: str,
        body: str = "",
        url: str = "",
        kind: str = "self",
        media_paths: list[str] | None = None,
        flair_id: str = "",
        flair_text: str = "",
        is_self_promo: bool = False,
        seq: int | None = None,
        scheduled_for: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cad = self.get_cadence(cadence_slug_or_id)
        if not cad:
            raise KeyError(f"Cadence not found: {cadence_slug_or_id}")
        now = _utc_now()
        iid = f"cit_{uuid.uuid4().hex[:10]}"
        with self._lock, self._connect() as conn:
            if seq is None:
                mx = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) AS m FROM cadence_items WHERE cadence_id = ?",
                    (cad["cadence_id"],),
                ).fetchone()
                seq = int(mx["m"] or 0) + 1
            conn.execute(
                """
                INSERT INTO cadence_items (
                    item_id, cadence_id, seq, subreddit, kind, title, body, url,
                    media_paths_json, flair_id, flair_text, is_self_promo,
                    scheduled_for, status, published_post_id, created_at, updated_at, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'staged', '', ?, ?, ?)
                """,
                (
                    iid, cad["cadence_id"], int(seq), normalize_subreddit(subreddit),
                    kind, title, body, url, json.dumps(media_paths or []),
                    flair_id, flair_text, int(is_self_promo), scheduled_for,
                    now, now, json.dumps(meta or {}, default=str),
                ),
            )
            row = conn.execute("SELECT * FROM cadence_items WHERE item_id = ?", (iid,)).fetchone()
        return self._row_to_cadence_item(row)

    def list_cadence_items(self, cadence_slug_or_id: str) -> list[dict[str, Any]]:
        cad = self.get_cadence(cadence_slug_or_id)
        if not cad:
            return []
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM cadence_items WHERE cadence_id = ? ORDER BY seq ASC, created_at ASC",
                (cad["cadence_id"],),
            ).fetchall()
        return [self._row_to_cadence_item(r) for r in rows]

    def update_cadence_item_schedule(self, item_id: str, scheduled_for: str, status: str = "queued") -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE cadence_items SET scheduled_for = ?, status = ?, updated_at = ? WHERE item_id = ?",
                (scheduled_for, status, _utc_now(), item_id),
            )
            row = conn.execute("SELECT * FROM cadence_items WHERE item_id = ?", (item_id,)).fetchone()
        return self._row_to_cadence_item(row)

    # ------------------------------------------------------------------
    # Karma & Traction Analytics
    # ------------------------------------------------------------------
    def record_karma_snapshot(
        self,
        *,
        account_id: str,
        username: str = "",
        link_karma: int = 0,
        comment_karma: int = 0,
        post_count: int = 0,
        comment_count: int = 0,
        avg_upvote_ratio: float = 1.0,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        sid = f"ksn_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        total = int(link_karma) + int(comment_karma)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO karma_snapshots (
                    snapshot_id, account_id, username, link_karma, comment_karma, total_karma,
                    post_count, comment_count, avg_upvote_ratio, captured_at, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid, account_id, normalize_username(username), int(link_karma), int(comment_karma),
                    total, int(post_count), int(comment_count), float(avg_upvote_ratio), now,
                    json.dumps(meta or {}, default=str),
                ),
            )
            row = conn.execute("SELECT * FROM karma_snapshots WHERE snapshot_id = ?", (sid,)).fetchone()
        d = dict(row)
        d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
        return d

    def get_analytics_summary(self, *, account_id: str | None = None, limit: int = 20) -> dict[str, Any]:
        pol = self._policy()
        posts = self.list_posts(account_id=account_id, limit=500)
        comments = self.list_comments(account_id=account_id, limit=500)
        by_sub: dict[str, dict[str, Any]] = {}
        for p in posts:
            sub = p.get("subreddit") or "unknown"
            entry = by_sub.setdefault(
                sub,
                {"subreddit": sub, "posts": 0, "comments": 0, "post_score": 0, "comment_score": 0, "ratios": []},
            )
            entry["posts"] += 1
            entry["post_score"] += int(p.get("score") or 0)
            if p.get("upvote_ratio") is not None:
                entry["ratios"].append(float(p["upvote_ratio"]))
        for c in comments:
            sub = c.get("subreddit") or "unknown"
            entry = by_sub.setdefault(
                sub,
                {"subreddit": sub, "posts": 0, "comments": 0, "post_score": 0, "comment_score": 0, "ratios": []},
            )
            entry["comments"] += 1
            entry["comment_score"] += int(c.get("score") or 0)

        sub_breakdown = []
        for entry in by_sub.values():
            ratios = entry.pop("ratios")
            entry["avg_upvote_ratio"] = round(sum(ratios) / len(ratios), 3) if ratios else 0.0
            entry["total_score"] = entry["post_score"] + entry["comment_score"]
            sub_breakdown.append(entry)
        sub_breakdown.sort(key=lambda x: x["total_score"], reverse=True)

        top_posts = sorted(posts, key=lambda x: int(x.get("score") or 0), reverse=True)[:limit]
        with self._lock, self._connect() as conn:
            snaps = conn.execute(
                "SELECT * FROM karma_snapshots ORDER BY captured_at DESC LIMIT ?",
                (int(max(1, min(100, limit))),),
            ).fetchall()
        karma_history = [dict(s) for s in snaps if not pol.is_account_ignored(s["account_id"])]
        promo_posts = sum(1 for p in posts if p.get("is_self_promo"))
        promo_cmts = sum(1 for c in comments if c.get("is_self_promo"))
        total_items = len(posts) + len(comments)
        return {
            "total_posts": len(posts),
            "total_comments": len(comments),
            "total_post_score": sum(int(p.get("score") or 0) for p in posts),
            "total_comment_score": sum(int(c.get("score") or 0) for c in comments),
            "avg_upvote_ratio": round(
                sum(float(p.get("upvote_ratio") or 0) for p in posts) / len(posts), 3
            )
            if posts
            else 0.0,
            "self_promo_ratio": round((promo_posts + promo_cmts) / total_items, 4) if total_items else 0.0,
            "recommended_max_self_promo_ratio": pol.max_self_promo_ratio,
            "subreddit_breakdown": sub_breakdown[:limit],
            "top_posts": [
                {
                    "post_id": p["post_id"],
                    "subreddit": p["subreddit"],
                    "title": p["title"],
                    "score": p["score"],
                    "upvote_ratio": p["upvote_ratio"],
                    "num_comments": p["num_comments"],
                    "permalink": p["permalink"],
                }
                for p in top_posts
            ],
            "karma_history": karma_history,
        }

    # ------------------------------------------------------------------
    # Full-Text Search & Export
    # ------------------------------------------------------------------
    def search(self, query: str, *, record_type: str | None = None, subreddit: str | None = None, limit: int = 25) -> list[dict[str, Any]]:
        q = str(query or "").strip()
        if not q:
            return []
        pol = self._policy()
        # Escape FTS5 special operators cleanly into quoted phrase/token OR match if raw fails
        safe_tokens = [tok.replace('"', "") for tok in q.split() if tok.strip()]
        fts_query = " ".join(f'"{t}"' for t in safe_tokens)
        clauses = ["vault_fts MATCH ?"]
        params: list[Any] = [fts_query]
        if record_type:
            clauses.append("record_type = ?")
            params.append(record_type)
        if subreddit:
            clauses.append("subreddit = ?")
            params.append(normalize_subreddit(subreddit))
        params.append(int(max(1, min(200, limit))))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT record_type, record_id, subreddit, author, title, "
                f"snippet(vault_fts, 5, '[', ']', '...', 24) AS snippet, bm25(vault_fts) AS rank "
                f"FROM vault_fts WHERE {' AND '.join(clauses)} ORDER BY rank LIMIT ?",
                params,
            ).fetchall()
        out = []
        for r in rows:
            if pol.is_subreddit_ignored(r["subreddit"]) or pol.is_user_ignored(r["author"]):
                continue
            out.append(
                {
                    "record_type": r["record_type"],
                    "record_id": r["record_id"],
                    "subreddit": r["subreddit"],
                    "author": r["author"],
                    "title": pol.redact_text(r["title"]),
                    "snippet": pol.redact_text(r["snippet"]),
                    "rank": r["rank"],
                }
            )
        return out

    def export_archive_bundle(self, *, subreddit: str | None = None, label: str = "reddit-archive") -> dict[str, Any]:
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_label = "".join(c if c.isalnum() or c in "-_" else "-" for c in (label or "reddit-archive")).strip("-") or "reddit-archive"
        out_dir = ensure_private_dir(get_default_exports_dir() / f"{safe_label}-{ts}")
        posts = self.list_posts(subreddit=subreddit, limit=5000)
        comments = self.list_comments(subreddit=subreddit, limit=5000)
        messages = self.list_messages(limit=5000)
        subreddits = self.list_subreddits(limit=500)
        drafts = self.list_drafts(subreddit=subreddit, limit=500)

        vault_json = out_dir / "vault.json"
        vault_json.write_text(
            json.dumps(
                {
                    "exported_at": _utc_now(),
                    "subreddit_filter": normalize_subreddit(subreddit) if subreddit else None,
                    "counts": {
                        "posts": len(posts),
                        "comments": len(comments),
                        "messages": len(messages),
                        "subreddits": len(subreddits),
                        "drafts": len(drafts),
                    },
                    "posts": posts,
                    "comments": comments,
                    "messages": messages,
                    "subreddits": subreddits,
                    "drafts": drafts,
                },
                indent=2,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )

        posts_csv = out_dir / "posts.csv"
        with posts_csv.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "post_id", "subreddit", "author", "title", "url", "permalink",
                    "flair_text", "score", "upvote_ratio", "num_comments", "is_self_promo", "posted_at", "content_sha256",
                ],
            )
            writer.writeheader()
            for p in posts:
                writer.writerow({k: p.get(k, "") for k in writer.fieldnames})

        comments_csv = out_dir / "comments.csv"
        with comments_csv.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "comment_id", "post_id", "subreddit", "author", "body", "permalink",
                    "score", "is_self_promo", "posted_at", "content_sha256",
                ],
            )
            writer.writeheader()
            for c in comments:
                writer.writerow({k: c.get(k, "") for k in writer.fieldnames})

        summary_md = out_dir / "SUMMARY.md"
        summary_md.write_text(
            f"# Roshi's Reddit MCP Verified Archive Bundle\n\n"
            f"- Exported: `{_utc_now()}`\n"
            f"- Subreddit Filter: `{normalize_subreddit(subreddit) or 'all'}`\n"
            f"- Posts: `{len(posts)}` | Comments: `{len(comments)}` | Messages: `{len(messages)}` | Subreddits: `{len(subreddits)}` | Drafts: `{len(drafts)}`\n",
            encoding="utf-8",
        )

        files = [vault_json, posts_csv, comments_csv, summary_md]
        manifest = {
            "generated_at": _utc_now(),
            "files": {fp.name: _sha256_file(fp) for fp in files},
        }
        manifest_path = out_dir / "MANIFEST_SHA256.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        self.log_audit("export_archive", {"bundle_dir": str(out_dir), "posts": len(posts), "comments": len(comments)})
        return {
            "status": "exported",
            "bundle_dir": str(out_dir),
            "manifest_path": str(manifest_path),
            "counts": {"posts": len(posts), "comments": len(comments), "messages": len(messages)},
            "sha256": manifest["files"],
        }

    def get_stats(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            def _cnt(tbl: str) -> int:
                return int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])

            return {
                "db_path": str(self.db_path),
                "accounts": _cnt("accounts"),
                "subreddits": _cnt("subreddits"),
                "posts": _cnt("posts"),
                "comments": _cnt("comments"),
                "messages": _cnt("messages"),
                "saved_items": _cnt("saved_items"),
                "radar_opportunities": _cnt("radar_opportunities"),
                "drafts": _cnt("drafts"),
                "cadences": _cnt("cadences"),
                "cadence_items": _cnt("cadence_items"),
                "watch_rules": _cnt("watch_rules"),
                "karma_snapshots": _cnt("karma_snapshots"),
            }
