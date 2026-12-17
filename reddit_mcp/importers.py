"""Offline Reddit GDPR Data Export importer (`export_*.zip` or extracted CSV folder).

Reddit's official Data Request (https://www.reddit.com/settings/data-request) produces a
ZIP archive containing CSV files such as:
  - `posts.csv`
  - `comments.csv`
  - `messages.csv`
  - `chat_history.csv`
  - `saved_posts.csv`
  - `saved_comments.csv`
  - `subscribed_subreddits.csv`
  - `statistics.csv`

This importer parses those CSVs safely, respects the local privacy/ignore policy,
preserves non-destructive SHA-256 chain-of-custody, and indexes everything into SQLite FTS5.
"""

from __future__ import annotations

import csv
import io
import zipfile
from pathlib import Path
from typing import Any, Iterator

from .policy import normalize_subreddit, normalize_username
from .vault import RedditVault


def _iter_csv_files(source: Path) -> Iterator[tuple[str, bytes]]:
    if source.is_file() and source.suffix.lower() == ".zip":
        with zipfile.ZipFile(source, "r") as zf:
            for name in zf.namelist():
                low = name.lower().replace("\\", "/")
                if low.endswith(".csv") and not Path(low).name.startswith("."):
                    yield Path(low).name, zf.read(name)
        return
    if source.is_file() and source.suffix.lower() == ".csv":
        yield source.name.lower(), source.read_bytes()
        return
    if source.is_dir():
        for fp in sorted(source.rglob("*.csv")):
            yield fp.name.lower(), fp.read_bytes()


def _parse_csv_rows(raw: bytes) -> list[dict[str, str]]:
    text = raw.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    rows: list[dict[str, str]] = []
    for row in reader:
        if not isinstance(row, dict):
            continue
        rows.append({str(k or "").strip().lower(): str(v or "").strip() for k, v in row.items() if k is not None})
    return rows


def import_reddit_gdpr_export(
    source_path: str | Path,
    vault: RedditVault,
    *,
    account_id: str = "",
    username: str = "",
) -> dict[str, Any]:
    """Import an official Reddit GDPR Data Export `.zip` or CSV directory into `RedditVault`."""
    src = Path(source_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"Reddit GDPR export not found: {src}")

    acct_id = account_id.strip() or f"gdpr_{src.stem[:40]}"
    uname = normalize_username(username)
    counts = {
        "files_processed": 0,
        "posts": 0,
        "comments": 0,
        "messages": 0,
        "saved_items": 0,
        "subreddits": 0,
    }

    # First pass for username detection from statistics.csv if omitted
    files = list(_iter_csv_files(src))
    for fname, raw in files:
        if fname == "statistics.csv" and not uname:
            for row in _parse_csv_rows(raw):
                if row.get("statistic", "").lower() in ("account name", "username"):
                    cand = normalize_username(row.get("value"))
                    if cand:
                        uname = cand
                        break

    vault.upsert_account(
        account_id=acct_id,
        auth_mode="gdpr_export",
        username=uname,
        display_name=f"u/{uname}" if uname else acct_id,
        status="imported",
        meta={"source_path": str(src)},
    )

    for fname, raw in files:
        rows = _parse_csv_rows(raw)
        if not rows:
            continue
        counts["files_processed"] += 1

        if fname == "posts.csv":
            for row in rows:
                res = vault.upsert_post(
                    post_id=row.get("id") or "",
                    account_id=acct_id,
                    subreddit=row.get("subreddit") or "",
                    surface="posts",
                    author=row.get("author") or uname,
                    title=row.get("title") or "",
                    body=row.get("body") or row.get("selftext") or "",
                    url=row.get("url") or "",
                    permalink=row.get("permalink") or "",
                    kind="link" if (row.get("url") and not row.get("body")) else "self",
                    is_self=not bool(row.get("url") and not row.get("body")),
                    posted_at=row.get("date") or "",
                    meta={"source": "gdpr_export", "ip": ""},
                )
                if not res.get("ignored"):
                    counts["posts"] += 1

        elif fname == "comments.csv":
            for row in rows:
                res = vault.upsert_comment(
                    comment_id=row.get("id") or "",
                    account_id=acct_id,
                    post_id=row.get("link") or row.get("post_id") or "",
                    parent_id=row.get("parent") or "",
                    subreddit=row.get("subreddit") or "",
                    author=row.get("author") or uname,
                    body=row.get("body") or "",
                    permalink=row.get("permalink") or "",
                    posted_at=row.get("date") or "",
                    meta={"source": "gdpr_export"},
                )
                if not res.get("ignored"):
                    counts["comments"] += 1

        elif fname in ("messages.csv", "chat_history.csv"):
            kind = "chat" if fname == "chat_history.csv" else "dm"
            for row in rows:
                res = vault.upsert_message(
                    message_id=row.get("id") or row.get("message_id") or "",
                    account_id=acct_id,
                    kind=kind,
                    conversation_id=row.get("thread_id") or row.get("channel_url") or row.get("permalink") or "",
                    author=row.get("from") or row.get("username") or uname,
                    recipient=row.get("to") or "",
                    subreddit=row.get("subreddit") or "",
                    subject=row.get("subject") or row.get("channel_name") or "",
                    body=row.get("body") or row.get("message") or "",
                    sent_at=row.get("date") or row.get("created_at") or "",
                    meta={"source": "gdpr_export"},
                )
                if not res.get("ignored"):
                    counts["messages"] += 1

        elif fname in ("saved_posts.csv", "saved_comments.csv"):
            ikind = "comment" if "comment" in fname else "post"
            for row in rows:
                iid = row.get("id") or row.get("permalink") or ""
                if not iid:
                    continue
                res = vault.upsert_saved_item(
                    item_id=f"sav_{ikind}_{iid}",
                    account_id=acct_id,
                    item_kind=ikind,
                    subreddit=row.get("subreddit") or "",
                    author=row.get("author") or "",
                    title=row.get("title") or "",
                    body=row.get("body") or "",
                    permalink=row.get("permalink") or "",
                    meta={"source": "gdpr_export"},
                )
                if not res.get("ignored"):
                    counts["saved_items"] += 1

        elif fname == "subscribed_subreddits.csv":
            for row in rows:
                sub = normalize_subreddit(row.get("subreddit") or next(iter(row.values()), ""))
                if not sub:
                    continue
                res = vault.upsert_subreddit(name=sub, is_subscribed=True, meta={"source": "gdpr_export"})
                if not res.get("ignored"):
                    counts["subreddits"] += 1

    vault.log_audit("import_gdpr_export", {"account_id": acct_id, "source": str(src), "counts": counts})
    return {
        "status": "imported",
        "account_id": acct_id,
        "username": uname,
        "source_path": str(src),
        "counts": counts,
    }
