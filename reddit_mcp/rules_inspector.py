"""Subreddit Rules, Flair & Self-Promotion Compliance Inspector for Roshi's Reddit MCP.

Fetches and normalizes subreddit rules, post flairs, submission type constraints,
self-promotion policies, and account age / karma heuristics via:
  1. Official Reddit OAuth2 API (when configured)
  2. TWiN's Bridge MV3 live signed-in browser session (DOM + same-origin fetch fallback)
  3. Public JSON fallback (`about.json` / `about/rules.json`)
  4. Cached local SQLite vault fallback when offline
"""

from __future__ import annotations

import re
from typing import Any

from .policy import normalize_subreddit
from .reddit_api import RedditOAuthClient
from .vault import RedditVault

_SELF_PROMO_RE = re.compile(
    r"(self[\s\-]?promot|spam|promot|advertis|show[\s\-]?off|saturday|sunday|10:1|9:1|ratio|affiliate|referral|commercial)",
    re.IGNORECASE,
)
_KARMA_RE = re.compile(r"(\d[\d,]*)\s*(?:\+\s*)?(?:comment\s+|post\s+|combined\s+)?karma", re.IGNORECASE)
_AGE_DAYS_RE = re.compile(r"(\d+)\s*(?:\+\s*)?days?\s*(?:old|account|age)", re.IGNORECASE)
_AGE_MONTHS_RE = re.compile(r"(\d+)\s*(?:\+\s*)?months?\s*(?:old|account|age)", re.IGNORECASE)


def extract_community_constraints(
    about: dict[str, Any],
    rules: list[dict[str, Any]],
) -> dict[str, Any]:
    """Parse structured posting constraints, self-promo notes, karma & account-age hints."""
    combined_parts: list[str] = [
        str(about.get("public_description") or ""),
        str(about.get("description") or ""),
        str(about.get("submit_text") or ""),
    ]
    promo_snippets: list[str] = []
    normalized_rules: list[dict[str, Any]] = []

    for idx, r in enumerate(rules or [], start=1):
        if not isinstance(r, dict):
            continue
        short_name = str(r.get("short_name") or r.get("title") or f"Rule {idx}").strip()
        desc = str(r.get("description") or r.get("body") or "").strip()
        kind = str(r.get("kind") or "all").strip()
        normalized_rules.append(
            {
                "priority": int(r.get("priority") if r.get("priority") is not None else idx - 1),
                "short_name": short_name,
                "description": desc,
                "kind": kind,
                "violation_reason": str(r.get("violation_reason") or short_name),
            }
        )
        blob = f"{short_name}: {desc}"
        combined_parts.append(blob)
        if _SELF_PROMO_RE.search(blob):
            snippet = f"{short_name}" + (f" — {desc[:180]}" if desc else "")
            promo_snippets.append(snippet)

    combined = "\n".join(combined_parts)
    min_karma = 0
    for m in _KARMA_RE.finditer(combined):
        try:
            val = int(m.group(1).replace(",", ""))
            if 1 <= val <= 100000:
                min_karma = max(min_karma, val)
        except ValueError:
            pass

    min_age_days = 0
    for m in _AGE_DAYS_RE.finditer(combined):
        try:
            val = int(m.group(1))
            if 1 <= val <= 3650:
                min_age_days = max(min_age_days, val)
        except ValueError:
            pass
    for m in _AGE_MONTHS_RE.finditer(combined):
        try:
            val = int(m.group(1)) * 30
            if 1 <= val <= 3650:
                min_age_days = max(min_age_days, val)
        except ValueError:
            pass

    if not promo_snippets and _SELF_PROMO_RE.search(str(about.get("submit_text") or "")):
        promo_snippets.append(str(about.get("submit_text") or "")[:220])

    return {
        "rules": normalized_rules,
        "self_promo_policy": " | ".join(promo_snippets[:3]),
        "min_karma": min_karma,
        "min_account_age_days": min_age_days,
    }


def normalize_flairs(raw_flairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in raw_flairs or []:
        if not isinstance(item, dict):
            continue
        fid = str(item.get("id") or item.get("flair_template_id") or "").strip()
        txt = str(item.get("text") or item.get("flair_text") or "").strip()
        if not fid and not txt:
            continue
        out.append(
            {
                "id": fid,
                "text": txt,
                "text_editable": bool(item.get("text_editable", False)),
                "mod_only": bool(item.get("mod_only", False)),
                "background_color": str(item.get("background_color") or ""),
            }
        )
    return out


def inspect_subreddit_rules(
    subreddit: str,
    vault: RedditVault,
    *,
    api_client: RedditOAuthClient | None = None,
    browser_controller: Any = None,
    account_id: str = "",
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Fetch, parse, and cache subreddit rules, flairs, and self-promo constraints."""
    sub = normalize_subreddit(subreddit)
    if not sub:
        raise ValueError("subreddit is required")

    cached = vault.get_subreddit(sub)
    if cached and not force_refresh and (cached.get("rules") or cached.get("flairs")):
        return {"status": "cached", "source": "vault_cache", "subreddit": cached}

    fetched: dict[str, Any] | None = None
    # 1) Try OAuth2 / public JSON
    if api_client is not None:
        cand = api_client.fetch_subreddit_about(sub, account_id=account_id)
        if cand.get("ok"):
            fetched = cand

    # 2) Fallback to live TWiN's Bridge browser session (works even when direct API returns 403)
    if fetched is None and browser_controller is not None:
        try:
            cand = browser_controller.fetch_subreddit_rules_live(sub)
            if cand.get("ok"):
                fetched = cand
        except Exception:
            pass

    if fetched is None:
        if cached:
            return {"status": "stale_cache", "source": "vault_cache", "subreddit": cached}
        return {
            "status": "unavailable",
            "subreddit": sub,
            "message": (
                f"Could not fetch live rules for r/{sub}. Connect a signed-in Reddit session via "
                "TWiN's Bridge (`connect_reddit_browser`) or configure OAuth2 credentials."
            ),
        }

    about = fetched.get("about") or {}
    parsed = extract_community_constraints(about, fetched.get("rules") or [])
    flairs = normalize_flairs(fetched.get("flairs") or [])

    saved = vault.upsert_subreddit(
        name=sub,
        display_name=str(about.get("display_name_prefixed") or f"r/{sub}"),
        title=str(about.get("title") or ""),
        public_description=str(about.get("public_description") or ""),
        subscribers=int(about.get("subscribers") or 0),
        active_users=int(about.get("accounts_active") or about.get("active_user_count") or 0),
        over18=bool(about.get("over18", False)),
        submission_type=str(about.get("submission_type") or "any"),
        allow_images=bool(about.get("allow_images", True)),
        allow_videos=bool(about.get("allow_videos", True)),
        allow_polls=bool(about.get("allow_polls", True)),
        allow_crossposts=bool(about.get("is_crosspostable_subreddit", True)),
        link_flair_enabled=bool(about.get("link_flair_enabled", bool(flairs))),
        link_flair_required=bool(about.get("link_flair_required", False)),
        min_account_age_days=parsed["min_account_age_days"],
        min_karma=parsed["min_karma"],
        self_promo_policy=parsed["self_promo_policy"],
        rules=parsed["rules"],
        flairs=flairs,
        meta={"transport": fetched.get("transport", "unknown")},
    )
    vault.log_audit("inspect_subreddit_rules", {"subreddit": sub, "rules": len(parsed["rules"]), "flairs": len(flairs)})
    return {
        "status": "fetched",
        "source": fetched.get("transport", "live"),
        "subreddit": saved,
    }
