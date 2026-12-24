"""Roshi's Reddit MCP — FastMCP Server (stdio & Streamable HTTP).

100% local-first Reddit MCP powered by TWiN's Bridge MV3:
  - Subreddit Rules & Flair Inspector (`get_subreddit_rules`)
  - Organic Relevance Radar & Watch Rules (`scan_organic_radar`, `manage_watch_rules`)
  - Anti-Spam / Cooldown / 10:1 Self-Promo Guardrails (`check_posting_safety`)
  - Multi-Account Vault, Drafts & Staggered Cadence Queue (`manage_drafts`, `manage_cadence`)
  - DPAPI-encrypted Official Reddit OAuth2 API + Offline GDPR Data Export Importer
  - SHA-256 SQLite FTS5 Vault & Studio Dashboard (`https://roshi.reddit.local/`)
"""

from __future__ import annotations

import json
import sys
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_SURFACES, __version__
from .cadence import plan_and_enqueue_cadence, validate_reddit_item
from .config import get_service_root
from .desktop_app import open_dashboard_window
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_reddit_gdpr_export
from .live_browser import RedditBrowserController, get_browser_diagnostics
from .policy import load_policy, normalize_subreddit, save_policy
from .process_identity import apply_current_process_identity
from .radar import run_enabled_watch_rules, scan_organic_radar as _scan_organic_radar
from .reddit_api import RedditOAuthClient, has_api_credentials, store_api_credentials
from .roshi_ecosystem import (
    ensure_service_started_via_server_manager,
    get_ecosystem_status,
    register_with_server_manager,
)
from .rules_inspector import inspect_subreddit_rules
from .vault import RedditVault

mcp = FastMCP(
    name=SERVICE_ID,
    instructions=(
        "Roshi's Reddit MCP — 100% local Reddit integration powered by TWiN's Bridge MV3. "
        "Covers Subreddit Rules & Flair Inspector, Organic Relevance Radar, Karma & Traction Analytics, "
        "Multi-Account SHA-256 SQLite FTS5 Vault, Drafts & Staggered Cadence Queue, optional Official "
        "Reddit OAuth2 API, and Offline GDPR Data Export import. "
        "ALWAYS run `get_subreddit_rules` and `check_posting_safety` before drafting/publishing, and "
        "ALWAYS preview outbound posts, comments, DMs, or cadence enqueues with dry_run=True first "
        "before passing dry_run=False, confirm=True. Never leak OAuth tokens, passwords, or "
        "`reddit_session`/`token_v2`/`loid` cookies, and never automate spam or vote manipulation."
    ),
)

_VAULT = RedditVault()
_BROWSER = RedditBrowserController(vault=_VAULT)
_API = RedditOAuthClient(vault=_VAULT)


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


@mcp.tool()
def reddit_doctor() -> str:
    """Inspect Roshi's Reddit MCP health, TWiN's Bridge readiness, vault counts, policy, and Roshi ecosystem status."""
    return _json(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "supported_surfaces": list(SUPPORTED_SURFACES),
            "storage_root": str(get_service_root()),
            "vault": _VAULT.get_stats(),
            "hosting": get_hosting_status(),
            "browser": get_browser_diagnostics(),
            "ecosystem": get_ecosystem_status(),
            "policy": load_policy().to_dict(),
        }
    )


@mcp.tool()
def list_accounts() -> str:
    """List connected Reddit accounts (TWiN's Bridge browser sessions, Official OAuth2 API, and GDPR exports)."""
    return _json({"accounts": _VAULT.list_accounts()})


@mcp.tool()
def connect_reddit_browser(
    surface: str = "home",
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
    activate: bool = False,
) -> str:
    """Connect to your signed-in Reddit session via TWiN's Bridge MV3 (focus-safe DOM detection, zero CDP prompts)."""
    return _json(
        _BROWSER.connect_session(
            surface=surface,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
            activate=activate,
        )
    )


@mcp.tool()
def sync_reddit_surface(
    surface: str = "home",
    subreddit: str = "",
    sort: str = "hot",
    limit: int = 25,
    account_id: str = "",
    browser_id: str | None = None,
    profile_directory: str | None = None,
) -> str:
    """Sync Reddit home or subreddit feed into the local SHA-256 SQLite FTS5 vault."""
    return _json(
        _BROWSER.sync_surface(
            surface=surface,
            subreddit=subreddit,
            sort=sort,
            limit=limit,
            account_id=account_id,
            browser_id=browser_id,
            profile_directory=profile_directory,
        )
    )


@mcp.tool()
def store_reddit_api_credentials(
    account_id: str,
    access_token: str = "",
    refresh_token: str = "",
    client_id: str = "",
    client_secret: str = "",
    username: str = "",
    display_name: str = "",
    user_agent: str = "",
) -> str:
    """Encrypt (Windows DPAPI / PBKDF2-HMAC) and store Official Reddit OAuth2 API credentials locally."""
    return _json(
        store_api_credentials(
            account_id=account_id,
            access_token=access_token,
            refresh_token=refresh_token,
            client_id=client_id,
            client_secret=client_secret,
            username=username,
            display_name=display_name,
            user_agent=user_agent,
            vault=_VAULT,
        )
    )


@mcp.tool()
def verify_reddit_api_account(account_id: str) -> str:
    """Verify stored Reddit OAuth2 credentials against `oauth.reddit.com/api/v1/me` and record a karma snapshot."""
    return _json(_API.verify_account(account_id))


@mcp.tool()
def get_subreddit_rules(
    subreddit: str,
    account_id: str = "",
    force_refresh: bool = False,
) -> str:
    """Fetch, parse, and cache subreddit rules, required flairs, self-promo guidelines, and min karma/age requirements."""
    return _json(
        inspect_subreddit_rules(
            subreddit,
            _VAULT,
            api_client=_API,
            browser_controller=_BROWSER,
            account_id=account_id,
            force_refresh=force_refresh,
        )
    )


@mcp.tool()
def list_subreddits(
    subscribed_only: bool = False,
    moderated_only: bool = False,
    limit: int = 100,
) -> str:
    """List inspected, subscribed, or moderated subreddits cached in the local vault."""
    return _json(
        {
            "subreddits": _VAULT.list_subreddits(
                subscribed_only=subscribed_only,
                moderated_only=moderated_only,
                limit=limit,
            )
        }
    )


@mcp.tool()
def scan_organic_radar(
    subreddits: list[str],
    keywords: list[str],
    exclude_keywords: list[str] | None = None,
    sort: str = "new",
    limit_per_subreddit: int = 25,
    min_score: int = 1,
    max_age_hours: float = 48.0,
    min_relevance: float = 20.0,
    use_vault_only: bool = False,
    account_id: str = "",
    notify_board: bool = False,
    notify_speech: bool = False,
) -> str:
    """Scan target subreddits for organic, high-relevance discussions and score engagement opportunities (0..100)."""
    return _json(
        _scan_organic_radar(
            subreddits=subreddits,
            keywords=keywords,
            vault=_VAULT,
            api_client=_API,
            browser_controller=_BROWSER,
            exclude_keywords=exclude_keywords,
            sort=sort,
            limit_per_subreddit=limit_per_subreddit,
            min_score=min_score,
            max_age_hours=max_age_hours,
            min_relevance=min_relevance,
            use_vault_only=use_vault_only,
            account_id=account_id,
            notify_board=notify_board,
            notify_speech_alerts=notify_speech,
        )
    )


@mcp.tool()
def list_radar_opportunities(
    subreddit: str | None = None,
    status: str | None = None,
    min_relevance: float = 0.0,
    limit: int = 50,
    update_opportunity_id: str = "",
    new_status: str = "",
) -> str:
    """List detected Organic Relevance Radar opportunities (or update an opportunity's review status)."""
    if update_opportunity_id and new_status:
        return _json({"updated": _VAULT.update_radar_status(update_opportunity_id, new_status)})
    return _json(
        {
            "opportunities": _VAULT.list_radar_opportunities(
                subreddit=subreddit,
                status=status,
                min_relevance=min_relevance,
                limit=limit,
            )
        }
    )


@mcp.tool()
def check_posting_safety(
    subreddit: str,
    account_id: str = "",
    title: str = "",
    url: str = "",
    kind: str = "self",
    flair_text: str = "",
    is_self_promo: bool = False,
) -> str:
    """Pre-flight check for per-subreddit cooldowns, 10:1 self-promo ratio, duplicate checks, and cached subreddit rules."""
    return _json(
        _VAULT.check_posting_safety(
            subreddit=subreddit,
            account_id=account_id,
            title=title,
            url=url,
            kind=kind,
            flair_text=flair_text,
            is_self_promo=is_self_promo,
        )
    )


@mcp.tool()
def submit_reddit_post(
    subreddit: str,
    title: str,
    body: str = "",
    url: str = "",
    kind: str = "self",
    flair_id: str = "",
    flair_text: str = "",
    media_paths: list[str] | None = None,
    account_id: str = "",
    is_self_promo: bool = False,
    transport: str = "auto",
    dry_run: bool = True,
    confirm: bool = False,
    browser_id: str | None = None,
    profile_directory: str | None = None,
) -> str:
    """Submit a Reddit post (`self`, `link`, `image`, `video`, `gallery`, `crosspost`). ALWAYS preview with dry_run=True first."""
    use_oauth = transport == "oauth2" or (transport == "auto" and bool(account_id and has_api_credentials(account_id)))
    if use_oauth:
        return _json(
            _API.submit_post(
                account_id=account_id,
                subreddit=subreddit,
                title=title,
                body=body,
                url=url,
                kind=kind,
                flair_id=flair_id,
                flair_text=flair_text,
                is_self_promo=is_self_promo,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _BROWSER.submit_post(
            subreddit=subreddit,
            title=title,
            body=body,
            url=url,
            kind=kind,
            flair_text=flair_text,
            media_paths=media_paths,
            account_id=account_id,
            is_self_promo=is_self_promo,
            dry_run=dry_run,
            confirm=confirm,
            browser_id=browser_id,
            profile_directory=profile_directory,
        )
    )


@mcp.tool()
def comment_on_reddit(
    body: str,
    post_url: str = "",
    thing_id: str = "",
    subreddit: str = "",
    account_id: str = "",
    is_self_promo: bool = False,
    transport: str = "auto",
    dry_run: bool = True,
    confirm: bool = False,
    browser_id: str | None = None,
    profile_directory: str | None = None,
) -> str:
    """Post a Reddit comment or reply. ALWAYS preview with dry_run=True first before setting dry_run=False, confirm=True."""
    use_oauth = transport == "oauth2" or (
        transport == "auto" and bool(thing_id and account_id and has_api_credentials(account_id))
    )
    if use_oauth:
        return _json(
            _API.submit_comment(
                account_id=account_id,
                thing_id=thing_id,
                body=body,
                subreddit=subreddit,
                is_self_promo=is_self_promo,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _BROWSER.submit_comment(
            post_url=post_url,
            body=body,
            subreddit=subreddit,
            account_id=account_id,
            is_self_promo=is_self_promo,
            dry_run=dry_run,
            confirm=confirm,
            browser_id=browser_id,
            profile_directory=profile_directory,
        )
    )


@mcp.tool()
def send_reddit_dm(
    recipient: str,
    subject: str,
    body: str,
    account_id: str = "",
    dry_run: bool = True,
    confirm: bool = False,
    browser_id: str | None = None,
    profile_directory: str | None = None,
) -> str:
    """Send a Reddit Direct Message. ALWAYS preview with dry_run=True first before setting dry_run=False, confirm=True."""
    return _json(
        _BROWSER.send_dm(
            recipient=recipient,
            subject=subject,
            body=body,
            account_id=account_id,
            dry_run=dry_run,
            confirm=confirm,
            browser_id=browser_id,
            profile_directory=profile_directory,
        )
    )


@mcp.tool()
def manage_drafts(
    action: str = "list",
    draft_id: str = "",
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
    status: str | None = None,
    scheduled_for: str = "",
    limit: int = 50,
) -> str:
    """Stage, inspect, validate, update, or delete local Reddit post/comment drafts (`list`|`get`|`create`|`update`|`delete`)."""
    act = (action or "list").strip().lower()
    if act == "list":
        return _json({"drafts": _VAULT.list_drafts(status=status, subreddit=subreddit or None, account_id=account_id or None, limit=limit)})
    if act == "get":
        return _json({"draft": _VAULT.get_draft(draft_id)})
    if act == "create":
        return _json(
            {
                "draft": _VAULT.create_draft(
                    subreddit=subreddit,
                    kind=kind,
                    title=title,
                    body=body,
                    url=url,
                    media_paths=media_paths,
                    flair_id=flair_id,
                    flair_text=flair_text,
                    target_id=target_id,
                    account_id=account_id,
                    is_self_promo=is_self_promo,
                    scheduled_for=scheduled_for,
                )
            }
        )
    if act == "update":
        return _json(
            {
                "draft": _VAULT.update_draft(
                    draft_id,
                    subreddit=subreddit or None,
                    kind=kind or None,
                    title=title if title != "" else None,
                    body=body if body != "" else None,
                    url=url if url != "" else None,
                    media_paths=media_paths,
                    flair_id=flair_id if flair_id != "" else None,
                    flair_text=flair_text if flair_text != "" else None,
                    target_id=target_id if target_id != "" else None,
                    account_id=account_id if account_id != "" else None,
                    is_self_promo=is_self_promo,
                    status=status,
                    scheduled_for=scheduled_for if scheduled_for != "" else None,
                )
            }
        )
    if act == "delete":
        return _json({"deleted": _VAULT.delete_draft(draft_id), "draft_id": draft_id})
    return _json({"error": f"Unsupported action: {action!r}"})


@mcp.tool()
def manage_cadence(
    action: str = "list",
    slug: str = "",
    name: str = "",
    subreddits: list[str] | None = None,
    weekdays: list[str] | None = None,
    post_time_local: str = "09:30",
    timezone: str = "America/Chicago",
    min_subreddit_gap_hours: float = 48.0,
    account_id: str = "",
    subreddit: str = "",
    title: str = "",
    body: str = "",
    url: str = "",
    kind: str = "self",
    media_paths: list[str] | None = None,
    flair_id: str = "",
    flair_text: str = "",
    is_self_promo: bool = False,
    start_after_iso: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Manage recurring staggered Reddit rollout cadences (`list`|`create`|`add_item`|`plan`|`enqueue`)."""
    act = (action or "list").strip().lower()
    if act == "list":
        return _json({"cadences": _VAULT.list_cadences()})
    if act == "create":
        return _json(
            {
                "cadence": _VAULT.create_cadence(
                    slug=slug,
                    name=name or slug,
                    subreddits=subreddits,
                    weekdays=weekdays,
                    post_time_local=post_time_local,
                    timezone=timezone,
                    min_subreddit_gap_hours=min_subreddit_gap_hours,
                    account_id=account_id,
                )
            }
        )
    if act == "add_item":
        item = _VAULT.add_cadence_item(
            cadence_slug_or_id=slug,
            subreddit=subreddit,
            title=title,
            body=body,
            url=url,
            kind=kind,
            media_paths=media_paths,
            flair_id=flair_id,
            flair_text=flair_text,
            is_self_promo=is_self_promo,
        )
        return _json({"item": item, "validation": validate_reddit_item(item, vault=_VAULT, account_id=account_id)})
    if act == "plan":
        return _json(
            plan_and_enqueue_cadence(_VAULT, slug=slug, start_after_iso=start_after_iso, dry_run=True, confirm=False)
        )
    if act == "enqueue":
        return _json(
            plan_and_enqueue_cadence(
                _VAULT,
                slug=slug,
                start_after_iso=start_after_iso,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json({"error": f"Unsupported action: {action!r}"})


@mcp.tool()
def manage_watch_rules(
    action: str = "list",
    rule_id: str = "",
    name: str = "",
    subreddits: list[str] | None = None,
    keywords: list[str] | None = None,
    exclude_keywords: list[str] | None = None,
    min_score: int = 1,
    max_age_hours: float = 48.0,
    notify_board: bool = True,
    notify_speech: bool = False,
    enabled: bool = True,
    use_vault_only: bool = False,
    account_id: str = "",
    subreddit: str = "",
    cadence: bool | dict[str, Any] = False,
    auto_star: bool = False,
    conversation_id: str = "",
    limit: int = 50,
    force: bool = False,
) -> str:
    """Create, list, toggle, delete, run, or delta-probe subreddit/keyword Organic Radar watch rules (`list`|`upsert`|`toggle`|`delete`|`run`|`delta_probe`)."""
    act = (action or "list").strip().lower()
    if act == "list":
        return _json({"watch_rules": _VAULT.list_watch_rules()})
    if act == "upsert":
        return _json(
            {
                "watch_rule": _VAULT.upsert_watch_rule(
                    rule_id=rule_id,
                    name=name or "Subreddit Radar Watch",
                    subreddits=subreddits or ([subreddit] if subreddit else []),
                    keywords=keywords or [],
                    exclude_keywords=exclude_keywords,
                    min_score=min_score,
                    max_age_hours=max_age_hours,
                    notify_board=notify_board,
                    notify_speech=notify_speech,
                    enabled=enabled,
                    account_id=account_id,
                    cadence=cadence,
                    auto_star=auto_star,
                    conversation_id=conversation_id or None,
                )
            }
        )
    if act == "toggle" and rule_id:
        return _json({"updated": _VAULT.toggle_watch_rule(rule_id, enabled), "rule_id": rule_id})
    if act == "delete":
        return _json({"deleted": _VAULT.delete_watch_rule(rule_id), "rule_id": rule_id})
    if act == "delta_probe":
        return _json(
            _VAULT.delta_probe_vault(
                account_id=account_id or None,
                subreddit=subreddit or (subreddits[0] if subreddits else None),
                limit=limit,
                force=force,
            )
        )
    if act == "run":
        return _json(
            run_enabled_watch_rules(
                _VAULT,
                api_client=_API,
                browser_controller=_BROWSER,
                use_vault_only=use_vault_only,
            )
        )
    return _json({"error": f"Unsupported action: {action!r}"})


@mcp.tool()
def search_reddit_vault(
    query: str,
    record_type: str | None = None,
    subreddit: str | None = None,
    limit: int = 25,
) -> str:
    """Full-text FTS5 search across vaulted posts, comments, messages, drafts, radar hits, and subreddit rules."""
    return _json({"results": _VAULT.search(query, record_type=record_type, subreddit=subreddit, limit=limit)})


@mcp.tool()
def list_posts(
    subreddit: str | None = None,
    account_id: str | None = None,
    author: str | None = None,
    surface: str | None = None,
    limit: int = 50,
) -> str:
    """List posts stored in the local Reddit SHA-256 FTS5 vault."""
    return _json(
        {
            "posts": _VAULT.list_posts(
                subreddit=subreddit,
                account_id=account_id,
                author=author,
                surface=surface,
                limit=limit,
            )
        }
    )


@mcp.tool()
def list_comments(
    post_id: str | None = None,
    subreddit: str | None = None,
    author: str | None = None,
    account_id: str | None = None,
    limit: int = 50,
) -> str:
    """List comments stored in the local Reddit SHA-256 FTS5 vault."""
    return _json(
        {
            "comments": _VAULT.list_comments(
                post_id=post_id,
                subreddit=subreddit,
                author=author,
                account_id=account_id,
                limit=limit,
            )
        }
    )


@mcp.tool()
def list_messages(
    kind: str | None = None,
    unread_only: bool = False,
    account_id: str | None = None,
    limit: int = 50,
) -> str:
    """List DMs, Reddit Chat messages, replies, mentions, or modmail stored in the local vault."""
    return _json(
        {
            "messages": _VAULT.list_messages(
                kind=kind,
                unread_only=unread_only,
                account_id=account_id,
                limit=limit,
            )
        }
    )


@mcp.tool()
def list_saved_items(item_kind: str | None = None, limit: int = 50) -> str:
    """List saved Reddit posts and comments stored in the local vault."""
    return _json({"saved_items": _VAULT.list_saved_items(item_kind=item_kind, limit=limit)})


@mcp.tool()
def get_analytics_summary(account_id: str | None = None, limit: int = 20) -> str:
    """Summarize subreddit karma breakdown, top posts, upvote ratios, karma history, and self-promo ratio health."""
    return _json(_VAULT.get_analytics_summary(account_id=account_id, limit=limit))


@mcp.tool()
def import_reddit_gdpr_export(source_path: str, account_id: str = "", username: str = "") -> str:
    """Import an official Reddit GDPR Data Export `.zip` or extracted CSV folder into the local SHA-256 FTS5 vault."""
    return _json(import_reddit_gdpr_export(source_path, _VAULT, account_id=account_id, username=username))


@mcp.tool()
def export_reddit_archive(subreddit: str | None = None, label: str = "reddit-archive") -> str:
    """Export a SHA-256 verified Reddit archive bundle (`SUMMARY.md`, `vault.json`, `posts.csv`, `comments.csv`, `MANIFEST_SHA256.json`)."""
    return _json(_VAULT.export_archive_bundle(subreddit=subreddit, label=label))


@mcp.tool()
def manage_privacy_policy(
    action: str = "get",
    read_only_mode: bool | None = None,
    subreddit_cooldown_hours: float | None = None,
    max_self_promo_ratio: float | None = None,
    add_ignored_subreddit: str = "",
    add_ignored_account: str = "",
    add_ignored_user: str = "",
    add_ignored_keyword: str = "",
) -> str:
    """Inspect or tighten the local Reddit privacy & anti-spam policy (cannot modify when CLI-locked)."""
    pol = load_policy()
    if (action or "get").strip().lower() == "get":
        return _json({"policy": pol.to_dict()})
    if read_only_mode is not None:
        pol.read_only_mode = bool(read_only_mode)
    if subreddit_cooldown_hours is not None:
        pol.subreddit_cooldown_hours = max(0.0, float(subreddit_cooldown_hours))
    if max_self_promo_ratio is not None:
        pol.max_self_promo_ratio = max(0.01, min(1.0, float(max_self_promo_ratio)))
    if add_ignored_subreddit.strip():
        sub = normalize_subreddit(add_ignored_subreddit)
        if sub and sub not in pol.ignored_subreddits:
            pol.ignored_subreddits.append(sub)
    if add_ignored_account.strip() and add_ignored_account.strip() not in pol.ignored_accounts:
        pol.ignored_accounts.append(add_ignored_account.strip())
    if add_ignored_user.strip() and add_ignored_user.strip() not in pol.ignored_users:
        pol.ignored_users.append(add_ignored_user.strip())
    if add_ignored_keyword.strip() and add_ignored_keyword.strip() not in pol.ignored_keywords:
        pol.ignored_keywords.append(add_ignored_keyword.strip())
    saved = save_policy(pol)
    return _json({"status": "updated", "policy": saved.to_dict()})


@mcp.tool()
def manage_hosting(action: str = "status", require_auth: bool = True, port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Manage local-only / opt-in Intranet (LAN) hosting and Server Manager registration for Roshi's Reddit Studio."""
    act = (action or "status").strip().lower().replace("-", "_")
    if act == "status":
        return _json(get_hosting_status(port=port))
    if act == "enable_intranet":
        return _json(enable_intranet(require_auth=require_auth, port=port))
    if act == "disable_intranet":
        return _json(disable_intranet(port=port))
    if act == "rotate_token":
        return _json(rotate_token(port=port))
    if act == "start":
        return _json(ensure_service_started_via_server_manager(port=port))
    if act == "register":
        return _json(register_with_server_manager(port=port))
    return _json({"error": f"Unsupported hosting action: {action!r}"})


@mcp.tool()
def open_dashboard(url_path: str = "/", port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Ensure Roshi's Reddit Studio daemon is running and open `https://roshi.reddit.local/` as a chromeless desktop app."""
    return _json(open_dashboard_window(port=port, url_path=url_path))


def main() -> None:
    apply_current_process_identity(plugin_id=SERVICE_ID, display_name=SERVICE_NAME)
    transport = "stdio"
    if "--http" in sys.argv or "--streamable-http" in sys.argv:
        transport = "streamable-http"
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
