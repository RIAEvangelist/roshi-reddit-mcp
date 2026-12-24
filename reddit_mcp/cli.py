"""Standalone CLI for Roshi's Reddit MCP (`roshi-reddit-cli`).

First-class interface for Hermes, OpenClaw, goose, Cline, Continue, VS Code, local
shell pipelines, and human terminal workflows.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .cadence import plan_and_enqueue_cadence
from .config import get_service_root
from .dashboard import serve_dashboard
from .desktop_app import open_dashboard_window
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_reddit_gdpr_export
from .live_browser import RedditBrowserController, get_browser_diagnostics
from .policy import load_policy, normalize_subreddit, save_policy
from .process_identity import apply_current_process_identity
from .radar import run_enabled_watch_rules, scan_organic_radar
from .reddit_api import RedditOAuthClient
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .rules_inspector import inspect_subreddit_rules
from .vault import RedditVault


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, default=str))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="roshi-reddit-cli", description=f"{SERVICE_NAME} v{__version__} CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Show diagnostics for vault, TWiN's Bridge, policy, and Roshi ecosystem")

    p_conn = sub.add_parser("connect", help="Connect signed-in Reddit browser session via TWiN's Bridge")
    p_conn.add_argument("--surface", default="home")
    p_conn.add_argument("--browser", default=None)
    p_conn.add_argument("--profile", default=None)

    p_sync = sub.add_parser("sync", help="Sync home or subreddit feed into local vault")
    p_sync.add_argument("subreddit", nargs="?", default="")
    p_sync.add_argument("--sort", default="hot")
    p_sync.add_argument("--limit", type=int, default=25)

    p_rules = sub.add_parser("rules", help="Inspect and cache subreddit rules, flairs, and self-promo policy")
    p_rules.add_argument("subreddit")
    p_rules.add_argument("--refresh", action="store_true")

    p_radar = sub.add_parser("radar", help="Run Organic Relevance Radar across target subreddits")
    p_radar.add_argument("--subreddits", required=True, help="Comma-separated subreddits (e.g. LocalLLaMA,mcp)")
    p_radar.add_argument("--keywords", required=True, help="Comma-separated keywords")
    p_radar.add_argument("--sort", default="new")
    p_radar.add_argument("--vault-only", action="store_true")

    p_safety = sub.add_parser("safety", help="Run pre-flight anti-spam cooldown & self-promo safety check")
    p_safety.add_argument("subreddit")
    p_safety.add_argument("--title", default="")
    p_safety.add_argument("--url", default="")
    p_safety.add_argument("--self-promo", action="store_true")

    p_search = sub.add_parser("search", help="Full-text FTS5 search across the local Reddit vault")
    p_search.add_argument("query")
    p_search.add_argument("--subreddit", default=None)
    p_search.add_argument("--limit", type=int, default=25)

    p_imp = sub.add_parser("import", help="Import an official Reddit GDPR Data Export ZIP or CSV folder")
    p_imp.add_argument("source_path")
    p_imp.add_argument("--account-id", default="")
    p_imp.add_argument("--username", default="")

    p_exp = sub.add_parser("export", help="Export SHA-256 verified Reddit archive bundle")
    p_exp.add_argument("--subreddit", default=None)
    p_exp.add_argument("--label", default="reddit-archive")

    p_draft = sub.add_parser("drafts", help="List or create local Reddit drafts")
    p_draft.add_argument("action", choices=["list", "create"], default="list")
    p_draft.add_argument("--subreddit", default="")
    p_draft.add_argument("--title", default="")
    p_draft.add_argument("--body", default="")
    p_draft.add_argument("--url", default="")
    p_draft.add_argument("--flair", default="")
    p_draft.add_argument("--self-promo", action="store_true")

    p_cad = sub.add_parser("cadence", help="List or preview staggered Reddit cadences")
    p_cad.add_argument("action", choices=["list", "plan"])
    p_cad.add_argument("--slug", default="")

    p_watch = sub.add_parser("watch", help="List, run, or delta-probe enabled watch rules")
    p_watch.add_argument("action", choices=["list", "run", "probe"], default="list", nargs="?")
    p_watch.add_argument("--vault-only", action="store_true")
    p_watch.add_argument("--account-id", default="")
    p_watch.add_argument("--subreddit", default="")
    p_watch.add_argument("--limit", type=int, default=50)
    p_watch.add_argument("--force", action="store_true")

    p_pol = sub.add_parser("policy", help="Inspect, lock, or unlock the local Reddit privacy policy")
    p_pol.add_argument("action", choices=["status", "lock", "unlock", "read-only-on", "read-only-off"])

    p_host = sub.add_parser("hosting", help="Manage local-only / Intranet hosting and Studio dashboard")
    p_host.add_argument(
        "action",
        choices=["status", "start", "enable-intranet", "disable-intranet", "rotate-token", "open-dashboard", "register"],
    )
    p_host.add_argument("--port", type=int, default=DEFAULT_DASHBOARD_PORT)

    return p


def main(argv: list[str] | None = None) -> int:
    apply_current_process_identity(plugin_id=SERVICE_ID, display_name=SERVICE_NAME)
    args = build_parser().parse_args(argv)
    vault = RedditVault()
    browser = RedditBrowserController(vault=vault)
    api = RedditOAuthClient(vault=vault)

    if args.cmd == "doctor":
        _print_json(
            {
                "service_id": SERVICE_ID,
                "service_name": SERVICE_NAME,
                "version": __version__,
                "canonical_url": f"{CANONICAL_URL}/",
                "storage_root": str(get_service_root()),
                "vault": vault.get_stats(),
                "hosting": get_hosting_status(),
                "browser": get_browser_diagnostics(),
                "ecosystem": get_ecosystem_status(),
                "policy": load_policy().to_dict(),
            }
        )
        return 0

    if args.cmd == "connect":
        _print_json(browser.connect_session(surface=args.surface, browser_id=args.browser, profile_directory=args.profile))
        return 0

    if args.cmd == "sync":
        _print_json(browser.sync_surface(surface="subreddits" if args.subreddit else "home", subreddit=args.subreddit, sort=args.sort, limit=args.limit))
        return 0

    if args.cmd == "rules":
        _print_json(inspect_subreddit_rules(args.subreddit, vault, api_client=api, browser_controller=browser, force_refresh=args.refresh))
        return 0

    if args.cmd == "radar":
        subs = [s.strip() for s in args.subreddits.split(",") if s.strip()]
        kws = [k.strip() for k in args.keywords.split(",") if k.strip()]
        _print_json(
            scan_organic_radar(
                subreddits=subs,
                keywords=kws,
                vault=vault,
                api_client=api,
                browser_controller=browser,
                sort=args.sort,
                use_vault_only=args.vault_only,
            )
        )
        return 0

    if args.cmd == "safety":
        _print_json(
            vault.check_posting_safety(
                subreddit=normalize_subreddit(args.subreddit),
                title=args.title,
                url=args.url,
                is_self_promo=args.self_promo,
            )
        )
        return 0

    if args.cmd == "search":
        _print_json({"results": vault.search(args.query, subreddit=args.subreddit, limit=args.limit)})
        return 0

    if args.cmd == "import":
        _print_json(import_reddit_gdpr_export(args.source_path, vault, account_id=args.account_id, username=args.username))
        return 0

    if args.cmd == "export":
        _print_json(vault.export_archive_bundle(subreddit=args.subreddit, label=args.label))
        return 0

    if args.cmd == "drafts":
        if args.action == "list":
            _print_json({"drafts": vault.list_drafts()})
        else:
            _print_json(
                {
                    "draft": vault.create_draft(
                        subreddit=args.subreddit,
                        title=args.title,
                        body=args.body,
                        url=args.url,
                        flair_text=args.flair,
                        is_self_promo=args.self_promo,
                    )
                }
            )
        return 0

    if args.cmd == "cadence":
        if args.action == "list":
            _print_json({"cadences": vault.list_cadences()})
        else:
            _print_json(plan_and_enqueue_cadence(vault, slug=args.slug, dry_run=True))
        return 0

    if args.cmd == "watch":
        if args.action == "list":
            _print_json({"watch_rules": vault.list_watch_rules()})
        elif args.action == "probe":
            _print_json(
                vault.delta_probe_vault(
                    account_id=args.account_id or None,
                    subreddit=args.subreddit or None,
                    limit=args.limit,
                    force=bool(args.force),
                )
            )
        else:
            _print_json(run_enabled_watch_rules(vault, api_client=api, browser_controller=browser, use_vault_only=args.vault_only))
        return 0

    if args.cmd == "policy":
        pol = load_policy()
        if args.action == "status":
            _print_json({"policy": pol.to_dict()})
            return 0
        if args.action == "lock":
            pol.locked = True
            save_policy(pol, allow_unlock_via_cli=True)
        elif args.action == "unlock":
            pol.locked = False
            save_policy(pol, allow_unlock_via_cli=True)
        elif args.action == "read-only-on":
            pol.read_only_mode = True
            save_policy(pol, allow_unlock_via_cli=True)
        elif args.action == "read-only-off":
            pol.read_only_mode = False
            save_policy(pol, allow_unlock_via_cli=True)
        _print_json({"status": "updated", "policy": pol.to_dict()})
        return 0

    if args.cmd == "hosting":
        if args.action == "status":
            _print_json(get_hosting_status(port=args.port))
            return 0
        if args.action == "enable-intranet":
            _print_json(enable_intranet(port=args.port))
            return 0
        if args.action == "disable-intranet":
            _print_json(disable_intranet(port=args.port))
            return 0
        if args.action == "rotate-token":
            _print_json(rotate_token(port=args.port))
            return 0
        if args.action == "register":
            _print_json(register_with_server_manager(port=args.port))
            return 0
        if args.action == "open-dashboard":
            _print_json(open_dashboard_window(port=args.port))
            return 0
        if args.action == "start":
            serve_dashboard(port=args.port)
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
