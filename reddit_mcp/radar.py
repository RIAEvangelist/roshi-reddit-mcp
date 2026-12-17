"""Organic Relevance Radar & Community Watch Engine for Roshi's Reddit MCP.

Monitors target subreddits (e.g. local AI, MCP, self-hosted, open-source communities)
for genuine discussions where Roshi MCPs or KEMPO-100 benchmarks authentically help —
never blind link drops or spam.

Scores posts deterministically (0..100) using keyword relevance, exclusion filters,
help-seeking intent, discussion velocity, freshness window, and cached subreddit rule health.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

from .policy import load_policy, normalize_subreddit
from .reddit_api import RedditOAuthClient
from .roshi_ecosystem import notify_speech, publish_agent_board_event
from .vault import RedditVault

_HELP_INTENT_RE = re.compile(
    r"(\?|how\s+do\s+i|looking\s+for|recommend|alternative|benchmark|eval|evaluate|local[\-\s]?first|self[\-\s]?host|mcp|tool\s+for|anyone\s+using|best\s+way)",
    re.IGNORECASE,
)


def score_opportunity(
    post: dict[str, Any],
    *,
    keywords: list[str],
    exclude_keywords: list[str] | None = None,
    max_age_hours: float = 48.0,
    min_score: int = 1,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Return relevance score (0..100), matched keywords, and suggested organic angle."""
    title = str(post.get("title") or "")
    body = str(post.get("body") or "")
    title_low = title.lower()
    body_low = body.lower()
    full_low = f"{title_low}\n{body_low}"

    for ex in exclude_keywords or []:
        clean_ex = str(ex or "").strip().lower()
        if clean_ex and clean_ex in full_low:
            return {"matched": False, "relevance_score": 0.0, "matched_keywords": [], "reason": f"excluded:{clean_ex}"}

    score_val = int(post.get("score") or 0)
    if score_val < int(min_score):
        return {"matched": False, "relevance_score": 0.0, "matched_keywords": [], "reason": "below_min_score"}

    now = now_ts if now_ts is not None else dt.datetime.now(dt.timezone.utc).timestamp()
    created = float(post.get("created_utc") or 0.0)
    age_h = ((now - created) / 3600.0) if created > 0 else 6.0
    if max_age_hours > 0 and created > 0 and age_h > max_age_hours:
        return {"matched": False, "relevance_score": 0.0, "matched_keywords": [], "reason": "too_old"}

    matched_kws: list[str] = []
    kw_points = 0.0
    for kw in keywords or []:
        clean = str(kw or "").strip()
        if not clean:
            continue
        low = clean.lower()
        in_title = low in title_low
        in_body = low in body_low
        if in_title or in_body:
            matched_kws.append(clean)
            kw_points += 24.0 if in_title else 11.0

    if keywords and not matched_kws:
        return {"matched": False, "relevance_score": 0.0, "matched_keywords": [], "reason": "no_keyword_match"}

    # Freshness bonus: sweet spot is <12h old
    freshness = max(0.0, 22.0 * (1.0 - min(age_h, max(1.0, max_age_hours)) / max(1.0, max_age_hours)))
    # Engagement velocity bonus (rewards active discussions that aren't already buried in 500 comments)
    num_comments = int(post.get("num_comments") or 0)
    engagement = min(18.0, (score_val * 0.25) + (num_comments * 0.45))
    if num_comments > 250:
        engagement *= 0.65
    # Help-seeking / discussion intent bonus
    intent_hits = len(_HELP_INTENT_RE.findall(f"{title} {body[:400]}"))
    intent_bonus = min(15.0, intent_hits * 5.0)

    total = round(min(100.0, kw_points + freshness + engagement + intent_bonus), 1)
    if intent_hits > 0:
        angle = f"Helpful organic reply addressing {', '.join(matched_kws[:3])}; share concrete technical detail first, mention link only if directly relevant."
    else:
        angle = f"Join discussion on {', '.join(matched_kws[:3])} with practical local-first takeaways (avoid hard pitch)."

    return {
        "matched": True,
        "relevance_score": total,
        "matched_keywords": matched_kws,
        "age_hours": round(age_h, 1),
        "suggested_angle": angle,
    }


def scan_organic_radar(
    *,
    subreddits: list[str],
    keywords: list[str],
    vault: RedditVault,
    api_client: RedditOAuthClient | None = None,
    browser_controller: Any = None,
    exclude_keywords: list[str] | None = None,
    sort: str = "new",
    limit_per_subreddit: int = 25,
    min_score: int = 1,
    max_age_hours: float = 48.0,
    min_relevance: float = 20.0,
    use_vault_only: bool = False,
    account_id: str = "",
    notify_board: bool = False,
    notify_speech_alerts: bool = False,
) -> dict[str, Any]:
    """Scan target subreddits (live or vault-cached) and surface high-relevance organic threads."""
    pol = load_policy(vault.config_dir)
    pol.assert_surface_allowed("radar")

    subs = [normalize_subreddit(s) for s in subreddits if normalize_subreddit(s) and not pol.is_subreddit_ignored(s)]
    if not subs:
        raise ValueError("Provide at least one allowed subreddit to scan.")

    opportunities: list[dict[str, Any]] = []
    scanned_posts = 0
    errors: list[dict[str, Any]] = []

    for sub in subs:
        posts: list[dict[str, Any]] = []
        if not use_vault_only:
            fetched_live = False
            if api_client is not None:
                res = api_client.fetch_subreddit_listing(
                    sub,
                    sort=sort,
                    limit=limit_per_subreddit,
                    account_id=account_id,
                )
                if res.get("ok"):
                    posts = res.get("posts") or []
                    fetched_live = True
            if not fetched_live and browser_controller is not None:
                try:
                    res = browser_controller.fetch_subreddit_posts_live(sub, sort=sort, limit=limit_per_subreddit)
                    if res.get("ok"):
                        posts = res.get("posts") or []
                        fetched_live = True
                except Exception as exc:
                    errors.append({"subreddit": sub, "error": str(exc)})
            if not fetched_live:
                posts = vault.list_posts(subreddit=sub, limit=limit_per_subreddit)
        else:
            posts = vault.list_posts(subreddit=sub, limit=limit_per_subreddit)

        sub_cached = vault.get_subreddit(sub)
        rule_status = "rules_cached" if (sub_cached and sub_cached.get("rules")) else "rules_unchecked"

        for p in posts:
            scanned_posts += 1
            vault.upsert_post(
                post_id=str(p.get("post_id") or ""),
                subreddit=sub,
                surface="radar",
                author=str(p.get("author") or ""),
                title=str(p.get("title") or ""),
                body=str(p.get("body") or ""),
                url=str(p.get("url") or ""),
                permalink=str(p.get("permalink") or ""),
                flair_text=str(p.get("flair_text") or ""),
                score=int(p.get("score") or 0),
                upvote_ratio=float(p.get("upvote_ratio") or 1.0),
                num_comments=int(p.get("num_comments") or 0),
                created_utc=float(p.get("created_utc") or 0.0),
            )
            scored = score_opportunity(
                p,
                keywords=keywords,
                exclude_keywords=exclude_keywords,
                max_age_hours=max_age_hours,
                min_score=min_score,
            )
            if not scored.get("matched") or float(scored.get("relevance_score") or 0.0) < float(min_relevance):
                continue
            saved = vault.upsert_radar_opportunity(
                subreddit=sub,
                post_id=str(p.get("post_id") or ""),
                title=str(p.get("title") or ""),
                body_excerpt=str(p.get("body") or "")[:600],
                author=str(p.get("author") or ""),
                permalink=str(p.get("permalink") or ""),
                score=int(p.get("score") or 0),
                num_comments=int(p.get("num_comments") or 0),
                upvote_ratio=float(p.get("upvote_ratio") or 1.0),
                created_utc=float(p.get("created_utc") or 0.0),
                relevance_score=float(scored["relevance_score"]),
                matched_keywords=scored["matched_keywords"],
                suggested_angle=scored["suggested_angle"],
                rule_status=rule_status,
            )
            if not saved.get("ignored"):
                opportunities.append(saved)

    opportunities.sort(key=lambda x: float(x.get("relevance_score") or 0.0), reverse=True)
    if opportunities and notify_board:
        top = opportunities[0]
        publish_agent_board_event(
            subject=f"Reddit Radar: {len(opportunities)} organic opportunity match(es)",
            body=(
                f"Top hit (score {top['relevance_score']}): r/{top['subreddit']} — {top['title']} "
                f"({top.get('permalink') or top['post_id']})"
            ),
            topic="reddit.radar",
        )
    if opportunities and notify_speech_alerts:
        notify_speech(f"Reddit radar found {len(opportunities)} relevant discussions.")

    vault.log_audit(
        "scan_organic_radar",
        {"subreddits": subs, "scanned_posts": scanned_posts, "matches": len(opportunities)},
    )
    return {
        "status": "ok",
        "subreddits": subs,
        "scanned_posts": scanned_posts,
        "match_count": len(opportunities),
        "opportunities": opportunities,
        "errors": errors,
    }


def run_enabled_watch_rules(
    vault: RedditVault,
    *,
    api_client: RedditOAuthClient | None = None,
    browser_controller: Any = None,
    use_vault_only: bool = False,
) -> dict[str, Any]:
    """Execute all enabled watch rules and aggregate organic matches."""
    rules = vault.list_watch_rules(enabled_only=True)
    results = []
    total_matches = 0
    for rule in rules:
        res = scan_organic_radar(
            subreddits=rule.get("subreddits") or [],
            keywords=rule.get("keywords") or [],
            exclude_keywords=rule.get("exclude_keywords") or [],
            vault=vault,
            api_client=api_client,
            browser_controller=browser_controller,
            min_score=int(rule.get("min_score") or 1),
            max_age_hours=float(rule.get("max_age_hours") or 48.0),
            use_vault_only=use_vault_only,
            notify_board=bool(rule.get("notify_board")),
            notify_speech_alerts=bool(rule.get("notify_speech")),
        )
        vault.touch_watch_rule(rule["rule_id"])
        total_matches += int(res.get("match_count") or 0)
        results.append({"rule_id": rule["rule_id"], "name": rule["name"], **res})
    return {"status": "ok", "rules_run": len(results), "total_matches": total_matches, "results": results}
