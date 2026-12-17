"""Recurring Content Cadence & Subreddit-Safe Staggering Engine for Roshi's Reddit MCP.

Plans timezone-aware posting slots across multiple subreddits while enforcing:
  - Reddit 300-character title limit
  - Media file existence checks
  - Per-subreddit minimum cooldown gaps (`min_subreddit_gap_hours`, default 48h) so a
    campaign never double-posts the same community too quickly
  - Subreddit rule, flair, and self-promo ratio validation via `RedditVault.check_posting_safety`
  - Strict `dry_run=True` preview gate before queuing/scheduling any episode
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from .policy import load_policy, normalize_subreddit
from .vault import RedditVault

_WEEKDAY_MAP: dict[str, int] = {
    "mon": 0,
    "monday": 0,
    "tue": 1,
    "tues": 1,
    "tuesday": 1,
    "wed": 2,
    "wednesday": 2,
    "thu": 3,
    "thur": 3,
    "thurs": 3,
    "thursday": 3,
    "fri": 4,
    "friday": 4,
    "sat": 5,
    "saturday": 5,
    "sun": 6,
    "sunday": 6,
}


def parse_weekdays(weekdays: list[str] | str) -> list[int]:
    if isinstance(weekdays, str):
        raw = [p.strip() for p in weekdays.replace(";", ",").split(",") if p.strip()]
    else:
        raw = [str(p).strip() for p in weekdays if str(p).strip()]
    nums: list[int] = []
    for tok in raw:
        key = tok.lower()
        if key not in _WEEKDAY_MAP:
            raise ValueError(f"Unsupported weekday {tok!r}. Use mon, tue, wed, thu, fri, sat, sun.")
        idx = _WEEKDAY_MAP[key]
        if idx not in nums:
            nums.append(idx)
    if not nums:
        raise ValueError("At least one weekday is required.")
    return sorted(nums)


def generate_cadence_slots(
    *,
    count: int,
    weekdays: list[str] | str,
    post_time_local: str = "09:30",
    timezone_name: str = "America/Chicago",
    start_after_iso: str = "",
    avoid_iso_dates: set[str] | None = None,
) -> list[str]:
    """Return `count` ISO-8601 timezone-aware timestamps matching `weekdays` & `post_time_local`."""
    if count <= 0:
        return []
    try:
        tz = ZoneInfo(timezone_name)
    except Exception:
        tz = dt.timezone(dt.timedelta(hours=-6)) if "Chicago" in timezone_name else dt.timezone.utc
    allowed_days = set(parse_weekdays(weekdays))
    hh, mm = (int(x) for x in post_time_local.strip().split(":", 1))
    if start_after_iso.strip():
        base = dt.datetime.fromisoformat(start_after_iso.strip().replace("Z", "+00:00"))
        if base.tzinfo is None:
            base = base.replace(tzinfo=tz)
        else:
            base = base.astimezone(tz)
    else:
        base = dt.datetime.now(tz)

    avoid = avoid_iso_dates or set()
    slots: list[str] = []
    cursor_date = base.date()
    guard = 0
    while len(slots) < count and guard < 1500:
        guard += 1
        if cursor_date.weekday() in allowed_days:
            cand = dt.datetime(cursor_date.year, cursor_date.month, cursor_date.day, hh, mm, tzinfo=tz)
            if cand > base and cursor_date.isoformat() not in avoid:
                slots.append(cand.isoformat())
        cursor_date += dt.timedelta(days=1)
    return slots


def validate_reddit_item(item: dict[str, Any], vault: RedditVault | None = None, *, account_id: str = "") -> dict[str, Any]:
    """Validate Reddit post title length, media files, and subreddit safety/rules."""
    title = str(item.get("title") or "").strip()
    subreddit = normalize_subreddit(item.get("subreddit"))
    media_paths = [str(p or "").strip() for p in (item.get("media_paths") or []) if str(p or "").strip()]
    missing_media = [p for p in media_paths if not Path(p).expanduser().exists()]
    warnings: list[str] = []
    blockers: list[str] = []

    if not subreddit:
        blockers.append("Subreddit is required.")
    if not title:
        blockers.append("Post title is required.")
    elif len(title) > 300:
        blockers.append(f"Reddit post title is {len(title)} chars (hard limit is 300 chars).")
    if missing_media:
        blockers.append(f"Missing media files: {missing_media}")

    safety: dict[str, Any] = {}
    if vault is not None and subreddit:
        safety = vault.check_posting_safety(
            subreddit=subreddit,
            account_id=account_id,
            title=title,
            url=str(item.get("url") or ""),
            kind=str(item.get("kind") or "self"),
            flair_text=str(item.get("flair_text") or ""),
            is_self_promo=bool(item.get("is_self_promo", False)),
        )
        blockers.extend(safety.get("blockers") or [])
        warnings.extend(safety.get("warnings") or [])

    return {
        "valid": not blockers,
        "subreddit": subreddit,
        "title_length": len(title),
        "media_count": len(media_paths),
        "missing_media": missing_media,
        "blockers": blockers,
        "warnings": warnings,
        "safety_check": safety,
    }


def plan_and_enqueue_cadence(
    vault: RedditVault,
    *,
    slug: str,
    start_after_iso: str = "",
    avoid_iso_dates: set[str] | None = None,
    dry_run: bool = True,
    confirm: bool = False,
) -> dict[str, Any]:
    """Plan staggered Reddit cadence slots (respecting per-subreddit cooldown) and optionally enqueue."""
    pol = load_policy(vault.config_dir)
    pol.assert_outbound_allowed("enqueue_reddit_cadence", dry_run=dry_run, confirm=confirm)
    cad = vault.get_cadence(slug)
    if not cad:
        raise KeyError(f"Cadence not found: {slug}")
    items = [i for i in vault.list_cadence_items(slug) if i.get("status") in ("staged", "draft", "queued")]
    if not items:
        return {"status": "empty", "cadence": cad, "plan": []}

    # Generate extra slots so per-subreddit spacing can skip a slot if needed
    raw_slots = generate_cadence_slots(
        count=len(items) * 3,
        weekdays=cad.get("weekdays") or ["tue", "thu"],
        post_time_local=str(cad.get("post_time_local") or "09:30"),
        timezone_name=str(cad.get("timezone") or "America/Chicago"),
        start_after_iso=start_after_iso,
        avoid_iso_dates=avoid_iso_dates,
    )
    min_gap_h = max(float(cad.get("min_subreddit_gap_hours") or 48.0), float(pol.subreddit_cooldown_hours))
    last_sub_dt: dict[str, dt.datetime] = {}
    slot_idx = 0
    plan: list[dict[str, Any]] = []

    for item in items:
        sub = normalize_subreddit(item.get("subreddit"))
        chosen_slot = ""
        while slot_idx < len(raw_slots):
            cand_iso = raw_slots[slot_idx]
            slot_idx += 1
            cand_dt = dt.datetime.fromisoformat(cand_iso)
            prev = last_sub_dt.get(sub)
            if prev is not None and (cand_dt - prev).total_seconds() < min_gap_h * 3600.0:
                continue
            chosen_slot = cand_iso
            last_sub_dt[sub] = cand_dt
            break
        validation = validate_reddit_item(item, vault=vault, account_id=str(cad.get("account_id") or ""))
        plan.append(
            {
                "item_id": item["item_id"],
                "seq": item["seq"],
                "subreddit": sub,
                "title": item["title"],
                "scheduled_for": chosen_slot,
                "validation": validation,
            }
        )

    if dry_run:
        return {
            "status": "dry_run_preview",
            "cadence": cad,
            "min_subreddit_gap_hours": min_gap_h,
            "count": len(plan),
            "plan": plan,
        }

    queued = []
    for entry in plan:
        if not entry["validation"]["valid"] or not entry["scheduled_for"]:
            continue
        updated = vault.update_cadence_item_schedule(entry["item_id"], entry["scheduled_for"], status="queued")
        queued.append(updated)
    vault.log_audit("enqueue_cadence", {"slug": slug, "queued_count": len(queued)})
    return {
        "status": "queued",
        "cadence": cad,
        "queued_count": len(queued),
        "plan": plan,
    }
