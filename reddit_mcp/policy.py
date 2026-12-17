"""CLI-lockable privacy, surface scope, ignore lists, redaction & Reddit anti-spam safety policy.

Stored strictly outside source repositories under `<TWiN/Roshi-MCP>/reddit/state/policy.json`.

Security & Community-Safety Invariants:
  - Outbound mutations (submitting posts, crossposts, comments, DMs/chats, votes, or
    moderation actions) ALWAYS default to `dry_run=True` and require explicit
    `dry_run=False, confirm=True` — AND are completely blocked if `read_only_mode=True`.
  - Anti-spam / anti-shadowban guardrails: tracks per-subreddit posting cooldowns,
    global posting cooldown, and Reddit's organic-to-self-promotion ratio (default max 10%)
    so accounts remain welcome community contributors and never trigger AutoMod/shadowbans.
  - Zero vote manipulation, brigading, or bulk automated follow/DM spam (`max_batch_mutations`
    capped conservatively).
  - When locked from the CLI (`roshi-reddit-cli policy lock`), no AI agent can weaken ignore
    lists, redaction rules, `read_only_mode`, cooldown thresholds, or allowed surfaces.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SUPPORTED_SURFACES
from .config import ensure_private_dir, get_default_config_dir, get_shared_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP tool attempts to modify a CLI-locked Reddit privacy policy."""


class PolicyViolationError(PermissionError):
    """Raised when an operation is blocked by the local Reddit safety or privacy policy."""


def _load_shared_privacy_patterns() -> list[dict[str, str]]:
    """Load optional cross-MCP user redaction patterns from `<TWiN/Roshi-MCP>/shared/privacy_patterns.json`."""
    path = get_shared_dir() / "privacy_patterns.json"
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [r for r in raw if isinstance(r, dict) and r.get("pattern")]
        if isinstance(raw, dict) and isinstance(raw.get("patterns"), list):
            return [r for r in raw["patterns"] if isinstance(r, dict) and r.get("pattern")]
    except Exception:
        pass
    return []


DEFAULT_REDACTION_PATTERNS: list[dict[str, str]] = [
    {
        "name": "reddit_oauth_bearer",
        "pattern": r"(?i)\bBearer\s+[A-Za-z0-9._\-]{24,}\b",
        "replacement": "Bearer [REDACTED-REDDIT-TOKEN]",
    },
    {
        "name": "reddit_session_cookie",
        "pattern": r"(?i)\breddit_session=[^;\s]{12,}",
        "replacement": "reddit_session=[REDACTED-COOKIE]",
    },
    {
        "name": "reddit_token_v2_cookie",
        "pattern": r"(?i)\btoken_v2=[^;\s]{16,}",
        "replacement": "token_v2=[REDACTED-COOKIE]",
    },
    {
        "name": "reddit_loid_cookie",
        "pattern": r"(?i)\bloid=[^;\s]{12,}",
        "replacement": "loid=[REDACTED-COOKIE]",
    },
    {
        "name": "otp_code",
        "pattern": r"(?i)\b(?:confirmation|verification|security|login|pin|2fa)\s+code(?:\s+is)?[:\s]+(\d{4,8})\b",
        "replacement": "[REDACTED-2FA-CODE]",
    },
    {"name": "ssn", "pattern": r"\b\d{3}-\d{2}-\d{4}\b", "replacement": "[REDACTED-SSN]"},
    {"name": "card_number", "pattern": r"\b(?:\d[ -]*?){13,16}\b", "replacement": "[REDACTED-CARD]"},
]


def normalize_subreddit(name: str | None) -> str:
    """Normalize `r/LocalLLaMA`, `/r/LocalLLaMA/`, or `LocalLLaMA` -> `localllama`."""
    raw = str(name or "").strip().lower()
    raw = re.sub(r"^https?://(?:www\.|old\.|new\.|sh\.)?reddit\.com/", "", raw)
    raw = raw.strip("/")
    if raw.startswith("r/"):
        raw = raw[2:]
    raw = raw.split("/", 1)[0].strip()
    return raw


def normalize_username(name: str | None) -> str:
    """Normalize `u/alice`, `/u/alice/`, or `alice` -> `alice`."""
    raw = str(name or "").strip().lower()
    raw = raw.strip("/")
    if raw.startswith("u/"):
        raw = raw[2:]
    elif raw.startswith("user/"):
        raw = raw[5:]
    return raw.split("/", 1)[0].strip()


@dataclass
class RedditPolicy:
    locked: bool = False
    read_only_mode: bool = False
    require_dry_run_confirmation: bool = True
    max_batch_mutations: int = 5
    subreddit_cooldown_hours: float = 24.0
    global_post_cooldown_minutes: float = 15.0
    max_self_promo_ratio: float = 0.10
    self_promo_window_days: int = 30
    require_rule_check_before_post: bool = True
    allowed_surfaces: list[str] = field(default_factory=lambda: list(SUPPORTED_SURFACES))
    ignored_accounts: list[str] = field(default_factory=list)
    ignored_subreddits: list[str] = field(default_factory=list)
    ignored_users: list[str] = field(default_factory=list)
    ignored_threads: list[str] = field(default_factory=list)
    ignored_keywords: list[str] = field(default_factory=list)
    redaction_patterns: list[dict[str, str]] = field(
        default_factory=lambda: [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "locked": bool(self.locked),
            "read_only_mode": bool(self.read_only_mode),
            "require_dry_run_confirmation": bool(self.require_dry_run_confirmation),
            "max_batch_mutations": int(max(1, min(20, self.max_batch_mutations))),
            "subreddit_cooldown_hours": float(max(0.0, self.subreddit_cooldown_hours)),
            "global_post_cooldown_minutes": float(max(0.0, self.global_post_cooldown_minutes)),
            "max_self_promo_ratio": float(max(0.01, min(1.0, self.max_self_promo_ratio))),
            "self_promo_window_days": int(max(1, min(365, self.self_promo_window_days))),
            "require_rule_check_before_post": bool(self.require_rule_check_before_post),
            "allowed_surfaces": [s for s in self.allowed_surfaces if s in SUPPORTED_SURFACES]
            or list(SUPPORTED_SURFACES),
            "ignored_accounts": list(self.ignored_accounts),
            "ignored_subreddits": [normalize_subreddit(s) for s in self.ignored_subreddits if normalize_subreddit(s)],
            "ignored_users": [normalize_username(u) for u in self.ignored_users if normalize_username(u)],
            "ignored_threads": list(self.ignored_threads),
            "ignored_keywords": list(self.ignored_keywords),
            "redaction_patterns": list(self.redaction_patterns),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RedditPolicy":
        p = cls()
        if not isinstance(data, dict):
            return p
        p.locked = bool(data.get("locked", False))
        p.read_only_mode = bool(data.get("read_only_mode", False))
        p.require_dry_run_confirmation = bool(data.get("require_dry_run_confirmation", True))
        try:
            p.max_batch_mutations = int(max(1, min(20, int(data.get("max_batch_mutations", 5)))))
        except (TypeError, ValueError):
            p.max_batch_mutations = 5
        try:
            p.subreddit_cooldown_hours = float(max(0.0, float(data.get("subreddit_cooldown_hours", 24.0))))
        except (TypeError, ValueError):
            p.subreddit_cooldown_hours = 24.0
        try:
            p.global_post_cooldown_minutes = float(max(0.0, float(data.get("global_post_cooldown_minutes", 15.0))))
        except (TypeError, ValueError):
            p.global_post_cooldown_minutes = 15.0
        try:
            p.max_self_promo_ratio = float(max(0.01, min(1.0, float(data.get("max_self_promo_ratio", 0.10)))))
        except (TypeError, ValueError):
            p.max_self_promo_ratio = 0.10
        try:
            p.self_promo_window_days = int(max(1, min(365, int(data.get("self_promo_window_days", 30)))))
        except (TypeError, ValueError):
            p.self_promo_window_days = 30
        p.require_rule_check_before_post = bool(data.get("require_rule_check_before_post", True))
        if isinstance(data.get("allowed_surfaces"), list):
            p.allowed_surfaces = [s for s in data["allowed_surfaces"] if s in SUPPORTED_SURFACES] or list(
                SUPPORTED_SURFACES
            )
        for attr in ("ignored_accounts", "ignored_threads", "ignored_keywords"):
            if isinstance(data.get(attr), list):
                setattr(p, attr, [str(v).strip() for v in data[attr] if str(v).strip()])
        if isinstance(data.get("ignored_subreddits"), list):
            p.ignored_subreddits = [
                normalize_subreddit(v) for v in data["ignored_subreddits"] if normalize_subreddit(v)
            ]
        if isinstance(data.get("ignored_users"), list):
            p.ignored_users = [normalize_username(v) for v in data["ignored_users"] if normalize_username(v)]
        if isinstance(data.get("redaction_patterns"), list):
            p.redaction_patterns = [
                {
                    "name": str(item.get("name") or "custom"),
                    "pattern": str(item.get("pattern") or ""),
                    "replacement": str(item.get("replacement") or "[REDACTED]"),
                }
                for item in data["redaction_patterns"]
                if isinstance(item, dict) and str(item.get("pattern") or "").strip()
            ]
        return p

    def assert_surface_allowed(self, surface: str) -> None:
        clean = str(surface or "").strip().lower()
        if clean not in SUPPORTED_SURFACES:
            raise PolicyViolationError(f"Unsupported Reddit surface: {surface!r}")
        if clean not in self.allowed_surfaces:
            raise PolicyViolationError(f"Surface {clean!r} is disabled by local Reddit privacy policy.")

    def assert_outbound_allowed(self, action: str, *, dry_run: bool, confirm: bool) -> None:
        if dry_run:
            return
        if self.read_only_mode:
            raise PolicyViolationError(
                f"Outbound Reddit action {action!r} is blocked because read_only_mode is enabled."
            )
        if self.require_dry_run_confirmation and not confirm:
            raise PolicyViolationError(
                f"Outbound Reddit action {action!r} requires dry_run=False AND confirm=True after user review."
            )

    def is_account_ignored(self, account_id: str | None) -> bool:
        clean = str(account_id or "").strip().lower()
        return bool(clean and clean in {a.lower() for a in self.ignored_accounts})

    def is_subreddit_ignored(self, subreddit: str | None) -> bool:
        clean = normalize_subreddit(subreddit)
        return bool(clean and clean in {normalize_subreddit(s) for s in self.ignored_subreddits})

    def is_user_ignored(self, username: str | None) -> bool:
        clean = normalize_username(username)
        return bool(clean and clean in {normalize_username(u) for u in self.ignored_users})

    def is_thread_ignored(self, thread_id: str | None) -> bool:
        clean = str(thread_id or "").strip().lower()
        return bool(clean and clean in {t.lower() for t in self.ignored_threads})

    def text_hits_ignored_keyword(self, text: str | None) -> bool:
        low = str(text or "").lower()
        if not low or not self.ignored_keywords:
            return False
        return any(kw.lower() in low for kw in self.ignored_keywords if kw.strip())

    def redact_text(self, text: str | None) -> str:
        out = str(text or "")
        if not out:
            return ""
        all_patterns = list(self.redaction_patterns) + _load_shared_privacy_patterns()
        for rule in all_patterns:
            pat = str(rule.get("pattern") or "").strip()
            repl = str(rule.get("replacement") or "[REDACTED]")
            if not pat:
                continue
            try:
                out = re.sub(pat, repl, out)
            except re.error:
                continue
        return out


def policy_path(config_dir: Path | None = None) -> Path:
    return Path(config_dir or get_default_config_dir()) / "policy.json"


def load_policy(config_dir: Path | None = None) -> RedditPolicy:
    path = policy_path(config_dir)
    if not path.is_file():
        return RedditPolicy()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return RedditPolicy.from_dict(raw)
    except Exception:
        return RedditPolicy()


def save_policy(
    policy: RedditPolicy,
    config_dir: Path | None = None,
    *,
    allow_unlock_via_cli: bool = False,
) -> RedditPolicy:
    existing = load_policy(config_dir)
    if existing.locked and not allow_unlock_via_cli:
        raise PolicyLockedError(
            "Reddit privacy policy is CLI-locked. Run `roshi-reddit-cli policy unlock` from the terminal to modify it."
        )
    path = policy_path(config_dir)
    ensure_private_dir(path.parent)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(policy.to_dict(), indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return policy
