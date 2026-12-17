"""Optional Official Reddit OAuth2 API client with DPAPI/PBKDF2 encrypted token storage.

Supports Reddit OAuth2 User Context access/refresh tokens (`https://oauth.reddit.com`)
with honest `User-Agent`, rate-limit header tracking (`X-Ratelimit-Remaining` / `Reset`),
and strict dry-run gates on all outbound mutations. Never logs or echoes raw tokens or
client secrets.
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any

import httpx

from .config import (
    REDDIT_OAUTH_BASE_URL,
    REDDIT_USER_AGENT,
    REDDIT_WEB_BASE_URL,
    ensure_private_dir,
    get_default_config_dir,
    mask_secret,
)
from .crypto import read_encrypted_json, write_encrypted_json
from .policy import load_policy, normalize_subreddit, normalize_username
from .vault import RedditVault


def _tokens_dir(config_dir: Path | None = None) -> Path:
    return ensure_private_dir(Path(config_dir or get_default_config_dir()) / "tokens")


def _safe_slug(account_id: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", str(account_id or "").strip())
    if not clean:
        raise ValueError("account_id is required")
    return clean[:120]


def _token_file(account_id: str, config_dir: Path | None = None) -> Path:
    return _tokens_dir(config_dir) / f"{_safe_slug(account_id)}.enc.json"


def store_api_credentials(
    *,
    account_id: str,
    access_token: str = "",
    refresh_token: str = "",
    client_id: str = "",
    client_secret: str = "",
    username: str = "",
    display_name: str = "",
    user_agent: str = "",
    vault: RedditVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt and persist Reddit OAuth2 credentials locally (never echoed in output)."""
    clean_access = str(access_token or "").strip()
    clean_refresh = str(refresh_token or "").strip()
    clean_cid = str(client_id or "").strip()
    if not clean_access and not (clean_refresh and clean_cid):
        raise ValueError("Provide access_token, or refresh_token + client_id (with optional client_secret).")
    uname = normalize_username(username)
    payload = {
        "account_id": account_id.strip(),
        "access_token": clean_access,
        "refresh_token": clean_refresh,
        "client_id": clean_cid,
        "client_secret": str(client_secret or "").strip(),
        "username": uname,
        "display_name": str(display_name or "").strip() or (f"u/{uname}" if uname else account_id.strip()),
        "user_agent": str(user_agent or "").strip() or REDDIT_USER_AGENT,
        "stored_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    path = _token_file(account_id, config_dir=config_dir)
    write_encrypted_json(path, payload, config_dir=config_dir)
    preview = mask_secret(clean_access or clean_refresh or clean_cid)
    if vault is not None:
        vault.upsert_account(
            account_id=account_id.strip(),
            auth_mode="reddit_oauth2",
            username=uname,
            display_name=payload["display_name"],
            status="configured",
            meta={"token_preview": preview},
        )
    return {
        "status": "stored",
        "account_id": account_id.strip(),
        "auth_mode": "reddit_oauth2",
        "username": uname,
        "token_preview": preview,
        "encrypted_path": str(path),
    }


def load_api_credentials(account_id: str, config_dir: Path | None = None) -> dict[str, Any]:
    path = _token_file(account_id, config_dir=config_dir)
    if not path.is_file():
        raise FileNotFoundError(f"No encrypted Reddit OAuth2 credentials found for account_id={account_id!r}.")
    return read_encrypted_json(path, config_dir=config_dir)


def has_api_credentials(account_id: str, config_dir: Path | None = None) -> bool:
    try:
        return _token_file(account_id, config_dir=config_dir).is_file()
    except Exception:
        return False


class RedditOAuthClient:
    """Official Reddit OAuth2 HTTP client (opt-in complement to TWiN's Bridge MV3)."""

    def __init__(self, vault: RedditVault, *, config_dir: Path | None = None) -> None:
        self.vault = vault
        self.config_dir = config_dir or vault.config_dir
        self.last_rate_limit: dict[str, Any] = {}

    def _capture_rate_limit(self, headers: Any) -> dict[str, Any]:
        info = {
            "remaining": headers.get("x-ratelimit-remaining", ""),
            "used": headers.get("x-ratelimit-used", ""),
            "reset_seconds": headers.get("x-ratelimit-reset", ""),
        }
        self.last_rate_limit = info
        return info

    def _headers(self, creds: dict[str, Any]) -> dict[str, str]:
        tok = str(creds.get("access_token") or "").strip()
        if not tok:
            raise ValueError("Stored Reddit OAuth2 credentials contain no access_token. Refresh or update credentials.")
        return {
            "Authorization": f"Bearer {tok}",
            "User-Agent": str(creds.get("user_agent") or REDDIT_USER_AGENT),
            "Accept": "application/json",
        }

    def refresh_access_token(self, account_id: str) -> dict[str, Any]:
        creds = load_api_credentials(account_id, config_dir=self.config_dir)
        refresh = str(creds.get("refresh_token") or "").strip()
        cid = str(creds.get("client_id") or "").strip()
        csec = str(creds.get("client_secret") or "").strip()
        if not refresh or not cid:
            return {"ok": False, "error": "refresh_token and client_id are required to refresh OAuth2 token."}
        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(
                    f"{REDDIT_WEB_BASE_URL}/api/v1/access_token",
                    auth=(cid, csec),
                    headers={"User-Agent": str(creds.get("user_agent") or REDDIT_USER_AGENT)},
                    data={"grant_type": "refresh_token", "refresh_token": refresh},
                )
                data = resp.json() if resp.content else {}
            if resp.status_code >= 400 or not data.get("access_token"):
                return {"ok": False, "status_code": resp.status_code, "error": data}
            creds["access_token"] = str(data["access_token"])
            if data.get("refresh_token"):
                creds["refresh_token"] = str(data["refresh_token"])
            creds["refreshed_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
            write_encrypted_json(_token_file(account_id, config_dir=self.config_dir), creds, config_dir=self.config_dir)
            return {"ok": True, "account_id": account_id, "token_preview": mask_secret(creds["access_token"])}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def verify_account(self, account_id: str) -> dict[str, Any]:
        creds = load_api_credentials(account_id, config_dir=self.config_dir)
        url = f"{REDDIT_OAUTH_BASE_URL}/api/v1/me"
        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.get(url, headers=self._headers(creds))
                rl = self._capture_rate_limit(resp.headers)
                data = resp.json() if resp.content else {}
            if resp.status_code >= 400:
                return {"ok": False, "status_code": resp.status_code, "error": data, "rate_limit": rl}
            uname = normalize_username(data.get("name"))
            lk = int(data.get("link_karma") or 0)
            ck = int(data.get("comment_karma") or 0)
            created = float(data.get("created_utc") or 0.0)
            self.vault.upsert_account(
                account_id=account_id,
                auth_mode="reddit_oauth2",
                username=uname,
                display_name=f"u/{uname}" if uname else account_id,
                user_id=str(data.get("id") or ""),
                link_karma=lk,
                comment_karma=ck,
                account_created_utc=created,
                status="connected",
                meta={"verified_via": "oauth2"},
            )
            self.vault.record_karma_snapshot(
                account_id=account_id,
                username=uname,
                link_karma=lk,
                comment_karma=ck,
            )
            return {
                "ok": True,
                "account_id": account_id,
                "username": uname,
                "link_karma": lk,
                "comment_karma": ck,
                "total_karma": lk + ck,
                "rate_limit": rl,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def fetch_subreddit_about(self, subreddit: str, *, account_id: str = "") -> dict[str, Any]:
        sub = normalize_subreddit(subreddit)
        if not sub:
            raise ValueError("subreddit is required")
        use_oauth = bool(account_id and has_api_credentials(account_id, self.config_dir))
        base = REDDIT_OAUTH_BASE_URL if use_oauth else REDDIT_WEB_BASE_URL
        headers = self._headers(load_api_credentials(account_id, self.config_dir)) if use_oauth else {
            "User-Agent": REDDIT_USER_AGENT,
            "Accept": "application/json",
        }
        try:
            with httpx.Client(timeout=15.0, follow_redirects=True) as client:
                r_about = client.get(f"{base}/r/{sub}/about.json", headers=headers)
                r_rules = client.get(f"{base}/r/{sub}/about/rules.json", headers=headers)
                r_flairs = client.get(f"{base}/r/{sub}/api/link_flair_v2.json", headers=headers)
                self._capture_rate_limit(r_about.headers)
            if r_about.status_code >= 400:
                return {"ok": False, "status_code": r_about.status_code, "subreddit": sub, "transport": "oauth2" if use_oauth else "public_json"}
            about_data = (r_about.json() or {}).get("data") or {}
            rules_data = (r_rules.json() or {}).get("rules") or [] if r_rules.status_code < 400 else []
            flairs_raw = r_flairs.json() if r_flairs.status_code < 400 else []
            flairs_data = flairs_raw if isinstance(flairs_raw, list) else []
            return {
                "ok": True,
                "subreddit": sub,
                "transport": "oauth2" if use_oauth else "public_json",
                "about": about_data,
                "rules": rules_data,
                "flairs": flairs_data,
            }
        except Exception as exc:
            return {"ok": False, "subreddit": sub, "error": str(exc), "transport": "oauth2" if use_oauth else "public_json"}

    def fetch_subreddit_listing(
        self,
        subreddit: str,
        *,
        sort: str = "hot",
        limit: int = 25,
        time_filter: str = "week",
        account_id: str = "",
    ) -> dict[str, Any]:
        sub = normalize_subreddit(subreddit)
        clean_sort = sort if sort in ("hot", "new", "rising", "top") else "hot"
        use_oauth = bool(account_id and has_api_credentials(account_id, self.config_dir))
        base = REDDIT_OAUTH_BASE_URL if use_oauth else REDDIT_WEB_BASE_URL
        headers = self._headers(load_api_credentials(account_id, self.config_dir)) if use_oauth else {
            "User-Agent": REDDIT_USER_AGENT,
            "Accept": "application/json",
        }
        params: dict[str, Any] = {"limit": int(max(1, min(100, limit))), "raw_json": 1}
        if clean_sort == "top":
            params["t"] = time_filter
        try:
            with httpx.Client(timeout=15.0, follow_redirects=True) as client:
                resp = client.get(f"{base}/r/{sub}/{clean_sort}.json", headers=headers, params=params)
                self._capture_rate_limit(resp.headers)
            if resp.status_code >= 400:
                return {"ok": False, "status_code": resp.status_code, "subreddit": sub, "posts": []}
            children = ((resp.json() or {}).get("data") or {}).get("children") or []
            posts = []
            for ch in children:
                d = (ch or {}).get("data") or {}
                if not d.get("id"):
                    continue
                posts.append(
                    {
                        "post_id": str(d.get("id") or ""),
                        "subreddit": normalize_subreddit(d.get("subreddit") or sub),
                        "author": normalize_username(d.get("author")),
                        "title": str(d.get("title") or ""),
                        "body": str(d.get("selftext") or ""),
                        "url": str(d.get("url") or ""),
                        "permalink": f"https://www.reddit.com{d.get('permalink', '')}" if d.get("permalink") else "",
                        "flair_text": str(d.get("link_flair_text") or ""),
                        "score": int(d.get("score") or 0),
                        "upvote_ratio": float(d.get("upvote_ratio") or 1.0),
                        "num_comments": int(d.get("num_comments") or 0),
                        "created_utc": float(d.get("created_utc") or 0.0),
                        "is_self": bool(d.get("is_self", True)),
                    }
                )
            return {"ok": True, "subreddit": sub, "sort": clean_sort, "posts": posts, "transport": "oauth2" if use_oauth else "public_json"}
        except Exception as exc:
            return {"ok": False, "subreddit": sub, "error": str(exc), "posts": []}

    def submit_post(
        self,
        *,
        account_id: str,
        subreddit: str,
        title: str,
        body: str = "",
        url: str = "",
        kind: str = "self",
        flair_id: str = "",
        flair_text: str = "",
        is_self_promo: bool = False,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = load_policy(self.config_dir)
        pol.assert_surface_allowed("posts")
        pol.assert_outbound_allowed("submit_reddit_post", dry_run=dry_run, confirm=confirm)
        sub = normalize_subreddit(subreddit)
        safety = self.vault.check_posting_safety(
            subreddit=sub,
            account_id=account_id,
            title=title,
            url=url,
            kind=kind,
            flair_text=flair_text,
            is_self_promo=is_self_promo,
        )
        preview = {
            "mode": "dry_run" if dry_run else "live_oauth2",
            "account_id": account_id,
            "subreddit": sub,
            "kind": kind,
            "title": title,
            "body_preview": body[:400],
            "url": url,
            "flair_id": flair_id,
            "flair_text": flair_text,
            "is_self_promo": is_self_promo,
            "safety_check": safety,
        }
        if dry_run:
            return {"status": "dry_run_preview", **preview}
        if not safety["ok"]:
            return {"status": "blocked_by_safety_check", **preview}

        creds = load_api_credentials(account_id, config_dir=self.config_dir)
        form: dict[str, Any] = {
            "api_type": "json",
            "sr": sub,
            "kind": "link" if kind == "link" else "self",
            "title": title,
            "resubmit": "false",
        }
        if kind == "link" and url:
            form["url"] = url
        else:
            form["text"] = body
        if flair_id:
            form["flair_id"] = flair_id
        if flair_text:
            form["flair_text"] = flair_text

        with httpx.Client(timeout=20.0) as client:
            resp = client.post(f"{REDDIT_OAUTH_BASE_URL}/api/submit", headers=self._headers(creds), data=form)
            rl = self._capture_rate_limit(resp.headers)
            data = resp.json() if resp.content else {}
        errors = ((data.get("json") or {}).get("errors") or []) if isinstance(data, dict) else []
        if resp.status_code >= 400 or errors:
            return {"status": "error", "status_code": resp.status_code, "errors": errors, "rate_limit": rl}
        res_data = (data.get("json") or {}).get("data") or {}
        pid = str(res_data.get("id") or "")
        plink = str(res_data.get("url") or "")
        self.vault.upsert_post(
            post_id=pid,
            account_id=account_id,
            subreddit=sub,
            surface="published",
            author=creds.get("username", ""),
            title=title,
            body=body,
            url=url,
            permalink=plink,
            flair_id=flair_id,
            flair_text=flair_text,
            kind=kind,
            is_self=(kind != "link"),
            is_self_promo=is_self_promo,
            created_utc=dt.datetime.now(dt.timezone.utc).timestamp(),
        )
        self.vault.log_audit("submit_post_oauth2", {"account_id": account_id, "subreddit": sub, "post_id": pid})
        return {"status": "submitted", "post_id": pid, "url": plink, "rate_limit": rl, "safety_check": safety}

    def submit_comment(
        self,
        *,
        account_id: str,
        thing_id: str,
        body: str,
        subreddit: str = "",
        is_self_promo: bool = False,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = load_policy(self.config_dir)
        pol.assert_surface_allowed("comments")
        pol.assert_outbound_allowed("comment_on_reddit", dry_run=dry_run, confirm=confirm)
        safety = self.vault.check_posting_safety(
            subreddit=subreddit,
            account_id=account_id,
            kind="comment",
            is_self_promo=is_self_promo,
        )
        if dry_run:
            return {
                "status": "dry_run_preview",
                "account_id": account_id,
                "thing_id": thing_id,
                "subreddit": normalize_subreddit(subreddit),
                "body_preview": body[:400],
                "is_self_promo": is_self_promo,
                "safety_check": safety,
            }
        if not safety["ok"]:
            return {"status": "blocked_by_safety_check", "safety_check": safety}

        creds = load_api_credentials(account_id, config_dir=self.config_dir)
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(
                f"{REDDIT_OAUTH_BASE_URL}/api/comment",
                headers=self._headers(creds),
                data={"api_type": "json", "thing_id": thing_id, "text": body},
            )
            rl = self._capture_rate_limit(resp.headers)
            data = resp.json() if resp.content else {}
        errors = ((data.get("json") or {}).get("errors") or []) if isinstance(data, dict) else []
        if resp.status_code >= 400 or errors:
            return {"status": "error", "status_code": resp.status_code, "errors": errors, "rate_limit": rl}
        things = ((data.get("json") or {}).get("data") or {}).get("things") or []
        cdata = (things[0].get("data") if things and isinstance(things[0], dict) else {}) or {}
        cid = str(cdata.get("id") or "")
        self.vault.upsert_comment(
            comment_id=cid,
            account_id=account_id,
            post_id=str(cdata.get("link_id") or thing_id),
            parent_id=thing_id,
            subreddit=normalize_subreddit(cdata.get("subreddit") or subreddit),
            author=creds.get("username", ""),
            body=body,
            permalink=f"https://www.reddit.com{cdata.get('permalink', '')}" if cdata.get("permalink") else "",
            is_self_promo=is_self_promo,
            created_utc=dt.datetime.now(dt.timezone.utc).timestamp(),
        )
        self.vault.log_audit("submit_comment_oauth2", {"account_id": account_id, "thing_id": thing_id, "comment_id": cid})
        return {"status": "submitted", "comment_id": cid, "rate_limit": rl}
