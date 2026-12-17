"""TWiN's Bridge MV3 live browser controller for Reddit (`www.reddit.com` / `old.reddit.com`).

Uses TWiN's Bridge MV3 first (`ensure_twin_bridge_session(..., raise_if_installed=True)`) so
Roshi's Reddit MCP attaches cleanly to the user's real signed-in Chrome/Edge/Firefox profile with:
  - Focus-safe defaults (`activate=False` unless explicitly requested)
  - Zero Chrome remote-debugging popups and zero browser freezes
  - DOM-first `shreddit` / `old.reddit.com` session detection (works even when direct
    `/api/me.json` returns 403!)
  - Roshi's luminous gold/cyan "Under Agent Control" visual tab indicator + clean teardown
  - Strict respect for TWiN's Bridge pause state and Domain Blocklist
  - Strict cookie hygiene (NEVER logs, prints, or returns `reddit_session`, `token_v2`, or `loid`)
  - Dry-run preview gates (`dry_run=True` default; requires `dry_run=False, confirm=True`)
"""

from __future__ import annotations

import datetime as dt
import json
import time
from pathlib import Path
from typing import Any

from . import SERVICE_ID, SERVICE_NAME, SUPPORTED_SURFACES, SURFACE_META
from .browser_profiles import list_all_browser_profiles_summary as _raw_browser_diagnostics
from .policy import load_policy, normalize_subreddit, normalize_username
from .twin_bridge_client import (
    TwinBridgeClient,
    ensure_twin_bridge_session,
    get_twin_bridge_status,
)
from .vault import RedditVault


def get_browser_diagnostics() -> dict[str, Any]:
    """Return safe Chrome/Edge profile + TWiN's Bridge diagnostics (zero secrets)."""
    diag = _raw_browser_diagnostics()
    tb = get_twin_bridge_status(mcp_id=SERVICE_ID)
    diag["twin_bridge"] = {
        "server_manager_online": bool(tb.get("server_manager_online")),
        "extension_installed": bool(tb.get("extension_installed")),
        "connected": bool(tb.get("connected")),
        "active_session_count": len(tb.get("sessions") or []),
    }
    return diag


_DETECT_USER_JS = """() => {
  const out = { logged_in: false, username: '', display_name: '', karma_text: '', url: location.href, variant: 'shreddit' };
  // 1) Shreddit (new www.reddit.com) DOM & web components
  const app = document.querySelector('shreddit-app');
  if (app) {
    const u = app.getAttribute('user-name') || app.getAttribute('username') || '';
    if (u && u.toLowerCase() !== 'anonymous') {
      out.logged_in = true;
      out.username = u.replace(/^u\\//i, '').trim();
    }
  }
  if (!out.username) {
    const profileLink = document.querySelector(
      '#user-drawer-content a[href*="/user/"], header a[href*="/user/"], [data-testid="user-drawer-button"]'
    );
    if (profileLink) {
      const href = profileLink.getAttribute('href') || '';
      const m = href.match(/\\/user\\/([A-Za-z0-9_\\-]+)/i);
      if (m && m[1].toLowerCase() !== 'me') {
        out.logged_in = true;
        out.username = m[1];
      }
      const txt = (profileLink.innerText || profileLink.getAttribute('aria-label') || '').trim();
      if (!out.username && txt.includes('u/')) {
        const tm = txt.match(/u\\/([A-Za-z0-9_\\-]+)/i);
        if (tm) { out.logged_in = true; out.username = tm[1]; }
      }
    }
  }
  // 2) old.reddit.com DOM
  const oldUser = document.querySelector('#header-bottom-right .user a');
  if (oldUser) {
    out.variant = 'old_reddit';
    const u = (oldUser.innerText || '').trim();
    if (u && u.toLowerCase() !== 'sign in' && u.toLowerCase() !== 'log in') {
      out.logged_in = true;
      out.username = u;
    }
    const k = document.querySelector('#header-bottom-right .userkarma');
    if (k) out.karma_text = (k.innerText || '').trim();
  }
  // 3) Login button heuristic
  if (!out.logged_in) {
    const avatarBtn = document.querySelector('#expand-user-drawer-button, button[aria-label*="Open profile menu"], a[href="/submit"]');
    const loginBtn = document.querySelector('#login-button, a[href*="/login"]');
    if (avatarBtn && !loginBtn) out.logged_in = true;
  }
  out.display_name = out.username ? ('u/' + out.username) : '';
  return out;
}"""


def _extract_feed_posts_js(limit: int = 25) -> str:
    cap = int(max(1, min(100, limit)))
    return f"""() => {{
  const results = [];
  // Shreddit <shreddit-post> elements (www.reddit.com)
  const shPosts = Array.from(document.querySelectorAll('shreddit-post')).slice(0, {cap});
  for (const el of shPosts) {{
    const postId = (el.getAttribute('id') || el.getAttribute('post-id') || '').replace(/^t3_/, '');
    const sub = (el.getAttribute('subreddit-prefixed-name') || el.getAttribute('subreddit-name') || '').replace(/^r\\//i, '');
    const title = (el.getAttribute('post-title') || (el.querySelector('[slot="title"]')?.innerText || '')).trim();
    const author = (el.getAttribute('author') || '').replace(/^u\\//i, '');
    const permalink = el.getAttribute('permalink') || '';
    const fullLink = permalink ? (permalink.startsWith('http') ? permalink : ('https://www.reddit.com' + permalink)) : '';
    const contentHref = el.getAttribute('content-href') || fullLink;
    const score = parseInt(el.getAttribute('score') || '0', 10) || 0;
    const comments = parseInt(el.getAttribute('comment-count') || '0', 10) || 0;
    const createdTs = el.getAttribute('created-timestamp') || '';
    const bodyEl = el.querySelector('[slot="text-body"]');
    const body = bodyEl ? bodyEl.innerText.trim() : '';
    const flairEl = el.querySelector('shreddit-post-flair');
    const flair = flairEl ? flairEl.innerText.trim() : '';
    if (postId || title) {{
      results.push({{
        post_id: postId,
        subreddit: sub,
        author,
        title,
        body,
        url: contentHref,
        permalink: fullLink,
        flair_text: flair,
        score,
        upvote_ratio: 1.0,
        num_comments: comments,
        posted_at: createdTs,
      }});
    }}
  }}
  if (results.length > 0) return results;

  // Fallback: old.reddit.com .thing.link
  const oldPosts = Array.from(document.querySelectorAll('.thing.link')).slice(0, {cap});
  for (const el of oldPosts) {{
    const postId = (el.getAttribute('data-fullname') || '').replace(/^t3_/, '');
    const sub = (el.getAttribute('data-subreddit') || '').trim();
    const author = (el.getAttribute('data-author') || '').trim();
    const titleEl = el.querySelector('a.title');
    const title = titleEl ? titleEl.innerText.trim() : '';
    const url = titleEl ? (titleEl.getAttribute('href') || '') : '';
    const pl = el.getAttribute('data-permalink') || '';
    const permalink = pl ? ('https://www.reddit.com' + pl) : '';
    const score = parseInt(el.getAttribute('data-score') || '0', 10) || 0;
    const comments = parseInt(el.getAttribute('data-comments-count') || '0', 10) || 0;
    const ts = parseInt(el.getAttribute('data-timestamp') || '0', 10) / 1000.0;
    const flair = (el.querySelector('.linkflairlabel')?.innerText || '').trim();
    if (postId || title) {{
      results.push({{
        post_id: postId,
        subreddit: sub,
        author,
        title,
        body: '',
        url,
        permalink,
        flair_text: flair,
        score,
        upvote_ratio: 1.0,
        num_comments: comments,
        created_utc: ts || 0,
      }});
    }}
  }}
  return results;
}}"""


def _extract_rules_live_js(subreddit: str) -> str:
    sub = normalize_subreddit(subreddit)
    return f"""async () => {{
  const sub = {json.dumps(sub)};
  const res = {{ ok: false, transport: 'twin_bridge_dom', about: {{}}, rules: [], flairs: [] }};
  try {{
    const [rAbout, rRules, rFlairs] = await Promise.all([
      fetch(`/r/${{sub}}/about.json?raw_json=1`, {{ credentials: 'include' }}),
      fetch(`/r/${{sub}}/about/rules.json?raw_json=1`, {{ credentials: 'include' }}),
      fetch(`/r/${{sub}}/api/link_flair_v2.json?raw_json=1`, {{ credentials: 'include' }}),
    ]);
    if (rAbout.ok) {{
      const j = await rAbout.json();
      res.about = (j && j.data) ? j.data : {{}};
      res.ok = true;
      res.transport = 'twin_bridge_same_origin';
    }}
    if (rRules.ok) {{
      const j = await rRules.json();
      res.rules = (j && Array.isArray(j.rules)) ? j.rules : [];
    }}
    if (rFlairs.ok) {{
      const j = await rFlairs.json();
      res.flairs = Array.isArray(j) ? j : [];
    }}
  }} catch (e) {{}}

  // Always supplement from live shreddit DOM if rules or about are empty
  if (!res.rules.length) {{
    const ruleNodes = Array.from(document.querySelectorAll('faceplate-expandable-section-helper, [data-testid="subreddit-rule"], .rules-widget li'));
    ruleNodes.forEach((node, idx) => {{
      const summary = (node.querySelector('summary, h3, .rule-title')?.innerText || '').trim();
      const body = (node.querySelector('[slot="content"], p, .md')?.innerText || '').trim();
      if (summary) {{
        res.rules.push({{ priority: idx, short_name: summary, description: body, kind: 'all' }});
      }}
    }});
    if (res.rules.length) res.ok = true;
  }}
  if (!res.about.title) {{
    const header = document.querySelector('shreddit-subreddit-header');
    if (header) {{
      res.about.display_name_prefixed = 'r/' + sub;
      res.about.title = header.getAttribute('title') || document.title || ('r/' + sub);
      res.about.public_description = header.getAttribute('description') || '';
      res.about.subscribers = parseInt(header.getAttribute('subscribers') || '0', 10) || 0;
      res.ok = true;
    }}
  }}
  return res;
}}"""


class RedditBrowserController:
    """Live Reddit (`reddit.com`) controller powered by TWiN's Bridge MV3."""

    def __init__(self, vault: RedditVault, *, config_dir: Path | None = None) -> None:
        self.vault = vault
        self.config_dir = config_dir or vault.config_dir

    def _acquire_client(
        self,
        url: str = "https://www.reddit.com/",
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> tuple[TwinBridgeClient, dict[str, Any]]:
        session = ensure_twin_bridge_session(
            url,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
            mcp_id=SERVICE_ID,
            raise_if_installed=True,
        )
        if session is None:
            raise RuntimeError(
                "TWiN's Bridge MV3 is not currently connected. Ensure Roshi Server Manager "
                "(https://roshi.servers.local/) is running and TWiN's Bridge extension is active in Chrome/Edge."
            )
        client = TwinBridgeClient(
            mcp_id=SERVICE_ID,
            session_id=session["session_id"],
            browser_id=session.get("browser", ""),
            profile_directory=session.get("profile_directory", ""),
        )
        return client, session

    def connect_session(
        self,
        *,
        surface: str = "home",
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        activate: bool = False,
    ) -> dict[str, Any]:
        pol = load_policy(self.config_dir)
        pol.assert_surface_allowed(surface)
        target_url = SURFACE_META.get(surface, {}).get("web_url") or "https://www.reddit.com/"
        client, session = self._acquire_client(
            target_url,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        ctx, page, opened_new = client.open_context_and_page(
            target_url,
            match_prefixes=["https://www.reddit.com/", "https://old.reddit.com/"],
            activate=activate,
            service_name=SERVICE_NAME,
            status_text="Checking Reddit session",
        )
        try:
            time.sleep(1.5)
            info = page.evaluate(_DETECT_USER_JS) or {}
            # If www.reddit.com shreddit didn't expose username in DOM, check old.reddit.com lightweight header
            if not info.get("username") and "old.reddit.com" not in str(info.get("url") or ""):
                try:
                    page.goto("https://old.reddit.com/", wait_until="domcontentloaded", timeout=20000)
                    time.sleep(1.0)
                    old_info = page.evaluate(_DETECT_USER_JS) or {}
                    if old_info.get("username") or old_info.get("logged_in"):
                        info = old_info
                except Exception:
                    pass
            uname = normalize_username(info.get("username"))
            logged_in = bool(info.get("logged_in"))
            acct_id = (
                f"bridge_{uname}"
                if uname
                else f"bridge_{session.get('browser', 'browser')}_{session.get('profile_directory', 'default')}"
            )
            account = self.vault.upsert_account(
                account_id=acct_id,
                auth_mode="twin_bridge",
                username=uname,
                display_name=f"u/{uname}" if uname else acct_id,
                profile_directory=str(session.get("profile_directory") or ""),
                browser=str(session.get("browser") or ""),
                status="connected" if logged_in else "needs_login",
                meta={"variant": info.get("variant", "shreddit"), "karma_text": info.get("karma_text", "")},
            )
            self.vault.log_audit("connect_reddit_browser", {"account_id": acct_id, "logged_in": logged_in})
            return {
                "status": "connected" if logged_in else "needs_login",
                "logged_in": logged_in,
                "account": account,
                "session": {
                    "browser": session.get("browser"),
                    "profile_directory": session.get("profile_directory"),
                    "variant": info.get("variant"),
                },
            }
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new:
                try:
                    page.close()
                except Exception:
                    pass

    def fetch_subreddit_rules_live(
        self,
        subreddit: str,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        activate: bool = False,
    ) -> dict[str, Any]:
        sub = normalize_subreddit(subreddit)
        url = f"https://www.reddit.com/r/{sub}/"
        client, _ = self._acquire_client(url, browser_id=browser_id, profile_directory=profile_directory)
        _, page, opened_new = client.open_context_and_page(
            url,
            match_prefixes=[f"https://www.reddit.com/r/{sub}"],
            activate=activate,
            service_name=SERVICE_NAME,
            status_text=f"Inspecting r/{sub} rules",
        )
        try:
            time.sleep(1.5)
            data = page.evaluate(_extract_rules_live_js(sub)) or {}
            return data if isinstance(data, dict) else {"ok": False, "subreddit": sub}
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new:
                try:
                    page.close()
                except Exception:
                    pass

    def fetch_subreddit_posts_live(
        self,
        subreddit: str,
        *,
        sort: str = "hot",
        limit: int = 25,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        activate: bool = False,
    ) -> dict[str, Any]:
        sub = normalize_subreddit(subreddit)
        clean_sort = sort if sort in ("hot", "new", "rising", "top") else "hot"
        url = f"https://www.reddit.com/r/{sub}/{clean_sort}/" if sub else "https://www.reddit.com/"
        client, _ = self._acquire_client(url, browser_id=browser_id, profile_directory=profile_directory)
        _, page, opened_new = client.open_context_and_page(
            url,
            match_prefixes=[url],
            activate=activate,
            service_name=SERVICE_NAME,
            status_text=f"Syncing r/{sub or 'home'} ({clean_sort})",
        )
        try:
            time.sleep(2.0)
            posts = page.evaluate(_extract_feed_posts_js(limit=limit)) or []
            return {"ok": True, "subreddit": sub, "sort": clean_sort, "posts": posts, "transport": "twin_bridge_dom"}
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new:
                try:
                    page.close()
                except Exception:
                    pass

    def sync_surface(
        self,
        *,
        surface: str = "home",
        subreddit: str = "",
        sort: str = "hot",
        limit: int = 25,
        account_id: str = "",
        browser_id: str | None = None,
        profile_directory: str | None = None,
    ) -> dict[str, Any]:
        pol = load_policy(self.config_dir)
        pol.assert_surface_allowed(surface)
        res = self.fetch_subreddit_posts_live(
            subreddit=subreddit,
            sort=sort,
            limit=limit,
            browser_id=browser_id,
            profile_directory=profile_directory,
        )
        ingested = 0
        for p in res.get("posts") or []:
            saved = self.vault.upsert_post(
                post_id=str(p.get("post_id") or ""),
                account_id=account_id,
                subreddit=str(p.get("subreddit") or subreddit),
                surface=surface,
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
                posted_at=str(p.get("posted_at") or ""),
            )
            if not saved.get("ignored"):
                ingested += 1
        self.vault.log_audit("sync_reddit_surface", {"surface": surface, "subreddit": subreddit, "ingested": ingested})
        return {"status": "synced", "surface": surface, "subreddit": normalize_subreddit(subreddit), "ingested": ingested}

    def submit_post(
        self,
        *,
        subreddit: str,
        title: str,
        body: str = "",
        url: str = "",
        kind: str = "self",
        flair_text: str = "",
        media_paths: list[str] | None = None,
        account_id: str = "",
        is_self_promo: bool = False,
        dry_run: bool = True,
        confirm: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
    ) -> dict[str, Any]:
        pol = load_policy(self.config_dir)
        pol.assert_surface_allowed("posts")
        pol.assert_outbound_allowed("submit_reddit_post", dry_run=dry_run, confirm=confirm)
        sub = normalize_subreddit(subreddit)
        if not sub:
            raise ValueError("subreddit is required")
        if not title.strip():
            raise ValueError("title is required")
        if len(title.strip()) > 300:
            raise ValueError(f"Reddit title exceeds 300 chars ({len(title.strip())}).")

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
            "mode": "dry_run" if dry_run else "live_twin_bridge",
            "subreddit": sub,
            "kind": kind,
            "title": title,
            "body_preview": body[:500],
            "url": url,
            "flair_text": flair_text,
            "media_paths": media_paths or [],
            "is_self_promo": is_self_promo,
            "safety_check": safety,
        }
        if dry_run:
            return {"status": "dry_run_preview", **preview}
        if not safety["ok"]:
            return {"status": "blocked_by_safety_check", **preview}

        submit_url = f"https://www.reddit.com/r/{sub}/submit?type={'LINK' if kind == 'link' else 'TEXT'}"
        client, _ = self._acquire_client(submit_url, browser_id=browser_id, profile_directory=profile_directory)
        _, page, opened_new = client.open_context_and_page(
            submit_url,
            match_prefixes=[f"https://www.reddit.com/r/{sub}/submit"],
            activate=True,
            service_name=SERVICE_NAME,
            status_text=f"Submitting post to r/{sub}",
        )
        try:
            time.sleep(2.0)
            fill_res = page.evaluate(
                """(args) => {
                  const titleInput = document.querySelector('textarea[name="title"], input[name="title"], faceplate-textarea-input[name="title"] textarea');
                  if (!titleInput) return { ok: false, error: 'Title input not found on Reddit submit page.' };
                  titleInput.focus();
                  titleInput.value = args.title;
                  titleInput.dispatchEvent(new Event('input', { bubbles: true }));
                  if (args.kind === 'link' && args.url) {
                    const urlInput = document.querySelector('textarea[name="url"], input[name="url"]');
                    if (urlInput) {
                      urlInput.value = args.url;
                      urlInput.dispatchEvent(new Event('input', { bubbles: true }));
                    }
                  } else if (args.body) {
                    const bodyBox = document.querySelector('div[contenteditable="true"][role="textbox"], textarea[name="body"]');
                    if (bodyBox) {
                      bodyBox.focus();
                      if ('value' in bodyBox) {
                        bodyBox.value = args.body;
                      } else {
                        bodyBox.innerText = args.body;
                      }
                      bodyBox.dispatchEvent(new Event('input', { bubbles: true }));
                    }
                  }
                  const postBtn = document.querySelector('button[type="submit"], #inner-post-submit-button, r-post-form-submit-button button');
                  if (!postBtn || postBtn.disabled) {
                    return { ok: false, staged_in_browser: true, error: 'Post button disabled (check required flair or login).' };
                  }
                  postBtn.click();
                  return { ok: true, clicked: true };
                }""",
                {"title": title, "body": body, "url": url, "kind": kind},
            ) or {}
            if not fill_res.get("ok"):
                return {"status": "needs_review_in_browser", "details": fill_res, **preview}
            time.sleep(2.5)
            final_url = str(page.evaluate("() => location.href") or "")
            pid = ""
            if "/comments/" in final_url:
                pid = final_url.split("/comments/", 1)[1].split("/", 1)[0]
            self.vault.upsert_post(
                post_id=pid,
                account_id=account_id,
                subreddit=sub,
                surface="published",
                title=title,
                body=body,
                url=url,
                permalink=final_url,
                flair_text=flair_text,
                kind=kind,
                is_self=(kind != "link"),
                is_self_promo=is_self_promo,
                created_utc=dt.datetime.now(dt.timezone.utc).timestamp(),
            )
            self.vault.log_audit("submit_post_bridge", {"subreddit": sub, "post_id": pid, "url": final_url})
            return {"status": "submitted", "post_id": pid, "permalink": final_url, "safety_check": safety}
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new:
                try:
                    page.close()
                except Exception:
                    pass

    def submit_comment(
        self,
        *,
        post_url: str,
        body: str,
        subreddit: str = "",
        account_id: str = "",
        is_self_promo: bool = False,
        dry_run: bool = True,
        confirm: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
    ) -> dict[str, Any]:
        pol = load_policy(self.config_dir)
        pol.assert_surface_allowed("comments")
        pol.assert_outbound_allowed("comment_on_reddit", dry_run=dry_run, confirm=confirm)
        if not body.strip():
            raise ValueError("Comment body is required")
        safety = self.vault.check_posting_safety(
            subreddit=subreddit,
            account_id=account_id,
            kind="comment",
            is_self_promo=is_self_promo,
        )
        preview = {
            "mode": "dry_run" if dry_run else "live_twin_bridge",
            "post_url": post_url,
            "subreddit": normalize_subreddit(subreddit),
            "body_preview": body[:500],
            "is_self_promo": is_self_promo,
            "safety_check": safety,
        }
        if dry_run:
            return {"status": "dry_run_preview", **preview}
        if not safety["ok"]:
            return {"status": "blocked_by_safety_check", **preview}

        client, _ = self._acquire_client(post_url, browser_id=browser_id, profile_directory=profile_directory)
        _, page, opened_new = client.open_context_and_page(
            post_url,
            match_prefixes=[post_url],
            activate=True,
            service_name=SERVICE_NAME,
            status_text="Posting Reddit comment",
        )
        try:
            time.sleep(2.0)
            res = page.evaluate(
                """(text) => {
                  const composer = document.querySelector('shreddit-composer div[contenteditable="true"], div[contenteditable="true"][role="textbox"], textarea[name="text"]');
                  if (!composer) return { ok: false, error: 'Comment box not found on page.' };
                  composer.focus();
                  if ('value' in composer) composer.value = text;
                  else composer.innerText = text;
                  composer.dispatchEvent(new Event('input', { bubbles: true }));
                  const btn = document.querySelector('shreddit-composer button[type="submit"], button[slot="submit-button"]');
                  if (!btn || btn.disabled) return { ok: false, staged_in_browser: true, error: 'Comment submit button disabled.' };
                  btn.click();
                  return { ok: true, clicked: true };
                }""",
                body,
            ) or {}
            if not res.get("ok"):
                return {"status": "needs_review_in_browser", "details": res, **preview}
            time.sleep(2.0)
            self.vault.upsert_comment(
                comment_id="",
                account_id=account_id,
                post_id=post_url.split("/comments/", 1)[1].split("/", 1)[0] if "/comments/" in post_url else "",
                subreddit=normalize_subreddit(subreddit),
                body=body,
                permalink=post_url,
                is_self_promo=is_self_promo,
                created_utc=dt.datetime.now(dt.timezone.utc).timestamp(),
            )
            self.vault.log_audit("submit_comment_bridge", {"post_url": post_url, "subreddit": normalize_subreddit(subreddit)})
            return {"status": "submitted", "post_url": post_url, "safety_check": safety}
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new:
                try:
                    page.close()
                except Exception:
                    pass

    def send_dm(
        self,
        *,
        recipient: str,
        subject: str,
        body: str,
        account_id: str = "",
        dry_run: bool = True,
        confirm: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
    ) -> dict[str, Any]:
        pol = load_policy(self.config_dir)
        pol.assert_surface_allowed("messages")
        pol.assert_outbound_allowed("send_reddit_dm", dry_run=dry_run, confirm=confirm)
        recip = normalize_username(recipient)
        if not recip:
            raise ValueError("recipient username is required")
        if pol.is_user_ignored(recip):
            return {"status": "blocked_by_policy", "reason": f"u/{recip} is in ignored_users."}
        preview = {
            "mode": "dry_run" if dry_run else "live_twin_bridge",
            "recipient": recip,
            "subject": subject,
            "body_preview": body[:400],
            "account_id": account_id,
        }
        if dry_run:
            return {"status": "dry_run_preview", **preview}

        compose_url = f"https://www.reddit.com/message/compose/?to={recip}"
        client, _ = self._acquire_client(compose_url, browser_id=browser_id, profile_directory=profile_directory)
        _, page, opened_new = client.open_context_and_page(
            compose_url,
            match_prefixes=["https://www.reddit.com/message/compose"],
            activate=True,
            service_name=SERVICE_NAME,
            status_text=f"Composing DM to u/{recip}",
        )
        try:
            time.sleep(2.0)
            res = page.evaluate(
                """(args) => {
                  const subj = document.querySelector('input[name="subject"]');
                  const msg = document.querySelector('textarea[name="text"], textarea[name="message"]');
                  if (!subj || !msg) return { ok: false, error: 'DM form inputs not found.' };
                  subj.value = args.subject;
                  subj.dispatchEvent(new Event('input', { bubbles: true }));
                  msg.value = args.body;
                  msg.dispatchEvent(new Event('input', { bubbles: true }));
                  const btn = document.querySelector('button[type="submit"], #send');
                  if (!btn || btn.disabled) return { ok: false, staged_in_browser: true, error: 'Send button unavailable.' };
                  btn.click();
                  return { ok: true };
                }""",
                {"subject": subject, "body": body},
            ) or {}
            if not res.get("ok"):
                return {"status": "needs_review_in_browser", "details": res, **preview}
            self.vault.upsert_message(
                message_id="",
                account_id=account_id,
                kind="dm",
                recipient=recip,
                subject=subject,
                body=body,
                created_utc=dt.datetime.now(dt.timezone.utc).timestamp(),
            )
            self.vault.log_audit("send_dm_bridge", {"recipient": recip, "subject": subject})
            return {"status": "sent", "recipient": recip, "subject": subject}
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new:
                try:
                    page.close()
                except Exception:
                    pass
