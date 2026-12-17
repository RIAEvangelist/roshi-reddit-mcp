"""Roshi's Reddit MCP — 100% Local-First Reddit Integration powered by TWiN's Bridge MV3.

Covers Home/Subreddit Feeds, Subreddit Rules & Flair Inspector, Organic Relevance Radar,
Posts & Crossposts, Nested Comments, Direct Messages & Chat, Saved Items, Multi-Account
Support, Traction & Karma Analytics, Drafts & Cadence Queue, DPAPI-encrypted Official
Reddit OAuth2 API, and Offline GDPR Data Export CSV/ZIP ingestion into a local SHA-256
SQLite FTS5 vault.
"""

from __future__ import annotations

__version__ = "0.1.0"
SERVICE_ID = "roshi-reddit-mcp"
SERVICE_NAME = "Roshi's Reddit MCP"
CANONICAL_HOSTNAME = "roshi.reddit.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}"
DEFAULT_DASHBOARD_PORT = 8813
DEFAULT_MCP_HTTP_PORT = 8913

SUPPORTED_SURFACES: tuple[str, ...] = (
    "home",
    "subreddits",
    "posts",
    "comments",
    "messages",
    "saved",
    "radar",
    "rules",
    "analytics",
    "moderation",
)

SURFACE_META: dict[str, dict[str, str]] = {
    "home": {
        "label": "Home Feed",
        "web_url": "https://www.reddit.com/",
        "domain": "reddit.com",
        "accent": "#38bdf8",
    },
    "subreddits": {
        "label": "Subreddits & Rules",
        "web_url": "https://www.reddit.com/subreddits/mine/",
        "domain": "reddit.com",
        "accent": "#d4a853",
    },
    "posts": {
        "label": "Posts & Crossposts",
        "web_url": "https://www.reddit.com/submit",
        "domain": "reddit.com",
        "accent": "#d4a853",
    },
    "comments": {
        "label": "Comments & Replies",
        "web_url": "https://www.reddit.com/message/unread/",
        "domain": "reddit.com",
        "accent": "#38bdf8",
    },
    "messages": {
        "label": "Messages & Chat",
        "web_url": "https://www.reddit.com/message/inbox/",
        "domain": "reddit.com",
        "accent": "#38bdf8",
    },
    "saved": {
        "label": "Saved & Upvoted",
        "web_url": "https://www.reddit.com/user/me/saved/",
        "domain": "reddit.com",
        "accent": "#34d399",
    },
    "radar": {
        "label": "Organic Relevance Radar",
        "web_url": "https://www.reddit.com/",
        "domain": "reddit.com",
        "accent": "#f59e0b",
    },
    "rules": {
        "label": "Rules & Flair Inspector",
        "web_url": "https://www.reddit.com/",
        "domain": "reddit.com",
        "accent": "#d4a853",
    },
    "analytics": {
        "label": "Karma & Traction Analytics",
        "web_url": "https://www.reddit.com/user/me/",
        "domain": "reddit.com",
        "accent": "#d4a853",
    },
    "moderation": {
        "label": "Modqueue & Modmail",
        "web_url": "https://www.reddit.com/mod/about/modqueue/",
        "domain": "reddit.com",
        "accent": "#fb7185",
    },
}
