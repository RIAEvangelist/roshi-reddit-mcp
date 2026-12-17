"""Configuration and unified OS-native TWiN/Roshi storage paths for Roshi's Reddit MCP.

Storage Standard (`TWiN/Roshi-MCP`):
  - Windows: `%LOCALAPPDATA%\\TWiN\\Roshi-MCP\\reddit\\` (`state/`, `vault/`, `exports/`, `logs/`, `media/`)
  - macOS:   `~/Library/Application Support/TWiN/Roshi-MCP/reddit/`
  - Linux:   `${XDG_DATA_HOME:-~/.local/share}/TWiN/Roshi-MCP/reddit/`
  - Shared:  `<root>/shared/` (`auth_preferences.json`, `privacy_patterns.json`, `twin_bridge_auth.json`)
  - Overridable via `TWIN_ROSHI_HOME` or `ROSHI_REDDIT_HOME`.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from . import CANONICAL_HOSTNAME, DEFAULT_DASHBOARD_PORT, DEFAULT_MCP_HTTP_PORT

REDDIT_OAUTH_BASE_URL = os.environ.get("ROSHI_REDDIT_OAUTH_BASE_URL", "https://oauth.reddit.com").rstrip("/")
REDDIT_WEB_BASE_URL = os.environ.get("ROSHI_REDDIT_WEB_BASE_URL", "https://www.reddit.com").rstrip("/")
REDDIT_USER_AGENT = os.environ.get(
    "ROSHI_REDDIT_USER_AGENT",
    "python:roshi-reddit-mcp:0.1.0 (local-first MCP client)",
)


def get_twin_roshi_root() -> Path:
    """Return the unified OS-native TWiN/Roshi-MCP shared storage root."""
    override = os.environ.get("TWIN_ROSHI_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return (Path(local_app) / "TWiN" / "Roshi-MCP").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "TWiN" / "Roshi-MCP").resolve()
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return (Path(xdg) / "TWiN" / "Roshi-MCP").resolve()


def get_shared_dir() -> Path:
    """Return `<TWiN/Roshi-MCP>/shared/` for cross-MCP user preferences."""
    return get_twin_roshi_root() / "shared"


def get_service_root() -> Path:
    """Return the isolated Reddit service root under `<TWiN/Roshi-MCP>/reddit/`."""
    override = os.environ.get("ROSHI_REDDIT_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_twin_roshi_root() / "reddit"


def get_default_config_dir() -> Path:
    override = os.environ.get("ROSHI_REDDIT_CONFIG_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "state"


def get_default_vault_dir() -> Path:
    override = os.environ.get("ROSHI_REDDIT_VAULT_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "vault"


def get_default_exports_dir() -> Path:
    override = os.environ.get("ROSHI_REDDIT_EXPORTS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "exports"


def get_default_logs_dir() -> Path:
    override = os.environ.get("ROSHI_REDDIT_LOGS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "logs"


def get_default_media_dir() -> Path:
    override = os.environ.get("ROSHI_REDDIT_MEDIA_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "media"


DEFAULT_CONFIG_DIR = get_default_config_dir()
DEFAULT_VAULT_DIR = get_default_vault_dir()
DEFAULT_EXPORTS_DIR = get_default_exports_dir()
DEFAULT_LOGS_DIR = get_default_logs_dir()
DEFAULT_MEDIA_DIR = get_default_media_dir()
DEFAULT_PORT = int(os.environ.get("ROSHI_REDDIT_PORT") or DEFAULT_DASHBOARD_PORT)
DEFAULT_MCP_PORT = int(os.environ.get("ROSHI_REDDIT_MCP_PORT") or DEFAULT_MCP_HTTP_PORT)
DEFAULT_HOSTNAME = CANONICAL_HOSTNAME


def ensure_private_dir(path: Path) -> Path:
    """Create directory if needed and tighten permissions on POSIX (0700)."""
    resolved = Path(path).expanduser().resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(resolved, 0o700)
        except OSError:
            pass
    return resolved


def tighten_file_permissions(path: Path) -> None:
    """Restrict file permissions to owner-only (0600) on POSIX."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def mask_secret(value: str | None) -> str:
    """Return a safe masked preview of a token or secret (never leaks raw value)."""
    clean = str(value or "").strip()
    if not clean:
        return ""
    if len(clean) <= 10:
        return f"{clean[:3]}...****"
    return f"{clean[:6]}...{clean[-4:]}"


def normalize_subreddit(name: str | None) -> str:
    """Normalize subreddit names (`r/LocalLLaMA`, `/r/LocalLLaMA/`, `LocalLLaMA` -> `LocalLLaMA`)."""
    raw = str(name or "").strip()
    if not raw:
        return ""
    raw = raw.strip("/")
    if raw.lower().startswith("r/"):
        raw = raw[2:]
    return raw.strip("/")

