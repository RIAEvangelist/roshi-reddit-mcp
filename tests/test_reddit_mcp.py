"""Comprehensive test suite for Roshi's Reddit MCP (100% synthetic Zero-PII fixtures)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import threading
import urllib.request
import zipfile
from pathlib import Path

import pytest

from reddit_mcp import CANONICAL_HOSTNAME, DEFAULT_DASHBOARD_PORT, DEFAULT_MCP_HTTP_PORT, SERVICE_ID
from reddit_mcp.cadence import generate_cadence_slots, plan_and_enqueue_cadence, validate_reddit_item
from reddit_mcp.cli import main as cli_main
from reddit_mcp.crypto import decrypt_json_payload, encrypt_json_payload
from reddit_mcp.dashboard import create_dashboard_server
from reddit_mcp.hosting import authorize_request, disable_intranet, enable_intranet, get_hosting_status, rotate_token
from reddit_mcp.importers import import_reddit_gdpr_export
from reddit_mcp.policy import (
    PolicyLockedError,
    PolicyViolationError,
    RedditPolicy,
    load_policy,
    normalize_subreddit,
    normalize_username,
    save_policy,
)
from reddit_mcp.radar import run_enabled_watch_rules, scan_organic_radar, score_opportunity
from reddit_mcp.reddit_api import RedditOAuthClient, load_api_credentials, store_api_credentials
from reddit_mcp.rules_inspector import extract_community_constraints, inspect_subreddit_rules
from reddit_mcp.vault import RedditVault


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "twin-roshi-reddit"
    monkeypatch.setenv("ROSHI_REDDIT_HOME", str(root))
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin-root"))
    return root


def _make_vault(root: Path) -> RedditVault:
    return RedditVault(vault_dir=root / "vault", config_dir=root / "state")


def test_constants_and_normalizers() -> None:
    assert SERVICE_ID == "roshi-reddit-mcp"
    assert CANONICAL_HOSTNAME == "roshi.reddit.local"
    assert DEFAULT_DASHBOARD_PORT == 8813
    assert DEFAULT_MCP_HTTP_PORT == 8913
    assert normalize_subreddit("https://www.reddit.com/r/LocalLLaMA/new/") == "localllama"
    assert normalize_subreddit("r/MCP") == "mcp"
    assert normalize_username("/u/Jane_Doe/") == "jane_doe"


def test_dpapi_or_pbkdf2_crypto_and_oauth_store(isolated_env: Path) -> None:
    cfg = isolated_env / "state"
    vault = _make_vault(isolated_env)
    raw_secret = "tok_" + "example_secret_value_123456"
    enc = encrypt_json_payload({"token": raw_secret}, config_dir=cfg)
    assert raw_secret not in json.dumps(enc)
    dec = decrypt_json_payload(enc, config_dir=cfg)
    assert dec["token"] == raw_secret

    stored = store_api_credentials(
        account_id="acct_demo",
        access_token=raw_secret,
        refresh_token="ref_example_999",
        client_id="cid_example",
        username="u/ExampleUser",
        vault=vault,
        config_dir=cfg,
    )
    assert stored["status"] == "stored"
    assert raw_secret not in json.dumps(stored)
    loaded = load_api_credentials("acct_demo", config_dir=cfg)
    assert loaded["access_token"] == raw_secret
    assert loaded["username"] == "exampleuser"
    assert len(vault.list_accounts()) == 1


def test_policy_locking_redaction_and_outbound_gates(isolated_env: Path) -> None:
    cfg = isolated_env / "state"
    pol = RedditPolicy(
        locked=True,
        read_only_mode=True,
        ignored_subreddits=["r/PrivateSub"],
        ignored_users=["u/BlockedUser"],
    )
    save_policy(pol, config_dir=cfg, allow_unlock_via_cli=True)

    loaded = load_policy(cfg)
    assert loaded.locked is True
    assert loaded.is_subreddit_ignored("privatesub")
    assert loaded.is_user_ignored("blockeduser")

    with pytest.raises(PolicyLockedError):
        save_policy(RedditPolicy(locked=False), config_dir=cfg, allow_unlock_via_cli=False)

    with pytest.raises(PolicyViolationError):
        loaded.assert_outbound_allowed("submit_reddit_post", dry_run=False, confirm=True)

    pol_rw = RedditPolicy(read_only_mode=False, require_dry_run_confirmation=True)
    with pytest.raises(PolicyViolationError):
        pol_rw.assert_outbound_allowed("submit_reddit_post", dry_run=False, confirm=False)
    pol_rw.assert_outbound_allowed("submit_reddit_post", dry_run=True, confirm=False)
    pol_rw.assert_outbound_allowed("submit_reddit_post", dry_run=False, confirm=True)

    redacted = loaded.redact_text(
        "Cookie reddit_session=abc123456789xyz token_v2=eyJhbGciOiJIUzI1NiJ9999 verification code: 482910"
    )
    assert "abc123456789xyz" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9999" not in redacted
    assert "482910" not in redacted


def test_vault_chain_of_custody_fts5_and_export(isolated_env: Path) -> None:
    vault = _make_vault(isolated_env)
    vault.upsert_post(
        post_id="p001",
        account_id="acct1",
        subreddit="LocalLLaMA",
        surface="posts",
        author="example_dev",
        title="Local-first evaluation harness benchmarks",
        body="Initial benchmark notes v1",
        score=42,
        upvote_ratio=0.94,
        num_comments=11,
        created_utc=dt.datetime.now(dt.timezone.utc).timestamp() - 7200,
    )
    updated = vault.upsert_post(
        post_id="p001",
        account_id="acct1",
        subreddit="LocalLLaMA",
        surface="posts",
        author="example_dev",
        title="Local-first evaluation harness benchmarks",
        body="Updated benchmark notes v2 with quantization matrix",
        score=55,
        upvote_ratio=0.95,
        num_comments=15,
    )
    assert updated["original_text"] == "Initial benchmark notes v1"
    assert len(updated["edit_history"]) == 1

    hits = vault.search("quantization matrix")
    assert any(h["record_id"] == "p001" for h in hits)

    vault.record_karma_snapshot(account_id="acct1", username="example_dev", link_karma=300, comment_karma=900)
    an = vault.get_analytics_summary(account_id="acct1")
    assert an["total_posts"] == 1
    assert an["total_post_score"] == 55
    assert len(an["karma_history"]) == 1

    exp = vault.export_archive_bundle(label="unit-test")
    manifest = json.loads(Path(exp["manifest_path"]).read_text(encoding="utf-8"))
    bundle_dir = Path(exp["bundle_dir"])
    for fname, expected_hash in manifest["files"].items():
        actual = hashlib.sha256((bundle_dir / fname).read_bytes()).hexdigest()
        assert actual == expected_hash


def test_rules_inspector_and_posting_safety_guardrails(isolated_env: Path) -> None:
    vault = _make_vault(isolated_env)
    about = {
        "display_name_prefixed": "r/LocalLLaMA",
        "title": "LocalLLaMA",
        "public_description": "Discuss local LLMs. Minimum 100 karma and 30 days old account to post.",
        "submission_type": "self",
        "link_flair_required": True,
        "allow_images": True,
        "allow_videos": False,
    }
    rules = [
        {"priority": 0, "short_name": "Self-Promotion Policy", "description": "Follow the 10:1 community ratio; no spam."},
        {"priority": 1, "short_name": "Use Flair", "description": "All posts must select an appropriate flair."},
    ]
    parsed = extract_community_constraints(about, rules)
    assert parsed["min_karma"] == 100
    assert parsed["min_account_age_days"] == 30
    assert "Self-Promotion Policy" in parsed["self_promo_policy"]

    class _FakeApi:
        def fetch_subreddit_about(self, subreddit: str, *, account_id: str = ""):
            return {
                "ok": True,
                "transport": "fake_test",
                "about": about,
                "rules": rules,
                "flairs": [{"id": "flr_1", "text": "Discussion"}, {"id": "flr_2", "text": "Resources"}],
            }

    res = inspect_subreddit_rules("r/LocalLLaMA", vault, api_client=_FakeApi())  # type: ignore[arg-type]
    assert res["status"] == "fetched"
    assert res["subreddit"]["link_flair_required"] is True
    assert len(res["subreddit"]["flairs"]) == 2

    # Recent published post triggers cooldown + duplicate + self-promo ratio warning + link blocker
    vault.upsert_post(
        post_id="pub_1",
        account_id="acct1",
        subreddit="LocalLLaMA",
        surface="published",
        title="Same Title",
        url="https://example.com/demo",
        is_self_promo=True,
        created_utc=dt.datetime.now(dt.timezone.utc).timestamp() - 600,
    )
    safety = vault.check_posting_safety(
        subreddit="LocalLLaMA",
        account_id="acct1",
        title="Same Title",
        url="https://example.com/demo",
        kind="link",
        flair_text="",
        is_self_promo=True,
    )
    assert safety["ok"] is False
    assert safety["risk_level"] == "blocked"
    assert any("only allows text" in b for b in safety["blockers"])
    assert safety["subreddit_cooldown_remaining_hours"] > 20.0
    assert any("Self-promotion ratio warning" in w for w in safety["warnings"])
    assert any("requires post flair" in w for w in safety["warnings"])


def test_organic_radar_scoring_and_watch_rules(isolated_env: Path) -> None:
    vault = _make_vault(isolated_env)
    now_ts = dt.datetime.now(dt.timezone.utc).timestamp()
    vault.upsert_post(
        post_id="rad1",
        subreddit="mcp",
        surface="home",
        author="curious_builder",
        title="Looking for a local-first MCP server benchmark tool?",
        body="Anyone using a local evaluation harness or MCP toolkit on Windows/Linux?",
        permalink="https://www.reddit.com/r/mcp/comments/rad1/local_mcp/",
        score=18,
        num_comments=7,
        created_utc=now_ts - 3600,
    )
    vault.upsert_post(
        post_id="rad2",
        subreddit="mcp",
        surface="home",
        author="spammer",
        title="Crypto giveaway MCP",
        body="Buy tokens now",
        score=5,
        num_comments=0,
        created_utc=now_ts - 1800,
    )

    scored = score_opportunity(
        {"title": "Looking for a local-first MCP server?", "body": "benchmark", "score": 15, "num_comments": 5, "created_utc": now_ts - 1800},
        keywords=["local-first", "mcp", "benchmark"],
        exclude_keywords=["crypto"],
        now_ts=now_ts,
    )
    assert scored["matched"] is True
    assert scored["relevance_score"] >= 60.0

    scan = scan_organic_radar(
        subreddits=["mcp"],
        keywords=["local-first", "mcp", "benchmark"],
        exclude_keywords=["crypto"],
        vault=vault,
        use_vault_only=True,
    )
    assert scan["match_count"] == 1
    assert scan["opportunities"][0]["post_id"] == "rad1"

    vault.upsert_watch_rule(
        name="MCP Local Radar",
        subreddits=["mcp"],
        keywords=["mcp", "local-first"],
        exclude_keywords=["crypto"],
        notify_board=False,
    )
    run_res = run_enabled_watch_rules(vault, use_vault_only=True)
    assert run_res["rules_run"] == 1
    assert run_res["total_matches"] == 1


def test_cadence_staggering_and_validation(isolated_env: Path) -> None:
    vault = _make_vault(isolated_env)
    slots = generate_cadence_slots(
        count=3,
        weekdays=["tue", "thu"],
        post_time_local="09:30",
        timezone_name="America/Chicago",
        start_after_iso="2026-12-20T00:00:00-06:00",
    )
    assert len(slots) == 3

    vault.create_cadence(
        slug="oss-launch",
        name="Open Source Launch",
        subreddits=["LocalLLaMA", "mcp"],
        weekdays=["mon", "tue", "wed", "thu", "fri"],
        min_subreddit_gap_hours=72.0,
    )
    vault.add_cadence_item(cadence_slug_or_id="oss-launch", subreddit="LocalLLaMA", title="Part 1: Architecture")
    vault.add_cadence_item(cadence_slug_or_id="oss-launch", subreddit="LocalLLaMA", title="Part 2: Benchmarks")

    preview = plan_and_enqueue_cadence(vault, slug="oss-launch", start_after_iso="2026-12-20T00:00:00-06:00", dry_run=True)
    assert preview["status"] == "dry_run_preview"
    t1 = dt.datetime.fromisoformat(preview["plan"][0]["scheduled_for"])
    t2 = dt.datetime.fromisoformat(preview["plan"][1]["scheduled_for"])
    assert (t2 - t1).total_seconds() >= 72 * 3600

    bad = validate_reddit_item({"subreddit": "mcp", "title": "A" * 305})
    assert bad["valid"] is False

    queued = plan_and_enqueue_cadence(
        vault,
        slug="oss-launch",
        start_after_iso="2026-12-20T00:00:00-06:00",
        dry_run=False,
        confirm=True,
    )
    assert queued["status"] == "queued"
    assert queued["queued_count"] == 2


def test_gdpr_zip_importer(isolated_env: Path, tmp_path: Path) -> None:
    vault = _make_vault(isolated_env)
    zpath = tmp_path / "reddit_gdpr_export.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("statistics.csv", "statistic,value\naccount name,synthetic_user\n")
        zf.writestr("posts.csv", "id,permalink,date,ip,subreddit,gildings,title,url,body\nt3_1,/r/mcp/comments/1,2026-11-01 10:00:00 UTC,,mcp,0,Hello Local MCP,,Body text\n")
        zf.writestr("comments.csv", "id,permalink,date,ip,subreddit,gildings,link,parent,body\nt1_1,/r/mcp/comments/1/c1,2026-11-01 11:00:00 UTC,,mcp,0,t3_1,t3_1,Helpful comment\n")
        zf.writestr("messages.csv", "id,permalink,date,ip,from,to,subject,body\nm1,,2026-11-02 10:00:00 UTC,,alice,synthetic_user,Hi,Message body\n")
        zf.writestr("saved_posts.csv", "id,permalink\ns1,/r/LocalLLaMA/comments/s1\n")
        zf.writestr("subscribed_subreddits.csv", "subreddit\nLocalLLaMA\nmcp\n")

    res = import_reddit_gdpr_export(zpath, vault)
    assert res["username"] == "synthetic_user"
    assert res["counts"]["posts"] == 1
    assert res["counts"]["comments"] == 1
    assert res["counts"]["messages"] == 1
    assert res["counts"]["saved_items"] == 1
    assert res["counts"]["subreddits"] == 2


def test_hosting_lan_auth_and_dashboard_http(isolated_env: Path) -> None:
    cfg = isolated_env / "state"
    vault = _make_vault(isolated_env)

    st = get_hosting_status(state_dir=cfg)
    assert st["mode"] == "local_only"
    assert authorize_request("127.0.0.1", {}, state_dir=cfg)[0] is True
    assert authorize_request("192.168.1.44", {}, state_dir=cfg)[0] is False

    lan = enable_intranet(state_dir=cfg, require_auth=True)
    assert lan["mode"] == "intranet"
    assert lan["token_configured"] is True
    assert authorize_request("192.168.1.44", {}, state_dir=cfg)[0] is False

    rot = rotate_token(state_dir=cfg)
    assert rot["token_preview"] != lan["token_preview"]
    off = disable_intranet(state_dir=cfg)
    assert off["mode"] == "local_only"

    server, port = create_dashboard_server(vault=vault, port=0, host="127.0.0.1")
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/health", timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["status"] == "ok"
            assert data["canonical_url"] == "https://roshi.reddit.local/"

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/manifest.webmanifest", timeout=3) as resp:
            mf = json.loads(resp.read().decode("utf-8"))
            assert mf["name"] == "Roshi's Reddit Studio"

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/drafts",
            data=json.dumps({"subreddit": "mcp", "title": "Studio draft test", "body": "Hello"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            created = json.loads(resp.read().decode("utf-8"))
            assert created["draft"]["subreddit"] == "mcp"
    finally:
        server.shutdown()
        server.server_close()


def test_oauth_dry_run_and_cli_doctor(isolated_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    vault = _make_vault(isolated_env)
    api = RedditOAuthClient(vault=vault)
    preview = api.submit_post(
        account_id="acct_demo",
        subreddit="mcp",
        title="Dry run post test",
        body="Testing dry-run safety gate.",
        dry_run=True,
    )
    assert preview["status"] == "dry_run_preview"

    rc = cli_main(["doctor"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["service_id"] == "roshi-reddit-mcp"
    assert out["canonical_url"] == "https://roshi.reddit.local/"
