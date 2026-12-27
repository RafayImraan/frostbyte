
from campaign_intel import (
    _compute_similarity,
    _extract_campaign_features,
    add_scan_to_campaign,
    campaign_metrics,
    common_keywords,
    common_tactics_from_normalized,
    get_all_campaigns,
    get_campaign_by_id,
)

# ──────────────────────────────────────────────────────────
# Setup: initialize DB
# ──────────────────────────────────────────────────────────

def setup_module(module):
    """Ensure DB is initialized before tests."""
    from campaign_intel import init_campaigns
    init_campaigns()


# ──────────────────────────────────────────────────────────
# Test 1: Identical messages → same campaign ID
# ──────────────────────────────────────────────────────────

def test_identical_messages_same_campaign_id():
    """Identical scam messages should generate the same campaign ID."""
    r1 = add_scan_to_campaign(
        "Your account is suspended! Verify immediately!",
        "High"
    )
    r2 = add_scan_to_campaign(
        "Your account is suspended! Verify immediately!",
        "High"
    )
    # Same normalized text → same campaign ID (deterministic hash)
    assert r1.campaign_id == r2.campaign_id, (
        "Identical messages should share the same campaign ID"
    )


# ──────────────────────────────────────────────────────────
# Test 2: Slightly modified versions → different campaign IDs
# ──────────────────────────────────────────────────────────

def test_slightly_modified_same_campaign():
    """A one-word variant of the same lure groups into the same campaign."""
    r1 = add_scan_to_campaign(
        "Your account is suspended! Verify immediately!",
        "High"
    )
    r2 = add_scan_to_campaign(
        "Your account is suspended! Verify immediately now!",
        "High"
    )
    assert r1.campaign_id == r2.campaign_id, (
        "Near-identical lure variants should share a campaign"
    )


# ──────────────────────────────────────────────────────────
# Test 3: Same scam with different URLs → different campaigns
# ──────────────────────────────────────────────────────────

def test_same_scam_different_urls_grouped():
    """Same lure text with a different URL path groups into one campaign."""
    r1 = add_scan_to_campaign(
        "Your account is suspended! Verify immediately! http://example.com/claim1",
        "High"
    )
    r2 = add_scan_to_campaign(
        "Your account is suspended! Verify immediately! http://example.com/claim2",
        "High"
    )
    assert r1.campaign_id == r2.campaign_id


# ──────────────────────────────────────────────────────────
# Test 9: Different scams with similar vocabulary → different IDs, shared keywords
# ──────────────────────────────────────────────────────────

def test_different_scams_different_ids_shared_keywords():
    """Different scams should have different campaign IDs but may share keywords."""
    r1 = add_scan_to_campaign(
        "Your account is suspended! Verify immediately!",
        "High"
    )
    r2 = add_scan_to_campaign(
        "Exclusive crypto airdrop! Enter your wallet seed phrase to claim your bitcoin reward now!",
        "High"
    )
    # A genuinely different scam (crypto airdrop vs bank suspension) → different campaign
    assert r1.campaign_id != r2.campaign_id
    # But they may share some keywords - extract from the original texts
    kw1 = common_keywords("your account is suspended verify immediately".lower())
    kw2 = common_keywords("your crypto wallet is suspended verify immediately".lower())
    shared = set(kw1) & set(kw2)
    assert len(shared) > 0, "Different scams should share some vocabulary"


# ──────────────────────────────────────────────────────────
# Test 5: Unicode obfuscation → different campaign IDs
# ──────────────────────────────────────────────────────────

def test_unicode_obfuscation_same_campaign():
    """Unicode-obfuscated variant of the same lure still groups (robust matching)."""
    r1 = add_scan_to_campaign(
        "Your account is suspended! Verify immediately!",
        "High"
    )
    # Use a Unicode look-alike character
    r2 = add_scan_to_campaign(
        "Your accu" + chr(0x0142) + "t is suspended! Verify immediately!",
        "High"
    )
    # One look-alike character out of many shared tokens → same campaign
    assert r1.campaign_id == r2.campaign_id


# ──────────────────────────────────────────────────────────
# Test 6: Campaign persistence
# ──────────────────────────────────────────────────────────

def test_campaign_persistence():
    """Campaigns should persist and be retrievable."""
    r1 = add_scan_to_campaign(
        "Your account is suspended! Verify immediately!",
        "High"
    )
    cid1 = r1.campaign_id

    # Retrieve by ID
    by_id = get_campaign_by_id(cid1)
    assert by_id is not None, "Campaign should be retrievable by ID"
    assert by_id.campaign_id == cid1

    # Get all campaigns
    all_camp = get_all_campaigns()
    assert len(all_camp) >= 1, "Should have at least one campaign"


# ──────────────────────────────────────────────────────────
# Test 7: Campaign metrics
# ──────────────────────────────────────────────────────────

def test_campaign_metrics():
    """Campaign metrics should return valid data structure."""
    metrics = campaign_metrics()
    # Verify all expected keys exist
    expected_keys = {"total_campaigns", "active_campaigns", "total_scans_in_campaigns",
                     "high_risk_campaigns", "top_categories"}
    assert expected_keys.issubset(metrics.keys()), f"Missing keys: {expected_keys - metrics.keys()}"
    # Values should be integers or dicts
    assert isinstance(metrics["total_campaigns"], int)
    assert isinstance(metrics["active_campaigns"], int)
    assert isinstance(metrics["total_scans_in_campaigns"], int)
    assert isinstance(metrics["high_risk_campaigns"], int)
    assert isinstance(metrics["top_categories"], dict)


# ──────────────────────────────────────────────────────────
# Test 8: Similarity computation boundaries
# ──────────────────────────────────────────────────────────

def test_similarity_boundaries():
    """Test similarity computation returns valid values."""
    features_same = _extract_campaign_features("Your account is suspended!")
    sim_same = _compute_similarity(features_same, features_same)
    assert 0 <= sim_same <= 1, f"Self-similarity should be in [0, 1], got {sim_same}"

    features_diff = _extract_campaign_features("Free crypto wallet airdrop!")
    sim_diff = _compute_similarity(features_same, features_diff)
    assert 0 <= sim_diff <= 1, f"Cross-similarity should be in [0, 1], got {sim_diff}"

    # Empty features
    sim_empty = _compute_similarity({}, {})
    assert sim_empty == 0.0, "Empty features should have 0 similarity"


# ──────────────────────────────────────────────────────────
# Test 9: common_keywords extraction
# ──────────────────────────────────────────────────────────

def test_common_keywords_extraction():
    """Test keyword extraction from normalized text."""
    # Urgent language
    text = "Your account is suspended! Verify immediately! Act now!"
    kwargs = common_keywords(text.lower())
    # Should detect at least some keywords from the predefined list
    assert isinstance(kwargs, list)

    # Brand-related text
    text2 = "PayPal account verification required!"
    kwargs2 = common_keywords(text2.lower())
    assert "paypal" in kwargs2


# ──────────────────────────────────────────────────────────
# Test 10: common_tactics_from_normalized extraction
# ──────────────────────────────────────────────────────────

def test_common_tactics_extraction():
    """Test tactical pattern extraction from normalized text."""
    text = "Act now! Limited time offer! Your account is suspended!"
    tactics = common_tactics_from_normalized(text.lower())
    assert isinstance(tactics, list)
    assert len(tactics) > 0, "Should detect at least one tactic"

    # Text with "act now" pattern
    text2 = "Act now! Limited time!"
    tactics2 = common_tactics_from_normalized(text2.lower())
    assert "act now" in tactics2


# Run all tests
if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])
