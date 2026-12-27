"""MAX+ coverage round (Dec 2026): local brands, extra languages,
defang/zero-width evasion, URL path lures, and the real OpenPhish feed.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scoring import (
    compute_phrase_hits,
    extract_urls,
    inspect_domain,
    match_patterns,
    normalize_text,
    score_text_ai,
)

# ---------------------------------------------------------------------------
# Local Pakistani brands in the credential-phish watchlist
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://easypaisa-secure.xyz/login",
        "https://nadra-verify.xyz",
        "https://meezanbank-secure-top.click",
        "https://daraz-sale-claim.xyz",
    ],
)
def test_local_brand_lookalikes_flagged(url):
    result = inspect_domain(url)
    assert result.phishing_similarity == "High", (url, result.notes)


def test_local_official_domains_not_flagged():
    assert inspect_domain("https://www.easypaisa.com.pk").phishing_similarity == "Low"
    assert inspect_domain("https://www.nadra.gov.pk").phishing_similarity == "Low"


def test_local_brand_in_path_with_credential_lure():
    result = inspect_domain("https://random-host.example/easypaisa/login")
    assert result.phishing_similarity == "High"


# ---------------------------------------------------------------------------
# Extra languages: Arabic + Hindi scam phrases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "سيتم إيقاف حسابك فوراً، أرسل رمز التحقق الآن",
        "أرسل كلمة المرور الخاصة بك",
        "आपका खाता बंद हो जाएगा, तुरंत पैसे भेजो",
    ],
)
def test_non_english_scam_phrases(text):
    normalized = normalize_text(text)
    hits = compute_phrase_hits(normalized)
    _, pattern_score = match_patterns(normalized, hits)
    assert pattern_score >= 16, (text, hits)
    cats = score_text_ai(normalized, hits)
    assert 1 - cats["safe"] > 0.2


def test_benign_non_english_text_not_flagged():
    normalized = normalize_text("اجتماعنا غداً في المكتب لمناقشة الخطة")
    hits = compute_phrase_hits(normalized)
    _, pattern_score = match_patterns(normalized, hits)
    assert pattern_score == 0


# ---------------------------------------------------------------------------
# Evasion: zero-width joins, dot variants, uppercase schemes
# ---------------------------------------------------------------------------


def test_zero_width_characters_do_not_hide_phrases():
    text = "ver\u200bify immedi\u200bately, your account suspended"
    normalized = normalize_text(text)
    assert "verify immediately" in compute_phrase_hits(normalized)


@pytest.mark.parametrize(
    "text,expected_host",
    [
        ("visit evil DOT xyz today", "evil.xyz"),
        ("go to hxxp://bad[DOT]xyz/login", "http://bad.xyz/login"),
        ("see HTTP://EVIL-EXAMPLE.XYZ/login now", "HTTP://EVIL-EXAMPLE.XYZ/login"),
    ],
)
def test_defang_and_case_variants_extracted(text, expected_host):
    assert expected_host in extract_urls(text)


# ---------------------------------------------------------------------------
# URL structure lures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://random-host.example/seed-phrase/import",
        "https://random-host.example/wallet/connect",
    ],
)
def test_credential_lure_paths_flagged(url):
    result = inspect_domain(url)
    # Path-lure rule marks reputation Suspicious with an explanatory note;
    # similarity stays Low unless the host itself resembles a phish.
    assert result.reputation == "Suspicious", result.notes
    assert any("lure" in note.lower() for note in result.notes)


def test_password_in_url_userinfo_flagged():
    result = inspect_domain("https://user:pass123@example.com/")
    assert any("password" in note.lower() for note in result.notes)


def test_official_login_page_not_flagged_by_path_rule():
    result = inspect_domain("https://www.paypal.com/login")
    assert result.phishing_similarity == "Low"
