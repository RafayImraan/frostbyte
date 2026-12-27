"""MAX++ round (Dec 2026): concatenated-brand abuse, transposition
typosquats, homoglyph/punycode folding, percent-decoded path lures,
fragment/executable/query-key/DGA signals, Unicode bare-domain extraction,
and the Roman-Urdu scripts that previously scored zero patterns.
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
# Concatenated brand + lure affix (securepaypal / paypalsecure / ...)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://securepaypal.xyz/login",
        "https://paypalsecure.xyz/login",
        "https://loginpaypalsecure.xyz/login",
        "https://easypaisafast.xyz/login",
        "https://securegoogle.xyz/login",
    ],
)
def test_concatenated_brand_with_lure_affix_flagged(url):
    result = inspect_domain(url)
    assert result.phishing_similarity == "High", (url, result.notes)
    assert any("embedded" in note for note in result.notes)


@pytest.mark.parametrize(
    "url",
    [
        "https://www.googlemaps.com/",
        "https://www.pineapple.com/",
        "https://www.paypal.com/login",
        "https://www.google.com/",
    ],
)
def test_legitimate_product_names_not_flagged(url):
    result = inspect_domain(url)
    assert result.phishing_similarity == "Low", (url, result.notes)
    assert result.reputation == "Unknown", (url, result.notes)


# ---------------------------------------------------------------------------
# Adjacent-transposition typosquats (edit distance 2, missed by dist-1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://payapl.com/login",
        "https://googel.com/login",
    ],
)
def test_transposition_typosquats_flagged(url):
    result = inspect_domain(url)
    assert result.phishing_similarity == "High", (url, result.notes)


# ---------------------------------------------------------------------------
# Homoglyph / punycode folding
# ---------------------------------------------------------------------------


def test_double_cyrillic_homoglyph_flagged_as_impersonation():
    # Two Cyrillic look-alikes: edit distance 2, confusable fold makes it exact.
    result = inspect_domain("https://p\u0430yp\u0430l-secure.xyz/login")
    assert result.phishing_similarity == "High"
    assert any("Brand impersonation" in n for n in result.notes)


def test_punycode_homoglyph_flagged_as_impersonation():
    label = "p\u0430yp\u0430l-secure".encode("idna").decode()
    result = inspect_domain(f"https://{label}.xyz/login")
    assert result.phishing_similarity == "High"
    assert any("Brand impersonation" in n for n in result.notes)


def test_unicode_bare_domain_extracted_in_full():
    text = "link p\u0430ypal-secure.xyz/login dekho"
    urls = extract_urls(text)
    assert "p\u0430ypal-secure.xyz/login" in urls


def test_unicode_full_url_not_duplicated_as_truncated_bare_domain():
    text = "link https://p\u0430ypal-secure.xyz/login dekho"
    urls = extract_urls(text)
    assert urls == ["https://p\u0430ypal-secure.xyz/login"]


def test_bare_executable_filename_is_not_a_domain():
    assert extract_urls("file update.apk dekho") == []
    assert extract_urls("https://files.example.net/update.apk") == [
        "https://files.example.net/update.apk"
    ]


# ---------------------------------------------------------------------------
# Percent-encoded path/query lures (single + double encoding)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://random.example/%70aypal/login",
        "https://random.example/%2570aypal/login",
        "https://random.example/login?brand=%70aypal",
        "https://trusted.example/redirect?next=%2F%2Fpaypal-secure.xyz%2Flogin",
    ],
)
def test_percent_encoded_path_lures_flagged(url):
    result = inspect_domain(url)
    assert result.phishing_similarity == "High", (url, result.notes)


# ---------------------------------------------------------------------------
# Fragment deception, executable downloads, credential query keys, DGA
# ---------------------------------------------------------------------------


def test_fragment_lure_noted():
    result = inspect_domain("https://evil-example.xyz/#paypal.com/login")
    assert any("fragment" in note.lower() for note in result.notes)


@pytest.mark.parametrize(
    "url",
    [
        "https://files.example.net/update.apk",
        "https://cdn.example.net/patch.exe",
    ],
)
def test_executable_download_path_noted(url):
    result = inspect_domain(url)
    assert result.reputation == "Suspicious", (url, result.notes)
    assert any("Executable" in note for note in result.notes)


def test_credential_query_key_noted():
    result = inspect_domain(
        "https://evil-example.xyz/collect?user=alice&password=hunter2"
    )
    assert any("Credential-like query" in note for note in result.notes)


@pytest.mark.parametrize(
    "url",
    [
        "https://a1b2c3d4e5f6g7h8.xyz/verify",
        "https://x9kq2pz4m7-right.top/login",
    ],
)
def test_random_looking_domain_label_noted(url):
    result = inspect_domain(url)
    assert any("Random-looking" in note for note in result.notes)


def test_normal_domains_get_no_new_notes():
    for url in ("https://www.google.com/", "https://en.wikipedia.org/wiki/Cloudflare"):
        result = inspect_domain(url)
        assert result.reputation == "Unknown", (url, result.notes)


# ---------------------------------------------------------------------------
# Roman-Urdu scripts that previously scored zero patterns
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "NADRA verification ke liye apne CNIC ki saaf tasveer is number par bhej dein, warna aapka shanakhti card block kar diya jayega.",
        "Courier aapka parcel le kar pohncha hai magar aapka address adhoora hai, lazmi rabta karein warna parcel wapis bhej diya jayega.",
        "Bijli ka bill adaa nahi hua, aaj sham ko meter kaat diya jayega. Shikayat ke liye fee bhar kar connection bachayein.",
        "Police kehte hain aapke naam par case darj hai, giraftari se bachne ke liye turant judge ke bataye account mein raqam jama karwayein.",
        "Roz sirf 1000 rupay lagao aur 5000 munafa kamao, koi risk nahi hai.",
        "Assalam o alaikum Easypaisa helpline se baat kar raha hun, aapka account verify karna hai, mobile par anay wala code bata dein.",
    ],
)
def test_roman_urdu_scripts_now_detected(text):
    normalized = normalize_text(text)
    hits = compute_phrase_hits(normalized)
    _, pattern_score = match_patterns(normalized, hits)
    assert pattern_score >= 14, (text, hits)
    cats = score_text_ai(normalized, hits)
    assert 1 - cats["safe"] > 0.2


@pytest.mark.parametrize(
    "text",
    [
        "Courier ne kaha parcel de diya gaya hai, address theek tha.",
        "Stocks mein risk hota hai, munafa ki koi guarantee nahi.",
        "Meeting mein CNIC ki copy jama karani hai kal.",
    ],
)
def test_benign_roman_urdu_not_flagged(text):
    normalized = normalize_text(text)
    hits = compute_phrase_hits(normalized)
    _, pattern_score = match_patterns(normalized, hits)
    assert pattern_score == 0, (text, hits)


@pytest.mark.parametrize(
    "url",
    [
        "https://g00gle.com/login",
        "https://faceb00k.com/login",
        "https://m33zanbank.xyz/login",
        "https://meezanbnok.xyz/login",
    ],
)
def test_multi_substitution_and_long_typosquats_flagged(url):
    result = inspect_domain(url)
    assert result.phishing_similarity == "High", (url, result.notes)
