"""Scam detection scoring, pattern matching, casefile generation, and manipulation mapping."""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from datetime import UTC, datetime
from functools import lru_cache
from urllib.parse import parse_qsl, unquote, urlparse

from constants import (
    AUTHORITY,
    BILLING_SCAM,
    BRANDS,
    CODE_HARVEST,
    CONFIRMATION_SEEKING,
    CRYPTO,
    DELIVERY_SCAM,
    FAMILY_EMERGENCY,
    FINANCIAL,
    GOVERNMENT_SCAM,
    IMPERSONATION,
    INVOICE,
    JOB_FRAUD,
    KNOWN_BAD_DOMAINS,
    LOAN_FRAUD,
    REWARD,
    ROMANCE,
    SEXTORTION,
    SHORTENERS,
    SUSPICIOUS_TLDS,
    TECH_SUPPORT,
    URDU_SCAM,
    URGENCY,
    URL_REGEX,
)
from models import (
    AnalyzeResponse,
    ImpactForecast,
    ManipulationVector,
    ScanResponse,
    ThreatCasefile,
    UrlFinding,
)

_BARE_DOMAIN_RE = re.compile(
    r"(?<![\w@./-])(?:[^\W_]+(?:-[^\W_]+)*\.)+[^\W\d_]{2,}"
    r"(?:/[^\s<>\"']*)?"
)
_BARE_FILE_EXTS = {
    ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".doc", ".docx", ".xls", ".xlsx",
    ".txt", ".zip", ".mp3", ".mp4", ".exe", ".dmg", ".csv", ".apk", ".ipa",
    ".msi", ".pkg", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".jar",
}
_DEFANG_HTTP_RE = re.compile(r"(?i)\bhxxps?\b")
_MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.pk", "org.pk", "net.pk",
    "edu.pk", "gov.pk", "co.in", "com.au", "net.au", "org.au", "co.nz",
    "com.br", "co.jp", "com.cn", "com.tw", "com.hk", "com.sg", "com.mx",
    "com.pl", "co.za", "com.tr", "com.kr",
}
_NUMERIC_HOST_RE = re.compile(r"(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+))*")
_OTP_RE = re.compile(r"(?<![a-z0-9])otp(?![a-z0-9])")
_ZERO_WIDTH_CHARS = "\u200b\u200c\u200d\u2060\ufeff\u00ad"
# Path fragments that are almost never legitimate on a real site:
# they come straight from phishing-kit URL layouts.
_PATH_LURE_PHRASES = (
    "seed-phrase", "seed_phrase", "import-seed", "wallet-connect", "wallet/connect",
    "connect-wallet", "connect-your-wallet", "claim-airdrop",
    "gift-card-payment",
)
_CREDENTIAL_PATH_TOKENS = frozenset({
    "login", "verify", "signin", "secure", "wallet", "otp",
    "kyc", "password", "account", "confirm", "claim",
})
_CREDENTIAL_QUERY_KEYS = frozenset({
    "password", "passwd", "passcode", "pwd", "otp", "cvv", "cvc",
    "cardnumber", "creditcard", "seedphrase", "mnemonic", "privatekey",
    "secretkey", "verificationcode",
})
_EXECUTABLE_PATH_RE = re.compile(
    r"\.(apk|ipa|exe|msi|dmg|pkg|scr|bat|cmd|ps1|vbs|jar)(?:$|[^a-z0-9])"
)
# Concatenated-brand abuse (``securepaypal``, ``paypalsecure``) is only
# flagged when the extra text is one of these lure/marketing affixes, so
# legitimate product names (``googlemaps``, ``pineapple``) stay clean.
_BRAND_EMBED_AFFIXES = (
    "verified", "official", "payment", "billing", "account", "support",
    "confirm", "signin", "verify", "secure", "update", "wallet",
    "online", "center", "centre", "service", "services", "login",
    "claim", "bonus", "reward", "quick", "free", "fast", "help",
)


def _collapse_spaced_letters(t: str) -> str:
    """Undo letter-spacing evasion ("v e r i f y" -> "verify") and spaced-dot
    defanging ("www . example . com" -> "www.example.com"). Fast no-op when
    neither pattern is present (single regex probes only)."""
    if " . " in t:
        t = t.replace(" . ", ".")
    if _SPACED_LETTERS_RE.search(t):
        return _SPACED_LETTERS_RE.sub(lambda m: _SPACED_SEP_RE.sub("", m.group()), t)
    return t


def extract_urls(text: str) -> list[str]:
    """Extract http(s) URLs, then bare domains (www./host.tld) not already
    covered, from *text*. Defanged forms (hxxp://, [.]/(.)/[dot], spaced
    dots/letters) are normalised on a scan copy first so evasion-spelled
    links still get structurally inspected."""
    scan = text
    if _DEFANG_HTTP_RE.search(scan):
        scan = _DEFANG_HTTP_RE.sub(
            lambda m: "https" if m.group().lower().endswith("s") else "http", scan
        )
    for marker in ("[.]", "(.)"):
        if marker in scan:
            scan = scan.replace(marker, ".")
    scan = re.sub(r"(?i)\[\s*dot\s*\]|\(\s*dot\s*\)", ".", scan)
    scan = re.sub(r"(?i)(?<=[A-Za-z0-9])\s+dot\s+(?=[A-Za-z0-9])", ".", scan)
    scan = _collapse_spaced_letters(scan)
    urls = URL_REGEX.findall(scan)

    def _url_key(raw: str) -> str:
        rest = raw.split("://", 1)[-1]
        host_part, slash, path = rest.partition("/")
        return host_part.lower() + ("/" + path if slash else "/")

    # Dedupe identical artifacts (repeated forwards of one lure) while
    # keeping distinct paths on the same host as separate findings.
    seen_keys: set[str] = set()
    deduped: list[str] = []
    for u in urls:
        key = _url_key(u)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(u)
    urls = deduped
    if "." in scan:
        for m in _BARE_DOMAIN_RE.finditer(scan):
            cand = m.group().rstrip(".,;:!?)]}\"'")
            host = cand.split("/")[0].lower()
            suffix = "." + host.rsplit(".", 1)[-1] if "." in host else ""
            if suffix in _BARE_FILE_EXTS:
                continue
            key = _url_key(cand)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            urls.append(cand)
    return urls


_CONFUSABLES = str.maketrans({
    # Cyrillic/Greek look-alikes commonly used to evade keyword matching
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
    "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b1": "a",
})
_LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"}
_ARABIC_FOLD = str.maketrans({"ة": "ه", "ى": "ي"})


_LEET_RE = re.compile(r"(?<=[a-z])[013457$@](?=[a-z])")
_SPACED_LETTERS_RE = re.compile(r"(?:\b[a-z][ \-]){3,}[a-z]\b")
_SPACED_SEP_RE = re.compile(r"[ \-]")


def normalize_text(text: str) -> str:
    """NFKC-normalise, fold homoglyphs, lower-case, and fold leet-speak digits
    that sit between letters (e.g. ``ver1fy`` -> ``verify``) while preserving
    standalone numbers (``hello123`` stays ``hello123``).

    Fast path: pure-ASCII input (the overwhelmingly common case) skips all
    Unicode decomposition/table work and only runs the leet regex if a
    digit-between-letters pattern is present.
    """
    if text.isascii():
        lowered = _collapse_spaced_letters(text.lower())
        if _LEET_RE.search(lowered):
            return _LEET_RE.sub(lambda m: _LEET[m.group()], lowered)
        return lowered
    decomposed = unicodedata.normalize("NFKD", text)
    stripped = "".join(
        c for c in decomposed
        if not unicodedata.combining(c) and c not in _ZERO_WIDTH_CHARS
    )
    folded = _collapse_spaced_letters(
        unicodedata.normalize("NFKC", stripped).lower().translate(_CONFUSABLES).translate(_ARABIC_FOLD)
    )
    if _LEET_RE.search(folded):
        return _LEET_RE.sub(lambda m: _LEET[m.group()], folded)
    return folded


def _levenshtein(a: str, b: str) -> int:
    """Small edit-distance helper for typosquat (brand-squat) detection."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _levenshtein_at_most_one(a: str, b: str) -> bool:
    """True iff edit distance(a, b) == 1 — O(n) early-exit, no DP table."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    # Lengths differ by 1: ensure b is the shorter string, then allow one skip.
    if la < lb:
        a, b, la, lb = b, a, lb, la
    i = j = 0
    skipped = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1; j += 1
        elif not skipped:
            skipped = True; i += 1
        else:
            return False
    return True


@lru_cache(maxsize=8192)
def _levenshtein_at_most_one_cached(a: str, b: str) -> bool:
    return _levenshtein_at_most_one(a, b)


def _is_adjacent_transposition(a: str, b: str) -> bool:
    """True iff b is a with exactly one adjacent letter swap (payapl/paypal).
    Edit distance 2, so the distance-1 check alone misses this classic
    typosquat shape."""
    if a == b or len(a) != len(b):
        return False
    diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return (
        len(diffs) == 2
        and diffs[1] == diffs[0] + 1
        and a[diffs[0]] == b[diffs[1]]
        and a[diffs[1]] == b[diffs[0]]
    )


@lru_cache(maxsize=8192)
def _is_adjacent_transposition_cached(a: str, b: str) -> bool:
    return _is_adjacent_transposition(a, b)


def _fold_domain_label(label: str) -> str:
    """Canonical written form of one host label for brand comparison:
    punycode-decoded, NFKC-folded, zero-width-stripped and homoglyph-folded,
    so ``pаypаl`` (Cyrillic a) and ``xn--pypal-...`` compare as ``paypal``."""
    candidate = label
    if candidate.startswith("xn--"):
        try:
            candidate = candidate.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            pass
    folded = unicodedata.normalize("NFKC", candidate).lower()
    folded = "".join(c for c in folded if c not in _ZERO_WIDTH_CHARS)
    return folded.translate(_CONFUSABLES)


_LEET_TOKEN_MAP = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "$": "s", "@": "a", "!": "i",
})


def _leet_fold_token(token: str) -> str:
    """Digit/symbol-substituted brand spelling folded back to letters
    (g00gle -> google, faceb00k -> facebook). Every substitution position
    is folded, unlike text normalization which only folds leet digits
    between letters — multi-substitution look-alikes are distance 2+ and
    would otherwise slip past the typosquat check."""
    return token.translate(_LEET_TOKEN_MAP)


def _decode_url_component(value: str) -> str:
    """Percent-decode up to two rounds so ``%70aypal`` and the
    double-encoded ``%2570aypal`` both reveal their written form."""
    decoded = value
    for _ in range(2):
        try:
            nxt = unquote(decoded, errors="replace")
        except Exception:
            break
        if nxt == decoded:
            break
        decoded = nxt
    return decoded


_FUZZY_REGEXES: dict[str, re.Pattern[str]] = {}


def _fuzzy_regex(phrase: str) -> re.Pattern[str] | None:
    """Cached compiled whitespace-flexible regex for a multi-word phrase."""
    words = phrase.split()
    if len(words) < 2:
        return None
    rx = _FUZZY_REGEXES.get(phrase)
    if rx is None:
        rx = re.compile(r"\s+".join(re.escape(w) for w in words))
        _FUZZY_REGEXES[phrase] = rx
    return rx


def _boundary_ok(text: str, start: int, end: int, *, require_right: bool) -> bool:
    """True when a match is not glued into a longer alphanumeric token.

    Left side always checked (so "call now" does not fire inside
    "recall now" and "eth" does not fire inside "together"); right side
    only for short phrases, where embedding in ordinary words
    ("defi"nes, "ico"n, "sol"id) is a false hit, while longer phrases
    keep morphological variants ("urgent" in "urgently").
    """
    if start > 0 and text[start - 1].isalnum():
        return False
    return not (require_right and end < len(text) and text[end].isalnum())


def _substring_boundary_hit(phrase: str, text: str) -> bool:
    require_right = len(phrase.strip()) <= 4
    start = text.find(phrase)
    while start != -1:
        if _boundary_ok(text, start, start + len(phrase), require_right=require_right):
            return True
        start = text.find(phrase, start + 1)
    return False


def _regex_boundary_hit(rx: re.Pattern[str], text: str) -> bool:
    return any(
        _boundary_ok(text, m.start(), m.end(), require_right=False)
        for m in rx.finditer(text)
    )


def _single_phrase_hit(phrase: str, text: str) -> bool:
    if _substring_boundary_hit(phrase, text):
        return True
    rx = _fuzzy_regex(phrase)
    return bool(rx and _regex_boundary_hit(rx, text))


# Phrase index: every lexicon phrase, computed ONCE per scan and shared by
# match_patterns / highlights / heuristic categories / manipulation / casefile
# instead of each rescanning the full text with hundreds of substring searches.
_ALL_PHRASES_LIST = (
    URGENCY + REWARD + AUTHORITY + FINANCIAL + CRYPTO + TECH_SUPPORT
    + ROMANCE + JOB_FRAUD + INVOICE + IMPERSONATION + CONFIRMATION_SEEKING
    + DELIVERY_SCAM + CODE_HARVEST + LOAN_FRAUD + GOVERNMENT_SCAM
    + SEXTORTION + BILLING_SCAM + FAMILY_EMERGENCY + URDU_SCAM
)
_UNIQUE_PHRASES = list(dict.fromkeys(_ALL_PHRASES_LIST))
_INDEXED_PHRASES = frozenset(_UNIQUE_PHRASES)
for _phrase in _UNIQUE_PHRASES:
    _fuzzy_regex(_phrase)
_PHRASE_TOKENS: dict[str, frozenset] = {
    ph: frozenset(re.findall(r"[a-z0-9]+", ph))
    for ph in _UNIQUE_PHRASES if len(ph.split()) > 1
}
# Pre-aligned (phrase, fuzzy-regex, token-set, first-word) index. The hot
# loop first checks a cached presence flag for the phrase's first word:
# both a substring hit and a fuzzy-regex hit require that word to occur in
# the text, and there are far fewer distinct first words than phrases, so
# most doomed full-text scans are skipped. Semantics are unchanged.
_PHRASE_INDEX = [
    (
        ph,
        _FUZZY_REGEXES.get(ph),
        _PHRASE_TOKENS.get(ph),
        ph.strip().split(" ", 1)[0] if ph.strip() else ph,
    )
    for ph in _UNIQUE_PHRASES
]
_CODE_HARVEST_SET = frozenset(CODE_HARVEST)
# Frozensets for O(1)-ish intersection counting in score_text_ai (the lexicon
# lists contain no intra-list duplicates, so counts are identical to loops).
_URGENCY_REWARD_SET = frozenset(URGENCY + REWARD)
_FINANCIAL_SET = frozenset(FINANCIAL)
_CRYPTO_SET = frozenset(CRYPTO)
_AUTHORITY_SET = frozenset(AUTHORITY)
_TECH_SUPPORT_SET = frozenset(TECH_SUPPORT)
_ROMANCE_SET = frozenset(ROMANCE)
_DELIVERY_SCAM_SET = frozenset(DELIVERY_SCAM)
_LOAN_FRAUD_SET = frozenset(LOAN_FRAUD)
_GOVERNMENT_SCAM_SET = frozenset(GOVERNMENT_SCAM)
_SEXTORTION_SET = frozenset(SEXTORTION)
_BILLING_SCAM_SET = frozenset(BILLING_SCAM)
_FAMILY_EMERGENCY_SET = frozenset(FAMILY_EMERGENCY)
_URDU_SCAM_SET = frozenset(URDU_SCAM)
_JOB_FRAUD_SET = frozenset(JOB_FRAUD)
_INVOICE_SET = frozenset(INVOICE)
_CONFIRMATION_SEEKING_SET = frozenset(CONFIRMATION_SEEKING)
_NEGATION_PREFIXES = ("never ", "do not ", "don't ", "dont ", "not ", "can't ", "cannot ")


def _drop_negated_code_harvest(text: str, hits: set[str]) -> None:
    """Security-advice texts ("never share your OTP") contain scam phrases
    under negation. Drop a code-harvest hit only when *every* occurrence is
    negated, so genuine harvesting requests keep their hit."""
    for phrase in list(hits):
        if phrase not in _CODE_HARVEST_SET:
            continue
        start = 0
        occurrences = 0
        all_negated = True
        while True:
            idx = text.find(phrase, start)
            if idx < 0:
                break
            occurrences += 1
            window = text[max(0, idx - 16):idx]
            if not any(neg in window for neg in _NEGATION_PREFIXES):
                all_negated = False
                break
            start = idx + len(phrase)
        if occurrences and all_negated:
            hits.discard(phrase)


_HIGHLIGHT_PHRASES = (
    URGENCY + REWARD + AUTHORITY + FINANCIAL + CRYPTO +
    TECH_SUPPORT + ROMANCE + JOB_FRAUD + INVOICE + CONFIRMATION_SEEKING +
    DELIVERY_SCAM + CODE_HARVEST + LOAN_FRAUD + GOVERNMENT_SCAM +
    SEXTORTION + BILLING_SCAM + FAMILY_EMERGENCY + URDU_SCAM
)


@lru_cache(maxsize=512)
def _compute_phrase_hits_cached(text: str) -> frozenset:
        """All lexicon phrases present in *text* (substring or fuzzy-whitespace).

        The fuzzy regex for a multi-word phrase is only run when every word of
        the phrase appears among the text tokens (a necessary condition for a
        regex match), avoiding hundreds of doomed regex scans on long texts.
        """
        hits: set[str] = set()
        text_tokens: set[str] | None = None
        first_word_present: dict[str, bool] = {}
        for phrase, rx, phrase_tokens, first_word in _PHRASE_INDEX:
            present = first_word_present.get(first_word)
            if present is None:
                present = first_word in text
                first_word_present[first_word] = present
            if not present:
                continue
            if phrase == first_word:
                if _substring_boundary_hit(phrase, text):
                    hits.add(phrase)
                continue
            if _substring_boundary_hit(phrase, text):
                hits.add(phrase)
                continue
            if rx is None:
                continue
            if text_tokens is None:
                text_tokens = set(re.findall(r"[a-z0-9]+", text))
            if phrase_tokens <= text_tokens and _regex_boundary_hit(rx, text):
                hits.add(phrase)
        _drop_negated_code_harvest(text, hits)
        return frozenset(hits)



def compute_phrase_hits(text: str) -> set[str]:
    """All lexicon phrases present in *text* (substring or fuzzy-whitespace).

    Memoized by text (max 512 entries): duplicate scam forwards and repeated
    extension polls — the common case — skip all substring scanning.
    """
    return set(_compute_phrase_hits_cached(text))


def _phrase_hit(phrase: str, text: str, hits: set[str] | None) -> bool:
    if hits is not None and phrase in _INDEXED_PHRASES:
        return phrase in hits
    return _single_phrase_hit(phrase, text)


def _any_phrase_hit(phrases, text: str, hits: set[str] | None) -> bool:
    return any(_phrase_hit(ph, text, hits) for ph in phrases)


def _fuzzy_match(text: str, phrases: list[str]) -> list[str]:
    """Match phrases with fuzzy boundary detection — handles word insertions between tokens."""
    hits: list[str] = []
    for phrase in phrases:
        if _substring_boundary_hit(phrase, text):
            hits.append(phrase)
            continue
        rx = _fuzzy_regex(phrase)
        if rx is not None and _regex_boundary_hit(rx, text):
            hits.append(phrase)
    return hits


def match_patterns(text: str, hits: set[str] | None = None) -> tuple[list[str], int]:
    patterns: list[str] = []
    score = 0
    for label, phrases, weight in [
        ("Urgency", URGENCY, 18),
        ("Reward bait", REWARD, 16),
        ("Authority impersonation", AUTHORITY, 14),
        ("Financial request", FINANCIAL, 20),
        ("Crypto scam", CRYPTO, 20),
        ("Tech support scam", TECH_SUPPORT, 16),
        ("Romance scam", ROMANCE, 14),
        ("Job fraud", JOB_FRAUD, 14),
        ("Invoice fraud", INVOICE, 16),
        ("Impersonation", IMPERSONATION, 12),
        ("Confirmation seeking", CONFIRMATION_SEEKING, 14),
        ("Delivery scam", DELIVERY_SCAM, 16),
        ("Credential harvesting", CODE_HARVEST, 18),
        ("Loan fraud", LOAN_FRAUD, 16),
        ("Government/legal fraud", GOVERNMENT_SCAM, 16),
        ("Sextortion/blackmail", SEXTORTION, 18),
        ("Billing/utility scam", BILLING_SCAM, 14),
        ("Family emergency", FAMILY_EMERGENCY, 16),
        ("Local-language scam", URDU_SCAM, 16),
    ]:
        if hits is None:
            hits = compute_phrase_hits(text)
        cat_hits = [ph for ph in phrases if ph in hits]
        if cat_hits:
            patterns.append(f"{label}: {', '.join(cat_hits[:5])}")
            score += weight
    return patterns, min(score, 100)


def extract_highlights(text: str, hits: set[str] | None = None) -> list[str]:
    if hits is None:
        hits = compute_phrase_hits(text)
    out: list[str] = []
    for phrase in _HIGHLIGHT_PHRASES:
        if phrase in hits and phrase not in out:
            out.append(phrase)
    return out[:15]


def confidence_band(score: float) -> dict[str, float]:
    """Return confidence band values.

    Note: These bands are heuristic and not calibrated probability intervals.
    Calibration experiments are required for production use.
    """
    confidence = min(0.98, max(0.5, score + 0.15))
    return {
        "low": max(0.0, score - 0.15),
        "mid": score,
        "high": min(1.0, score + 0.15),
        "confidence": confidence,
    }


def unique_list(items: list[str]) -> list[str]:
    return list(dict.fromkeys(item for item in items if item))


def default_manipulation_map() -> ManipulationVector:
    return ManipulationVector(
        fear=0,
        urgency=0,
        authority=0,
        greed=0,
        trust=0,
        confusion=0,
        pressure_points=[],
        summary="No strong manipulation signals detected.",
    )


def default_impact_forecast() -> ImpactForecast:
    return ImpactForecast(
        primary_target="Unknown",
        likely_damage="Low-confidence scenario",
        loss_window="Unknown",
        intervention_message="Pause and verify before taking further action.",
        safe_alternative="Use the official site or a trusted contact path.",
        escalation_path=[],
    )


def _count_phrase_hits(text: str, phrases: list[str], hits: set[str] | None = None) -> int:
    if hits is None:
        return sum(1 for p in phrases if _single_phrase_hit(p, text))
    # Indexed phrases resolve by direct hits membership (same semantics as
    # _phrase_hit without the per-call index lookup); others fall back to
    # substring/fuzzy search.
    count = 0
    for phrase in phrases:
        if phrase in _INDEXED_PHRASES:
            if phrase in hits:
                count += 1
        elif _single_phrase_hit(phrase, text):
            count += 1
    return count


def build_manipulation_map(
    normalized: str,
    patterns: list[str],
    findings: list[UrlFinding],
    behavior_signals: dict[str, object],
    highlights: list[str],
    phrase_hits: set[str] | None = None,
) -> ManipulationVector:
    pressure_points: list[dict[str, str]] = []

    urgency_hits = _count_phrase_hits(normalized, URGENCY, phrase_hits)
    authority_hits = _count_phrase_hits(normalized, AUTHORITY, phrase_hits)
    reward_hits = _count_phrase_hits(normalized, REWARD, phrase_hits)
    _financial_hits = _count_phrase_hits(normalized, FINANCIAL, phrase_hits)
    tech_support_hits = _count_phrase_hits(normalized, TECH_SUPPORT, phrase_hits)
    romance_hits = _count_phrase_hits(normalized, ROMANCE, phrase_hits)
    confirmation_hits = _count_phrase_hits(normalized, CONFIRMATION_SEEKING, phrase_hits)
    impersonation_hits = _count_phrase_hits(normalized, IMPERSONATION, phrase_hits)
    code_harvest_hits = _count_phrase_hits(normalized, CODE_HARVEST, phrase_hits)
    sextortion_hits = _count_phrase_hits(normalized, SEXTORTION, phrase_hits)
    loan_hits = _count_phrase_hits(normalized, LOAN_FRAUD, phrase_hits)
    govt_hits = _count_phrase_hits(normalized, GOVERNMENT_SCAM, phrase_hits)
    delivery_hits = _count_phrase_hits(normalized, DELIVERY_SCAM, phrase_hits)
    urdu_hits = _count_phrase_hits(normalized, URDU_SCAM, phrase_hits)

    fear_triggers = ["account suspended", "security alert", "locked", "fraud alert",
                     "account compromised", "unauthorized access", "will be closed",
                     "permanent ban", "legal action", "police report"] \
        + SEXTORTION[:6] + GOVERNMENT_SCAM[:5]
    fear_hits = _count_phrase_hits(normalized, fear_triggers, phrase_hits)

    scores: dict[str, int] = {
        "fear": min(100, 12 + fear_hits * 15 + (10 if tech_support_hits > 0 else 0)
                    + sextortion_hits * 10 + govt_hits * 6 + delivery_hits * 4),
        "urgency": min(100, 18 + urgency_hits * 8 + (12 if confirmation_hits > 0 else 0)),
        "authority": min(100, 16 + authority_hits * 10 + impersonation_hits * 8),
        "greed": min(100, 18 + reward_hits * 12 + loan_hits * 10 + urdu_hits * 4),
        "trust": min(100, 10 + (14 if any(f.phishing_similarity == "High" for f in findings) else 0) + (8 if int(behavior_signals.get("password_fields", 0) or 0) > 0 else 0) + confirmation_hits * 6 + code_harvest_hits * 8 + govt_hits * 4),
        "confusion": min(100, 8 + int(behavior_signals.get("hidden_inputs", 0) or 0) * 2 + tech_support_hits * 8),
    }

    signal_map = [
        ("fear", fear_triggers, "Uses fear of loss or consequences to force immediate compliance."),
        ("urgency", URGENCY[:10], "Creates artificial time pressure to prevent rational thinking."),
        ("authority", AUTHORITY[:10], "Borrows credibility from trusted institutions or roles."),
        ("greed", REWARD[:8], "Exploits desire for easy money or unearned rewards."),
        ("trust", ["secure", "verify", "login", "confirm", "validate"], "Imitates trusted workflows to lower guard."),
        ("confusion", ["update", "support", "limited time", "technical", "remote"], "Creates cognitive overload to bypass critical thinking."),
    ]

    for label, phrases, meaning in signal_map:
        for phrase in phrases:
            if _phrase_hit(phrase, normalized, phrase_hits):
                hit_count = _count_phrase_hits(normalized, [phrase], phrase_hits)
                intensity = "repeated" if hit_count > 1 else "single"
                pressure_points.append({
                    "label": label.title(),
                    "trigger": phrase,
                    "meaning": f"{meaning} ({intensity} signal detected)",
                })
                break

    if any(f.phishing_similarity == "High" for f in findings):
        brand = next((f for f in findings if f.phishing_similarity == "High"), None)
        brand_name = next((note.split("detected: ")[-1] for note in (brand.notes if brand else []) if "Brand impersonation" in note), "known brand")
        pressure_points.append({
            "label": "Trust",
            "trigger": f"brand impersonation ({brand_name})",
            "meaning": f"The content spoofs {brand_name} to exploit established trust.",
        })
        scores["trust"] += 14

    if int(behavior_signals.get("popup_count", 0) or 0) > 0:
        pressure_points.append({
            "label": "Urgency",
            "trigger": "conversion popup",
            "meaning": "Overlay UI is being used to force a fast, emotionally driven choice.",
        })
        scores["urgency"] += 10

    if int(behavior_signals.get("password_fields", 0) or 0) > 0:
        pressure_points.append({
            "label": "Trust",
            "trigger": "credential capture surface",
            "meaning": "The attacker is creating a moment of false trust to harvest credentials.",
        })
        scores["trust"] += 8

    if romance_hits > 0:
        pressure_points.append({
            "label": "Trust",
            "trigger": "emotional bonding language",
            "meaning": "The attacker is building emotional rapport to create dependency before requesting money.",
        })
        scores["trust"] += 12

    if tech_support_hits > 0:
        pressure_points.append({
            "label": "Fear",
            "trigger": "technical threat claim",
            "meaning": "Fabricated technical problems are used to create panic and prompt remote access.",
        })
        scores["fear"] += 15

    if code_harvest_hits > 0:
        pressure_points.append({
            "label": "Trust",
            "trigger": "otp/kyc/cvv harvesting language",
            "meaning": "The message asks for one-time codes or identity documents that a legitimate service determines without prompting the user.",
        })
        scores["trust"] += 8

    if sextortion_hits > 0:
        pressure_points.append({
            "label": "Fear",
            "trigger": "recorded-footage blackmail threat",
            "meaning": "A fabricated surveillance claim is used to terrorise the victim into paying for silence.",
        })
        scores["fear"] += 12

    if not pressure_points and highlights:
        for hit in highlights[:3]:
            pressure_points.append({
                "label": "Signal",
                "trigger": hit,
                "meaning": "Suspicious language pattern detected during heuristic analysis.",
            })

    for key, _val in list(scores.items()):
        scores[key] = min(100, _val)

    dominant = max(scores, key=scores.get)
    secondary = sorted(scores.items(), key=lambda x: x[1], reverse=True)[1][0] if len(scores) > 1 else dominant
    summary = (
        f"Primary manipulation mode: {dominant} (score: {scores[dominant]}). "
        f"Secondary pressure: {secondary} (score: {scores[secondary]}). "
        f"The content combines {dominant}-based and {secondary}-based psychological tactics "
        f"to steer the victim toward a high-risk action."
    )

    return ManipulationVector(
        fear=scores["fear"],
        urgency=scores["urgency"],
        authority=scores["authority"],
        greed=scores["greed"],
        trust=scores["trust"],
        confusion=scores["confusion"],
        pressure_points=pressure_points[:8],
        summary=summary,
    )


def _has_airdrop_lure(normalized: str) -> bool:
    return any(t in normalized for t in ["airdrop", "free tokens", "claim tokens", "token giveaway", "free crypto"])


def build_threat_casefile(
    normalized: str,
    patterns: list[str],
    findings: list[UrlFinding],
    behavior_signals: dict[str, object],
    reasons: list[str],
    highlights: list[str],
    phrase_hits: set[str] | None = None,
) -> ThreatCasefile:
    has_crypto = any("crypto" in p.lower() or "Crypto scam" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in ["wallet", "bitcoin", "eth", "seed phrase", "airdrop", "metamask", "defi", "token"])
    has_reward = any("reward" in p.lower() or "Reward bait" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in ["you won", "free money", "lottery", "claim your prize", "congratulations", "selected winner"])
    has_authority = any("authority" in p.lower() or "Authority impersonation" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in AUTHORITY[:12])
    has_financial = any("financial" in p.lower() or "Financial request" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in FINANCIAL[:12])
    has_login = any("Credential harvesting keyword" in note for f in findings for note in f.notes)
    brand_spoof = any(f.phishing_similarity == "High" for f in findings)
    _popup_count = int(behavior_signals.get("popup_count", 0) or 0)
    hidden_inputs = int(behavior_signals.get("hidden_inputs", 0) or 0)
    password_fields = int(behavior_signals.get("password_fields", 0) or 0)
    otp_fields = int(behavior_signals.get("otp_fields", 0) or 0)
    email_fields = int(behavior_signals.get("email_fields", 0) or 0)
    form_count = int(behavior_signals.get("form_count", 0) or 0)

    has_tech_support = any("Tech support" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in TECH_SUPPORT[:8])
    has_romance = any("Romance" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in ROMANCE[:8])
    has_job_fraud = any("Job fraud" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in JOB_FRAUD[:8])
    has_invoice = any("Invoice" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in INVOICE[:8])
    has_confirmation = any("Confirmation seeking" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in CONFIRMATION_SEEKING[:6])
    has_delivery = any("Delivery scam" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in DELIVERY_SCAM[:10])
    has_code_harvest = any("Credential harvesting" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in CODE_HARVEST[:10])
    has_loan = any("Loan fraud" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in LOAN_FRAUD[:10])
    has_govt = any("Government/legal" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in GOVERNMENT_SCAM[:10])
    has_sextortion = any("Sextortion" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in SEXTORTION[:8])
    has_billing = any("Billing/utility" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in BILLING_SCAM[:8])
    has_family = any("Family emergency" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in FAMILY_EMERGENCY[:8])
    has_urdu = any("Local-language" in p for p in patterns) or any(_phrase_hit(t, normalized, phrase_hits) for t in URDU_SCAM[:14])

    has_financial_request = any(_phrase_hit(t, normalized, phrase_hits) for t in ["send payment", "wire transfer", "gift card", "bitcoin payment", "crypto payment"])
    has_remote_access = any(_phrase_hit(t, normalized, phrase_hits) for t in ["teamviewer", "anydesk", "remote access", "screen share", "remote desktop"])
    has_stranded_story = any(_phrase_hit(t, normalized, phrase_hits) for t in ["stranded", "stuck abroad", "hospital", "medical emergency", "lost wallet", "travel money"])
    has_investment = any(_phrase_hit(t, normalized, phrase_hits) for t in ["investment", "guaranteed returns", "trading", "passive income", "financial freedom"])
    has_inheritance = any(_phrase_hit(t, normalized, phrase_hits) for t in ["inheritance", "beneficiary", "unclaimed funds", "next of kin", "estate"])
    _has_subscription_scam = any(_phrase_hit(t, normalized, phrase_hits) for t in ["subscription expired", "license expired", "activation key", "your computer is infected"])

    archetype_score: dict[str, int] = {}

    if has_crypto:
        if _has_airdrop_lure(normalized):
            archetype_score["Airdrop蜜罐陷阱"] = 95
            archetype_score["Wallet Drain Operation"] = 90
        else:
            archetype_score["Wallet Drain Operation"] = 95

    if has_romance and has_financial_request:
        archetype_score["Romance-to-Robbery Pipeline"] = 92
    elif has_romance:
        archetype_score["Romance Fraud"] = 85

    if has_tech_support:
        if has_remote_access:
            archetype_score["Remote Access Trojon Setup"] = 94
        else:
            archetype_score["Tech Support Scam"] = 88

    if has_reward and has_financial:
        archetype_score["Prize-to-Payment Funnel"] = 90

    if has_authority and has_financial:
        archetype_score["Pressure Authority Fraud"] = 88

    if has_invoice:
        archetype_score["Invoice Fraud / BEC"] = 87

    if has_job_fraud:
        archetype_score["Employment Fraud"] = 85

    if has_inheritance:
        archetype_score["Advance-Fee Inheritance Scam"] = 86

    if has_investment:
        archetype_score["Investment / Pump-and-Dump Scam"] = 84

    if has_login or brand_spoof or password_fields > 0:
        archetype_score["Credential Harvest Campaign"] = 82

    if has_confirmation and (email_fields > 0 or otp_fields > 0):
        archetype_score["Account Takeover Pretext"] = 83

    if has_stranded_story:
        archetype_score["Emergency Impersonation Scam"] = 87

    if form_count > 0 and hidden_inputs > 5:
        archetype_score["Multi-Stage Data Harvest"] = 80

    if has_sextortion:
        archetype_score["Sextortion / Blackmail"] = 93

    if has_code_harvest:
        archetype_score["OTP/KYC Harvest Operation"] = 90

    if has_delivery:
        archetype_score["Delivery Intercept Scam"] = 86

    if has_loan:
        archetype_score["Advance-Fee Loan Scam"] = 85

    if has_govt:
        archetype_score["Government Authority Fraud"] = 88

    if has_billing:
        archetype_score["Fake Billing Scam"] = 82

    if has_family:
        archetype_score["Family Emergency Impersonation"] = 87

    if has_urdu:
        archetype_score["Local-Language Scam"] = 84

    if not archetype_score:
        archetype_score["Adaptive Social Engineering"] = 50

    best_archetype = max(archetype_score, key=archetype_score.get)

    archetype_details = _get_archetype_details(best_archetype, normalized, behavior_signals, findings)
    attack_stage = _determine_attack_stage(behavior_signals, findings, normalized)

    signature_tokens = unique_list(
        highlights[:4]
        + [reason.lower() for reason in reasons[:4]]
        + [f.phishing_similarity.lower() for f in findings if f.phishing_similarity != "Low"]
        + [note.lower() for f in findings for note in f.notes[:2]]
        + [best_archetype.lower().replace("/", " or ")]
    )

    mutation_risk = _compute_mutation_risk(patterns, findings, behavior_signals, has_crypto, best_archetype)
    immediate_actions = _build_immediate_actions(best_archetype, behavior_signals, findings, has_crypto)

    narrative = _build_dynamic_narrative(best_archetype, archetype_details, normalized, findings, behavior_signals)

    return ThreatCasefile(
        archetype=best_archetype,
        victim_persona=archetype_details["victim_persona"],
        operator_tactic=archetype_details["operator_tactic"],
        attack_stage=attack_stage,
        next_move_prediction=archetype_details["next_move_prediction"],
        possible_outcome=archetype_details["possible_outcome"],
        narrative=narrative,
        immediate_actions=immediate_actions,
        campaign_signature=signature_tokens[:6],
        mutation_risk=mutation_risk,
    )


# Static archetype narratives, built once at import (previously rebuilt
# on every scan). Entries are never mutated by callers; the accessor
# below returns a shallow copy of the selected entry.
_ARCHETYPE_DETAILS = {
    "Wallet Drain Operation": {
        "victim_persona": "Crypto holder or DeFi participant",
        "operator_tactic": "Seed-phrase extraction or malicious token-approval signature under urgency",
        "next_move_prediction": "The flow will request wallet connection, seed phrase input, or token approval signing — leading to automated asset drain.",
        "possible_outcome": "Complete wallet compromise with irreversible loss of tokens, NFTs, and connected protocol assets.",
    },
    "Airdrop蜜罐陷阱": {
        "victim_persona": "Crypto user attracted by free token promises",
        "operator_tactic": "Lure with free token claim, then request wallet connect or signature that approves malicious contract",
        "next_move_prediction": "A wallet-connect prompt followed by a transaction signature request that silently approves token spending.",
        "possible_outcome": "Draining of all approved token allowances and potential wallet compromise.",
    },
    "Romance-to-Robbery Pipeline": {
        "victim_persona": "Emotionally vulnerable individual seeking connection",
        "operator_tactic": "Build emotional intimacy over days/weeks, then introduce a fabricated emergency requiring money transfer",
        "next_move_prediction": "A story of being stranded, hospitalized, or in legal trouble — followed by a request for wire transfer, gift cards, or crypto.",
        "possible_outcome": "Escalating financial extraction over weeks, potentially totaling thousands of dollars.",
    },
    "Romance Fraud": {
        "victim_persona": "Emotionally vulnerable individual seeking connection",
        "operator_tactic": "Build emotional intimacy and trust through consistent communication and affection",
        "next_move_prediction": "The attacker will eventually introduce a financial request disguised as a personal emergency.",
        "possible_outcome": "Emotional manipulation leading to financial exploitation.",
    },
    "Remote Access Trojon Setup": {
        "victim_persona": "Non-technical user concerned about computer security",
        "operator_tactic": "Claim the computer is infected and offer to fix it via remote access tools",
        "next_move_prediction": "The attacker will request installation of TeamViewer/AnyDesk, then plant malware or steal credentials.",
        "possible_outcome": "Full system compromise, credential theft, and potential identity theft.",
    },
    "Tech Support Scam": {
        "victim_persona": "Non-technical user or elderly person concerned about computer issues",
        "operator_tactic": "Fabricate a technical problem (virus, infected system) and offer paid repair or remote access",
        "next_move_prediction": "A request to install remote access software, share screen, or provide payment for unnecessary services.",
        "possible_outcome": "Financial loss for fake services and potential system compromise.",
    },
    "Prize-to-Payment Funnel": {
        "victim_persona": "Impulse-driven user reacting to a reward hook",
        "operator_tactic": "Bait with winnings or prize claim, then introduce fees, taxes, or transfer charges",
        "next_move_prediction": "After the click, the victim will be asked for processing fees, tax payments, or gift-card transfers.",
        "possible_outcome": "Initial advance-fee payment followed by repeated extraction attempts under escalating urgency.",
    },
    "Pressure Authority Fraud": {
        "victim_persona": "User conditioned to comply with institutional or official requests",
        "operator_tactic": "Borrow trust from a bank, government agency, or security team to create compliance pressure",
        "next_move_prediction": "Escalating demands including deadlines, account warnings, legal threats, or verification requirements.",
        "possible_outcome": "Credential theft, direct financial transfer, or identity exposure under institutional pressure.",
    },
    "Invoice Fraud / BEC": {
        "victim_persona": "Business employee or accounts payable handler",
        "operator_tactic": "Spoof a vendor or executive email to redirect payments to attacker-controlled accounts",
        "next_move_prediction": "An invoice with updated banking details or urgent payment request to a new account.",
        "possible_outcome": "Wire transfer of significant funds to attacker-controlled accounts.",
    },
    "Employment Fraud": {
        "victim_persona": "Job seeker looking for remote or flexible work",
        "operator_tactic": "Offer a fake high-paying job, then request registration fees, equipment costs, or banking details",
        "next_move_prediction": "A request for upfront payment for 'training' or 'equipment', or collection of bank details for 'payroll'.",
        "possible_outcome": "Financial loss from fees and potential identity theft from collected personal information.",
    },
    "Advance-Fee Inheritance Scam": {
        "victim_persona": "Individual hoping for unexpected financial windfall",
        "operator_tactic": "Claim the victim is entitled to a large inheritance or unclaimed funds, then request processing fees",
        "next_move_prediction": "Escalating fees for legal documents, tax clearance, bank transfers, or customs charges.",
        "possible_outcome": "Repeated advance-fee payments with no actual inheritance ever delivered.",
    },
    "Investment / Pump-and-Dump Scam": {
        "victim_persona": "Individual seeking investment returns or passive income",
        "operator_tactic": "Promise guaranteed high returns with low risk, then request initial investment or trading access",
        "next_move_prediction": "A request to deposit funds into a trading platform, crypto wallet, or investment account controlled by the attacker.",
        "possible_outcome": "Loss of invested funds with no returns; potential identity theft from KYC documents.",
    },
    "Credential Harvest Campaign": {
        "victim_persona": "Account owner trying to resolve a fake security issue or login problem",
        "operator_tactic": "Spoof brand trust and steer the victim into a login capture surface with urgency",
        "next_move_prediction": "The next screen will request usernames, passwords, OTPs, or recovery details.",
        "possible_outcome": "Full account takeover followed by lateral fraud, data theft, or further impersonation.",
    },
    "Account Takeover Pretext": {
        "victim_persona": "User concerned about account security or verification",
        "operator_tactic": "Create a pretext requiring identity confirmation, then harvest credentials and OTPs",
        "next_move_prediction": "A verification form requesting email, password, phone number, and one-time code.",
        "possible_outcome": "Complete account compromise with access to personal data and linked financial accounts.",
    },
    "Emergency Impersonation Scam": {
        "victim_persona": "Concerned friend or family member of the supposed victim",
        "operator_tactic": "Pose as a friend or family member in distress (stranded, hospitalized, arrested) and request emergency funds",
        "next_move_prediction": "Escalating urgency with requests for wire transfer, gift cards, or crypto to resolve the emergency.",
        "possible_outcome": "Financial loss from emergency transfers and potential for repeated extraction under different pretexts.",
    },
    "Multi-Stage Data Harvest": {
        "victim_persona": "User attempting to complete a legitimate-looking form or process",
        "operator_tactic": "Use a multi-step form with hidden fields to harvest comprehensive personal data beyond what the user expects",
        "next_move_prediction": "Additional form steps requesting increasingly sensitive information (SSN, bank details, ID numbers).",
        "possible_outcome": "Comprehensive identity data theft enabling account takeover, loan fraud, or identity impersonation.",
    },
    "Sextortion / Blackmail": {
        "victim_persona": "Someone frightened by a fabricated recording/leak claim",
        "operator_tactic": "Claim private footage was captured via webcam, then demand payment for silence",
        "next_move_prediction": "Escalating threats with deadlines and payment demands via crypto or gift cards.",
        "possible_outcome": "Repeated extortion payments; no footage ever existed in the typical case.",
    },
    "OTP/KYC Harvest Operation": {
        "victim_persona": "Bank or wallet user pressured to complete a fake compliance check",
        "operator_tactic": "Ask the victim to share OTPs, CVV, PIN, or CNIC/KYC documents under an account-blocked pretext",
        "next_move_prediction": "The codes will be replayed immediately to log into the real account or drain funds.",
        "possible_outcome": "Account takeover and unauthorised transfers within minutes.",
    },
    "Delivery Intercept Scam": {
        "victim_persona": "Online shopper expecting a parcel or redelivery",
        "operator_tactic": "Fake held/failed-delivery notices demanding a small customs/postage/redelivery fee",
        "next_move_prediction": "A payment page will harvest card details, often followed by repeat 'release fee' demands.",
        "possible_outcome": "Card compromise and small-test-charge fraud escalating to larger theft.",
    },
    "Advance-Fee Loan Scam": {
        "victim_persona": "Person seeking quick credit with limited documentation",
        "operator_tactic": "Approve a loan instantly, then demand disbursement/processing fees before release",
        "next_move_prediction": "Serial fee demands (tax, insurance, activation) with no loan ever disbursed.",
        "possible_outcome": "Loss of every fee paid plus identity documents usable for further fraud.",
    },
    "Government Authority Fraud": {
        "victim_persona": "Citizen frightened by legal/police/tax threats or hoping for a grant",
        "operator_tactic": "Invent warrants, seizures, SIM blocks or grant approvals to force urgent compliance or fees",
        "next_move_prediction": "Demands for payment, documents, or codes under threat of arrest or benefit loss.",
        "possible_outcome": "Financial loss or identity-document compromise under authority pressure.",
    },
    "Fake Billing Scam": {
        "victim_persona": "Account holder warned of failed subscription or overdue utility bill",
        "operator_tactic": "Fabricate payment failures and disconnection threats steering to a fake payment page",
        "next_move_prediction": "Card capture on a spoofed billing page, then recurring fraudulent charges.",
        "possible_outcome": "Payment-card compromise and identity exposure.",
    },
    "Family Emergency Impersonation": {
        "victim_persona": "Parent or relative of the person supposedly in trouble",
        "operator_tactic": "Impersonate a son/daughter/relative in trouble and request urgent money for hospital, bail or travel",
        "next_move_prediction": "Increasing urgency and secrecy demands while the 'relative' keeps the victim on the line.",
        "possible_outcome": "Emergency transfer of funds to attacker-controlled accounts.",
    },
    "Local-Language Scam": {
        "victim_persona": "Urdu/Roman-Urdu-speaking user targeted in their own language",
        "operator_tactic": "Run a familiar scam script (blocked account, prize, OTP, easypaisa transfer) in local language",
        "next_move_prediction": "A request for codes, identity documents, or a mobile-wallet transfer will follow.",
        "possible_outcome": "Account takeover or direct mobile-wallet loss.",
    },
    "Adaptive Social Engineering": {
        "victim_persona": "General-purpose target with exploitable trust or fear",
        "operator_tactic": "Blend emotional triggers with ambiguous trust signals to probe for any exploitable vulnerability",
        "next_move_prediction": "The attacker will test multiple vectors — financial, credential, or identity — based on what the victim responds to.",
        "possible_outcome": "Escalation into follow-up phishing, targeted fraud, or multi-stage social engineering.",
    },
}


def _get_archetype_details(archetype: str, normalized: str, behavior_signals: dict, findings: list[UrlFinding]) -> dict[str, str]:
    entry = _ARCHETYPE_DETAILS.get(archetype, _ARCHETYPE_DETAILS["Adaptive Social Engineering"])
    return dict(entry)


def _determine_attack_stage(behavior_signals: dict, findings: list[UrlFinding], normalized: str) -> str:
    password_fields = int(behavior_signals.get("password_fields", 0) or 0)
    hidden_inputs = int(behavior_signals.get("hidden_inputs", 0) or 0)
    otp_fields = int(behavior_signals.get("otp_fields", 0) or 0)
    popup_count = int(behavior_signals.get("popup_count", 0) or 0)
    has_meta_refresh = bool(behavior_signals.get("meta_refresh"))

    if password_fields > 0 and otp_fields > 0:
        return "Active credential and OTP capture in progress"
    if password_fields > 0 or hidden_inputs > 5:
        return "Credential capture surface active"
    if otp_fields > 0:
        return "One-time code interception stage"
    if popup_count > 0 or has_meta_refresh:
        return "Conversion environment with forced redirect"
    if findings:
        has_suspicious = any(f.reputation in ("Suspicious", "Known scam domain") for f in findings)
        return "Lure distribution with suspicious domain" if has_suspicious else "Traffic acquisition stage"
    if any(t in normalized for t in ["send payment", "wire transfer", "gift card"]):
        return "Active financial extraction"
    return "Initial social contact / lure delivery"


def _compute_mutation_risk(patterns: list, findings: list[UrlFinding], behavior_signals: dict, has_crypto: bool, archetype: str) -> int:
    popup_count = int(behavior_signals.get("popup_count", 0) or 0)
    hidden_inputs = int(behavior_signals.get("hidden_inputs", 0) or 0)
    risk = 20
    if len(patterns) >= 3:
        risk += 18
    if any(f.phishing_similarity == "High" for f in findings):
        risk += 20
    if popup_count > 0:
        risk += 15
    if hidden_inputs > 5:
        risk += 15
    if has_crypto:
        risk += 12
    if any(f.reputation == "Known scam domain" for f in findings):
        risk += 10
    high_mutation_archetypes = [
        "Adaptive Social Engineering", "Multi-Stage Data Harvest",
        "Romance-to-Robbery Pipeline", "Employment Fraud",
    ]
    if archetype in high_mutation_archetypes:
        risk += 10
    return min(100, risk)


def _build_immediate_actions(archetype: str, behavior_signals: dict, findings: list[UrlFinding], has_crypto: bool) -> list[str]:
    password_fields = int(behavior_signals.get("password_fields", 0) or 0)
    has_login = any("Credential harvesting keyword" in note for f in findings for note in f.notes)
    brand_spoof = any(f.phishing_similarity == "High" for f in findings)

    actions = ["Do not click any further links or submit any credentials."]

    if archetype in ("Credential Harvest Campaign", "Account Takeover Pretext", "Multi-Stage Data Harvest", "OTP/KYC Harvest Operation", "Delivery Intercept Scam", "Fake Billing Scam"):
        actions.append("Do not enter any login credentials, OTPs, or recovery information.")
        actions.append("Navigate directly to the official website to check your account status.")
    elif archetype in ("Wallet Drain Operation", "Airdrop蜜罐陷阱"):
        actions.append("Do not connect your wallet or sign any transactions.")
        actions.append("Revoke any existing token approvals if you already connected.")
    elif archetype in ("Romance-to-Robbery Pipeline", "Romance Fraud"):
        actions.append("Stop all financial communication with this person.")
        actions.append("Verify their identity through independent channels before any transfer.")
    elif archetype in ("Tech Support Scam", "Remote Access Trojon Setup"):
        actions.append("Disconnect from any remote session immediately.")
        actions.append("Run a full antivirus scan and change any passwords shared during the session.")
    elif archetype in ("Prize-to-Payment Funnel", "Advance-Fee Inheritance Scam"):
        actions.append("Do not send any payment — legitimate prizes never require upfront fees.")
    elif archetype in ("Invoice Fraud / BEC"):
        actions.append("Verify the invoice with the sender through a known phone number, not the one in the email.")
        actions.append("Check if the banking details have changed from previous legitimate invoices.")
    elif archetype in ("Employment Fraud",):
        actions.append("Legitimate employers never charge fees for equipment or training.")
        actions.append("Research the company independently before sharing personal information.")
    elif archetype in ("Investment / Pump-and-Dump Scam",):
        actions.append("No investment guarantees returns — this is a fundamental red flag.")
        actions.append("Do not deposit funds or share KYC documents with unverified platforms.")
    else:
        actions.append("Verify the request using a trusted channel outside the message or page.")

    actions.append("Block or report the sender/domain to stop repeat exposure.")

    if password_fields > 0 or has_login or brand_spoof:
        actions.append("If you already entered credentials, rotate passwords and revoke active sessions immediately.")
    if has_crypto:
        actions.append("If a wallet was connected, revoke token approvals and move assets to a fresh wallet.")
    if findings:
        actions.append("Capture evidence and share this case summary with your security team.")

    return unique_list(actions)[:6]


def _build_dynamic_narrative(archetype: str, details: dict, normalized: str, findings: list[UrlFinding], behavior_signals: dict) -> str:
    brand_name = None
    for f in findings:
        if f.phishing_similarity == "High":
            for note in f.notes:
                if "Brand impersonation" in note:
                    brand_name = note.split("detected: ")[-1]
                    break

    context_elements = []
    if brand_name:
        context_elements.append(f"impersonating {brand_name}")
    if any(t in normalized for t in ["urgent", "immediately", "act now", "within 24 hours"]):
        context_elements.append("creating artificial urgency")
    if any(t in normalized for t in ["verify", "confirm", "validate"]):
        context_elements.append("seeking identity confirmation")
    if int(behavior_signals.get("password_fields", 0) or 0) > 0:
        context_elements.append("presenting a credential capture form")
    if int(behavior_signals.get("otp_fields", 0) or 0) > 0:
        context_elements.append("attempting one-time code interception")
    if int(behavior_signals.get("popup_count", 0) or 0) > 0:
        context_elements.append("using popup overlays for forced conversion")

    context_str = ", ".join(context_elements) if context_elements else "using social engineering tactics"
    persona = details["victim_persona"]
    tactic = details["operator_tactic"]

    narrative = (
        f"This is a {archetype.lower()} targeting {persona.lower()}. "
        f"The attacker is {context_str}. "
        f"The core tactic is: {tactic.lower()}. "
        f"Prediction: {details['next_move_prediction']} "
        f"Potential impact: {details['possible_outcome']}"
    )
    return narrative


def build_impact_forecast(
    casefile: ThreatCasefile,
    manipulation_map: ManipulationVector,
    behavior_signals: dict[str, object],
    findings: list[UrlFinding],
) -> ImpactForecast:
    primary_target = "Credentials"
    likely_damage = "Account takeover and follow-on fraud"
    loss_window = "Minutes after interaction"
    intervention_message = "Stop here. This flow is optimized to extract trust before you realize what is happening."
    safe_alternative = "Open the official website manually or contact the organization through a verified number."
    escalation_path = [
        "Initial lure or authority hook",
        "Trust-building step",
        "Sensitive action request",
        "Account abuse or payment extraction",
    ]

    archetype = casefile.archetype

    if archetype == "Wallet Drain Operation" or archetype == "Airdrop蜜罐陷阱":
        primary_target = "Wallet approvals and recovery secrets"
        likely_damage = "Token approvals, asset drain, and irreversible crypto loss"
        loss_window = "Seconds to minutes after wallet interaction"
        intervention_message = "Do not connect or sign. This pattern is consistent with wallet-drain setup behavior."
        safe_alternative = "Leave the page, verify the project from official channels, and inspect approvals in a trusted wallet dashboard."
        escalation_path = ["Airdrop or reward lure", "Wallet connect request", "Approval or signature trap", "Automated asset drain"]
    elif archetype == "Prize-to-Payment Funnel":
        primary_target = "Immediate payment or personal details"
        likely_damage = "Advance-fee loss followed by repeated extraction attempts"
        loss_window = "Within the same conversation or click path"
        intervention_message = "This reward flow is likely bait. Real prizes do not demand urgent fees or gift-card payments."
        safe_alternative = "Ignore the reward path and verify promotions only from official brand channels."
        escalation_path = ["Reward message", "Eligibility confirmation", "Fee or transfer request", "Repeated extraction attempt"]
    elif archetype == "Pressure Authority Fraud":
        primary_target = "Compliance under institutional stress"
        likely_damage = "Credential reset, direct transfer, or identity exposure"
        loss_window = "During the same urgent session"
        intervention_message = "This flow is using institutional pressure to bypass your judgment. Slow down and verify outside the message."
        safe_alternative = "Contact the institution directly using a number from their official website."
        escalation_path = ["Authority claim", "Urgency escalation", "Compliance demand", "Financial or credential extraction"]
    elif archetype == "Credential Harvest Campaign" or archetype == "Account Takeover Pretext":
        primary_target = "Login credentials, OTPs, and recovery details"
        likely_damage = "Full account compromise with lateral fraud potential"
        loss_window = "Immediately after credential submission"
        intervention_message = "Do not enter credentials. This is a credential harvesting surface designed to capture your login."
        safe_alternative = "Navigate directly to the official website and check your account status there."
        escalation_path = ["Spoofed login surface", "Credential capture", "OTP or recovery prompt", "Session takeover"]
    elif archetype == "Romance-to-Robbery Pipeline" or archetype == "Romance Fraud":
        primary_target = "Emotional trust leading to financial extraction"
        likely_damage = "Progressive financial loss over weeks or months"
        loss_window = "Over days to weeks of relationship building"
        intervention_message = "This person is building emotional trust to eventually request money. Verify their identity independently."
        safe_alternative = "Insist on a video call and verify their story through independent research."
        escalation_path = ["Emotional bonding", "Trust establishment", "Emergency story", "Money request"]
    elif archetype == "Tech Support Scam" or archetype == "Remote Access Trojon Setup":
        primary_target = "Remote system access and payment"
        likely_damage = "Full system compromise, data theft, and financial loss"
        loss_window = "During the remote session"
        intervention_message = "Legitimate tech companies do not cold-call about viruses or request remote access. Disconnect immediately."
        safe_alternative = "Contact the company through their official support page if you have concerns."
        escalation_path = ["Scare claim", "Remote access request", "System compromise", "Data theft or payment demand"]
    elif archetype == "Invoice Fraud / BEC":
        primary_target = "Wire transfers to attacker-controlled accounts"
        likely_damage = "Significant financial loss from redirected payments"
        loss_window = "At the point of payment processing"
        intervention_message = "Verify this invoice with the sender through a known phone number. Check if banking details have changed."
        safe_alternative = "Call the vendor at their registered number to confirm the invoice and payment details."
        escalation_path = ["Spoofed invoice", "Updated banking details", "Urgent payment request", "Wire transfer to attacker"]
    elif archetype == "Employment Fraud":
        primary_target = "Upfront fees and personal identity information"
        likely_damage = "Financial loss from fees and potential identity theft"
        loss_window = "During the application or onboarding process"
        intervention_message = "Legitimate employers never charge fees for equipment, training, or background checks."
        safe_alternative = "Research the company independently and verify the job offer through their official careers page."
        escalation_path = ["Job offer", "Fee or equipment request", "Personal data collection", "Identity theft or fee loss"]
    elif archetype == "Advance-Fee Inheritance Scam":
        primary_target = "Processing fees and personal banking details"
        likely_damage = "Repeated advance-fee payments with no actual inheritance"
        loss_window = "Over days to weeks of escalating fee requests"
        intervention_message = "No legitimate inheritance requires upfront fees. This is a classic advance-fee scam pattern."
        safe_alternative = "Consult a licensed attorney in the claimed jurisdiction to verify the inheritance."
        escalation_path = ["Inheritance claim", "Fee notification", "Escalating charges", "Persistent extraction"]
    elif archetype == "Investment / Pump-and-Dump Scam":
        primary_target = "Investment capital and KYC documents"
        likely_damage = "Complete loss of invested funds and potential identity theft"
        loss_window = "At the point of initial deposit"
        intervention_message = "Guaranteed returns do not exist in legitimate investing. This is a scam pattern."
        safe_alternative = "Consult a licensed financial advisor and verify the platform through regulatory databases."
        escalation_path = ["Investment pitch", "Initial deposit", "Fake returns shown", "Larger deposit request"]
    elif archetype == "Emergency Impersonation Scam":
        primary_target = "Emergency funds via wire, gift cards, or crypto"
        likely_damage = "Immediate financial loss with potential for repeated extraction"
        loss_window = "During the emergency conversation"
        intervention_message = "Verify this person's identity through a separate channel before sending any money."
        safe_alternative = "Call the person directly or contact someone who can verify their situation."
        escalation_path = ["Emergency claim", "Urgency escalation", "Fund transfer request", "Repeated extraction"]
    elif archetype == "Multi-Stage Data Harvest":
        primary_target = "Comprehensive personal identity data"
        likely_damage = "Full identity compromise enabling account takeover and fraud"
        loss_window = "Across multiple form submissions"
        intervention_message = "This form is collecting more data than necessary for the stated purpose. Stop and verify."
        safe_alternative = "Verify the legitimacy of the form through the organization's official channels."
        escalation_path = ["Initial form", "Progressive data requests", "Sensitive ID collection", "Identity theft"]
    elif int(behavior_signals.get("password_fields", 0) or 0) > 0:
        primary_target = "Credentials and sessions"
        likely_damage = "Password capture, OTP harvesting, and session hijack"
        loss_window = "Immediately after form submission"
        escalation_path = ["Spoofed login surface", "Credential capture", "OTP or recovery prompt", "Session takeover"]

    if any(f.reputation == "Known scam domain" for f in findings):
        intervention_message = "This destination has direct scam indicators in threat intelligence databases. Do not proceed under any circumstances."

    return ImpactForecast(
        primary_target=primary_target,
        likely_damage=likely_damage,
        loss_window=loss_window,
        intervention_message=intervention_message,
        safe_alternative=safe_alternative,
        escalation_path=escalation_path,
    )


@lru_cache(maxsize=1024)
def _inspect_domain_cached(url: str) -> UrlFinding:
    """Structural URL inspection.

    Checks (no network here, no fabricated WHOIS data — ``domain_age_days``
    starts as ``None``/Unknown and is filled with the real registration age
    during background RDAP enrichment in threat_intel):
    IP-literal host, ``@`` userinfo deception, punycode labels, excessive
    subdomain depth, suspicious TLD, URL shorteners, credential-harvest
    keywords in the host, and brand impersonation / typosquats (including
    edit-distance-1 token squats). Legitimate ``www.<brand>.com`` domains
    are NOT flagged.
    """
    notes: list[str] = []
    reputation = "Unknown"
    phishing_similarity = "Low"
    domain_age_days = None  # unknown: no WHOIS/RDAP lookup is performed

    candidate = url if "://" in url else f"http://{url}"
    try:
        parsed = urlparse(candidate)
    except Exception:
        parsed = urlparse(f"http://{url}")
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        host = candidate.lower()

    if "@" in (parsed.netloc or ""):
        notes.append("Userinfo (@) present in URL authority — possible deception")
    if parsed.password:
        notes.append("Password embedded in URL")

    try:
        ipaddress.ip_address(host)
        notes.append("IP literal host instead of a domain name")
    except ValueError:
        # Encoded IPv4 forms (2130706433, 0x7f000001, 127.1) that
        # ipaddress rejects but resolvers interpret as IP literals.
        if _NUMERIC_HOST_RE.fullmatch(host):
            try:
                socket.inet_aton(host)
                notes.append("IP literal host instead of a domain name")
            except (OSError, ValueError):
                pass

    labels = [lbl for lbl in host.split(".") if lbl]
    if any(lbl.startswith("xn--") for lbl in labels):
        notes.append("Punycode (xn--) label — possible homograph attack")
    if len(labels) > 4:
        notes.append("Excessive subdomain depth")

    # Registrable label: account for multi-part public suffixes
    # (paypal.co.uk, example.com.au, shop.co.in) where the brand sits
    # three labels from the end. Treating "uk"/"au"/"in" as the TLD
    # would misread a brand's own official regional domain as
    # impersonation.
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_PART_SUFFIXES:
        reg_idx = len(labels) - 3
    elif len(labels) >= 2:
        reg_idx = len(labels) - 2
    else:
        reg_idx = 0
    registrable = labels[reg_idx] if labels else host
    rest_suffix = ".".join(labels[reg_idx + 1:]) if len(labels) > reg_idx + 1 else ""
    tld_suffix = f".{labels[-1]}" if labels else ""

    if tld_suffix in SUSPICIOUS_TLDS:
        notes.append("Suspicious TLD detected")
    is_shortener = any(
        host == shortener or host.endswith("." + shortener) for shortener in SHORTENERS
    )
    if is_shortener:
        notes.append("Shortened URL")
    if any(kw in host for kw in ("login", "verify", "secure")):
        notes.append("Credential harvesting keyword")

    legit_suffixes = {".com", ".net", ".org", ".io", ".co", ".edu", ".gov", ".info"}
    tokens = re.split(r"[-_]", registrable)
    labels_folded = [_fold_domain_label(lbl) for lbl in labels]
    folded_registrable = labels_folded[reg_idx] if labels_folded else registrable
    folded_tokens = re.split(r"[-_]", folded_registrable)
    leet_tokens = [_leet_fold_token(tok) for tok in folded_tokens]
    compare_tokens = set(tokens) | set(folded_tokens) | set(leet_tokens)
    for brand in BRANDS:
        is_legit_own_domain = registrable == brand and (
            f".{rest_suffix}" in legit_suffixes or rest_suffix in _MULTI_PART_SUFFIXES
        )
        if is_legit_own_domain:
            continue
        if registrable == brand:
            phishing_similarity = "High"
            notes.append(f"Brand impersonation detected: {brand}")
            break
        if brand in tokens:
            phishing_similarity = "High"
            notes.append(f"Brand impersonation detected: {brand}")
            break
        if brand in labels[:reg_idx]:
            phishing_similarity = "High"
            notes.append(f"Brand impersonation detected: {brand}")
            break
        if (
            folded_registrable == brand
            or brand in folded_tokens
            or brand in leet_tokens
            or brand in labels_folded[:reg_idx]
        ):
            phishing_similarity = "High"
            notes.append(f"Brand impersonation detected: {brand}")
            break
        if any(
            len(tok) >= 5
            and (
                _levenshtein_at_most_one_cached(tok, brand)
                or _is_adjacent_transposition_cached(tok, brand)
                or (
                    len(tok) >= 9
                    and len(brand) >= 9
                    and tok[0] == brand[0]
                    and abs(len(tok) - len(brand)) <= 2
                    and _levenshtein(tok, brand) <= 2
                )
            )
            for tok in compare_tokens
        ):
            phishing_similarity = "High"
            notes.append(f"Possible typosquat of brand: {brand}")
            break

    # Concatenated brand + lure affix in the registrable label
    # (securepaypal.xyz, paypalsecure.xyz, easypaisafast.xyz). Only
    # distinctive-length brands, and only when stripping known lure
    # affixes from the ends leaves exactly the brand.
    if phishing_similarity != "High":
        squashed = re.sub(r"[^a-z0-9]", "", folded_registrable)
        for brand in BRANDS:
            if len(brand) < 5 or squashed == brand:
                continue
            remainder = squashed
            changed = True
            while changed:
                changed = False
                for affix in _BRAND_EMBED_AFFIXES:
                    if remainder.startswith(affix) and len(remainder) > len(affix):
                        remainder = remainder[len(affix):]
                        changed = True
                        break
                    if remainder.endswith(affix) and len(remainder) > len(affix):
                        remainder = remainder[: -len(affix)]
                        changed = True
                        break
            if remainder == brand:
                phishing_similarity = "High"
                notes.append(f"Brand name embedded with lure modifier: {brand}")
                break

    # Path/query lures: phishing kits often hide the brand and the action
    # in the path when the host itself looks clean.
    decoded_path = _decode_url_component(parsed.path or "")
    decoded_query = _decode_url_component(parsed.query or "")
    path_text = normalize_text(f"{decoded_path}?{decoded_query}")
    if any(phrase in path_text for phrase in _PATH_LURE_PHRASES):
        notes.append("Credential-harvest lure in URL path")
    path_tokens = set(re.findall(r"[a-z0-9]+", path_text))
    path_brand = next(
        (b for b in BRANDS if b in path_tokens and registrable != b), None
    )
    if path_brand and path_tokens & _CREDENTIAL_PATH_TOKENS:
        phishing_similarity = "High"
        notes.append(f"Brand name in URL path with credential lure: {path_brand}")

    fragment_text = normalize_text(_decode_url_component(parsed.fragment or ""))
    if fragment_text:
        frag_tokens = set(re.findall(r"[a-z0-9]+", fragment_text))
        if any(phrase in fragment_text for phrase in _PATH_LURE_PHRASES) or (
            "." in fragment_text
            and "/" in fragment_text
            and frag_tokens & _CREDENTIAL_PATH_TOKENS
        ):
            notes.append("Brand/credential lure hidden in URL fragment")

    exe_match = _EXECUTABLE_PATH_RE.search(normalize_text(decoded_path))
    if exe_match and (
        exe_match.group(1) in {"apk", "ipa"}
        or tld_suffix in SUSPICIOUS_TLDS
        or is_shortener
        or any(
            word in path_text
            for word in ("download", "install", "update", "patch", "setup")
        )
    ):
        notes.append("Executable or app-package download in URL path")

    is_official_brand_host = registrable in BRANDS and (
        f".{rest_suffix}" in legit_suffixes or rest_suffix in _MULTI_PART_SUFFIXES
    )
    if decoded_query and not is_official_brand_host:
        query_keys = {
            re.sub(r"[^a-z0-9]", "", key.lower())
            for key, _value in parse_qsl(decoded_query, keep_blank_values=True)
        }
        if query_keys & _CREDENTIAL_QUERY_KEYS:
            notes.append("Credential-like query parameter in URL")

    core_labels = labels_folded[:-1] if len(labels_folded) > 1 else labels_folded
    if core_labels and core_labels[0] == "www" and len(core_labels) > 1:
        core_labels = core_labels[1:]
    core = re.sub(r"[^a-z0-9]", "", "".join(core_labels))
    if core:
        digit_count = sum(c.isdigit() for c in core)
        vowel_count = sum(c in "aeiou" for c in core)
        if (
            len(core) >= 12
            and digit_count >= 3
            and digit_count / len(core) >= 0.2
            and vowel_count / len(core) <= 0.2
        ) or (
            len(core) >= 18
            and digit_count >= 2
            and vowel_count / len(core) <= 0.1
        ):
            notes.append("Random-looking domain label")

    registered_domain = ".".join(labels[reg_idx:]) if labels else host
    if host in KNOWN_BAD_DOMAINS or registered_domain in KNOWN_BAD_DOMAINS:
        reputation = "Known scam domain"
        notes.append("Listed in local scam database")
    elif notes:
        reputation = "Suspicious"

    return UrlFinding(
        url=url,
        reputation=reputation,
        domain_age_days=domain_age_days,
        phishing_similarity=phishing_similarity,
        notes=notes,
    )


def inspect_domain(url: str) -> UrlFinding:
    # Cached template + deep copy: enrichment mutates findings in place.
    return _inspect_domain_cached(url).model_copy(deep=True)


def score_urls(findings: list[UrlFinding]) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    seen_urls: set[str] = set()
    for finding in findings:
        if finding.url in seen_urls:
            continue  # identical artifacts must not multiply the score
        seen_urls.add(finding.url)
        if finding.reputation == "Known scam domain":
            score += 35
            reasons.append("Known scam domain detected")
        elif finding.reputation == "Suspicious":
            score += 20
            reasons.append("Suspicious domain detected")
        if finding.phishing_similarity == "High":
            score += 20
            reasons.append("Phishing domain similarity")
        if any("Shortened" in note for note in finding.notes):
            score += 10
            reasons.append("Shortened URL obscures destination")
    return min(score, 100), reasons


def build_reasons(patterns: list[str], url_reasons: list[str]) -> list[str]:
    reasons: list[str] = []
    label_map = {
        "Urgency": "Urgent language detected",
        "Reward": "Reward bait language",
        "Authority": "Authority impersonation cues",
        "Financial": "Financial request detected",
        "Crypto": "Crypto scam indicators",
        "Tech support": "Tech support scam pattern detected",
        "Romance": "Romance manipulation pattern detected",
        "Job fraud": "Employment fraud indicators detected",
        "Invoice": "Invoice fraud pattern detected",
        "Impersonation": "Identity impersonation detected",
        "Confirmation": "Account confirmation pretext detected",
        "Delivery scam": "Delivery/package scam pattern detected",
        "Credential harvesting": "OTP/KYC/credential harvesting language detected",
        "Loan fraud": "Loan/credit fraud indicators detected",
        "Government/legal fraud": "Government/legal authority fraud pattern detected",
        "Sextortion": "Sextortion/blackmail pattern detected",
        "Billing/utility": "Fake billing/utility scam pattern detected",
        "Family emergency": "Family emergency impersonation pattern detected",
        "Local-language": "Local-language scam pattern detected",
    }
    for pattern in patterns:
        for prefix, reason in label_map.items():
            if pattern.startswith(prefix):
                reasons.append(reason)
                break
    reasons.extend(url_reasons)
    return list(dict.fromkeys(reasons))


def compute_risk_score(ai_score: float, pattern_score: int, url_score: int) -> int:
    weighted = ai_score * 100 * 0.4 + pattern_score * 0.2 + url_score * 0.4
    return max(0, min(100, round(weighted)))


def compute_behavior_bonus(normalized: str, behavior_signals: dict[str, object], findings: list[UrlFinding]) -> tuple[int, list[str]]:
    bonus = 0
    reasons: list[str] = []

    password_fields = int(behavior_signals.get("password_fields", 0) or 0)
    email_fields = int(behavior_signals.get("email_fields", 0) or 0)
    otp_fields = int(behavior_signals.get("otp_fields", 0) or 0)
    hidden_inputs = int(behavior_signals.get("hidden_inputs", 0) or 0)
    form_count = int(behavior_signals.get("form_count", 0) or 0)
    popup_count = int(behavior_signals.get("popup_count", 0) or 0)

    has_bank_urgency = any(term in normalized for term in ["your bank", "account suspended", "security team", "verify immediately"])
    has_credential_language = any(term in normalized for term in ["password", "login", "verify", "security code", "one-time code"]) or bool(_OTP_RE.search(normalized))
    brand_spoof = any(f.phishing_similarity == "High" for f in findings)

    if password_fields > 0:
        bonus += 16
        reasons.append("Credential password field detected")
    if email_fields > 0:
        bonus += 8
        reasons.append("Login identity field detected")
    if otp_fields > 0 or "one-time code" in normalized or _OTP_RE.search(normalized):
        bonus += 18
        reasons.append("One-time code capture pattern detected")
    if hidden_inputs >= 3:
        bonus += 10
        reasons.append("Hidden form fields suggest staged credential collection")
    if form_count > 0 and has_credential_language:
        bonus += 10
        reasons.append("Sensitive verification form detected")
    if popup_count > 0:
        bonus += 6
        reasons.append("Overlay or conversion surface detected")
    if has_bank_urgency and (password_fields > 0 or otp_fields > 0):
        bonus += 20
        reasons.append("Bank impersonation is paired with credential capture")
    if has_bank_urgency and hidden_inputs >= 3:
        bonus += 10
        reasons.append("Urgent account warning paired with hidden workflow fields")
    if brand_spoof and has_credential_language:
        bonus += 12
        reasons.append("Brand-style trust cues are steering toward credential handoff")

    return min(55, bonus), list(dict.fromkeys(reasons))


def risk_level(score: int) -> str:
    if score >= 75:
        return "High"
    if score >= 45:
        return "Medium"
    return "Low"


def effective_risk_level(score: int, probability: int) -> str:
    base = risk_level(score)
    probability_level = risk_level(probability)
    priority = {"Low": 1, "Medium": 2, "High": 3}
    return probability_level if priority[probability_level] > priority[base] else base


def score_text_ai(text: str, hits: set[str] | None = None) -> dict[str, float]:
    _hits = hits if hits is not None else compute_phrase_hits(text)
    score = 0.02

    # Evidence-count scaling for every block: one coincidental phrase
    # ("you won" in a raffle note, "your bank" in advice) is weak evidence,
    # while several distinct phrases from the same family are strong. The
    # caps keep the previous maxima roughly intact for multi-hit texts.
    # Counts use C-speed frozenset intersections (identical results: the
    # lexicon lists have no intra-list duplicates).
    _hits_set = _hits if isinstance(_hits, (set, frozenset)) else set(_hits)

    def _block(phrases: frozenset, base: float, per_hit: float, cap: float) -> float:
        n = len(phrases & _hits_set)
        return min(cap, base + per_hit * n) if n else 0.0

    score += _block(_URGENCY_REWARD_SET, 0.10, 0.10, 0.50)
    score += _block(_FINANCIAL_SET, 0.09, 0.08, 0.35)
    score += _block(_CRYPTO_SET, 0.09, 0.08, 0.35)
    score += _block(_AUTHORITY_SET, 0.08, 0.07, 0.30)
    score += _block(_TECH_SUPPORT_SET, 0.08, 0.07, 0.30)
    score += _block(_ROMANCE_SET, 0.07, 0.06, 0.25)
    # Hit-count scaled contributions: several distinct phrases from one
    # category are much stronger evidence than a single mention, which keeps
    # single-phrase benign texts (loan ads, bill reminders) Low while real
    # multi-phrase scams of the new types reach Medium/High.
    def _scaled(phrases: frozenset, per_hit: float, cap: float) -> float:
        n = len(phrases & _hits_set)
        return min(cap, per_hit * n) if n else 0.0

    score += _scaled(_DELIVERY_SCAM_SET, 0.15, 0.40)
    score += _scaled(_CODE_HARVEST_SET, 0.15, 0.50)
    score += _scaled(_LOAN_FRAUD_SET, 0.18, 0.45)
    score += _scaled(_GOVERNMENT_SCAM_SET, 0.15, 0.45)
    score += _scaled(_SEXTORTION_SET, 0.18, 0.50)
    score += _scaled(_BILLING_SCAM_SET, 0.12, 0.36)
    score += _scaled(_FAMILY_EMERGENCY_SET, 0.15, 0.45)
    score += _scaled(_URDU_SCAM_SET, 0.18, 0.54)
    score += _scaled(_JOB_FRAUD_SET, 0.15, 0.45)
    score += _scaled(_INVOICE_SET, 0.15, 0.45)
    score += _scaled(_CONFIRMATION_SEEKING_SET, 0.15, 0.45)
    score = min(score, 0.95)

    # Build unnormalized categories, then normalize so they sum to 1.0
    categories = {
        "safe": 1.0 - score,
        "spam": score * 0.25,
        "phishing": score * 0.6,
        "financial_scam": score * 0.45,
        "crypto_scam": score * 0.4,
    }
    # Ensure safe is never negative
    categories["safe"] = max(0.0, categories["safe"])
    # Normalize so all categories sum to ~1.0
    total = sum(categories.values())
    normalized = {k: v / total for k, v in categories.items()}
    return normalized


def redact_response(response: AnalyzeResponse) -> AnalyzeResponse:
    """Redact the input text from a response for privacy-safe storage."""
    redacted = response.model_copy()
    redacted.input = "[redacted]"
    return redacted


def build_scan_response(response: AnalyzeResponse, url: str) -> ScanResponse:
    """Build a ScanResponse from an AnalyzeResponse."""
    return ScanResponse(
        id=response.id,
        url=url,
        scam_probability=response.scam_probability,
        risk_score=response.risk_score,
        risk_level=response.risk_level,
        reasons=response.reasons,
        url_findings=response.url_findings,
        threat_intel_status=response.threat_intel_status,
        scan_status=response.scan_status,
        ai_provider=response.ai_provider,
        ai_model=response.ai_model,
        highlights=response.highlights,
        confidence=response.confidence,
        behavior_signals=response.behavior_signals,
        threat_casefile=response.threat_casefile,
        manipulation_map=response.manipulation_map,
        impact_forecast=response.impact_forecast,
        created_at=response.created_at,
    )


def apply_intel_update(
    response: AnalyzeResponse,
    url_findings: list[UrlFinding],
    intel_score: int,
    intel_reasons: list[str],
    intel_status: dict[str, str],
) -> AnalyzeResponse:
    """Apply threat intelligence results to an existing response."""

    normalized = normalize_text(response.input)
    _hits = compute_phrase_hits(normalized)
    patterns, pattern_score = match_patterns(normalized, _hits)
    url_score, url_reasons = score_urls(url_findings)
    _behavior_score = int(response.behavior_signals.get("behavior_score", 0) or 0) if response.behavior_signals else 0
    _behavior_bonus, _bonus_reasons = compute_behavior_bonus(
        normalized, response.behavior_signals or {}, url_findings
    )
    risk_score_value = min(100, compute_risk_score(
        1 - response.categories["safe"],
        pattern_score,
        min(100, url_score + intel_score + _behavior_score),
    ) + _behavior_bonus)
    reasons = build_reasons(patterns, url_reasons + intel_reasons + _bonus_reasons)
    scan_status = "complete"
    response.risk_score = risk_score_value
    response.scam_probability = round(max((1 - response.categories["safe"]) * 100, risk_score_value * 0.9))
    response.risk_level = effective_risk_level(risk_score_value, response.scam_probability)
    response.reasons = reasons
    response.url_findings = url_findings
    response.threat_intel_status = intel_status
    response.scan_status = scan_status
    response.threat_casefile = build_threat_casefile(normalized, patterns, url_findings, response.behavior_signals, reasons, response.highlights, phrase_hits=_hits)
    response.manipulation_map = build_manipulation_map(normalized, patterns, url_findings, response.behavior_signals, response.highlights, phrase_hits=_hits)
    response.impact_forecast = build_impact_forecast(response.threat_casefile, response.manipulation_map, response.behavior_signals, url_findings)
    response.created_at = datetime.now(UTC).isoformat()
    return response


def base_threat_status(urls: list[str]) -> dict[str, str]:
    from config import VIRUSTOTAL_API_KEY
    if not urls:
        return {
            "urlhaus": "not_applicable",
            "virustotal": "not_applicable",
        }
    return {
        "urlhaus": "pending",
        "virustotal": "pending" if VIRUSTOTAL_API_KEY else "no_key",
    }


def merge_status(current: str | None, incoming: str) -> str:
    priority = {
        "hit": 6,
        "rate_limited": 5,
        "error": 4,
        "cached": 3,
        "ok": 2,
        "pending": 1,
        "no_key": 0,
        "not_applicable": 0,
    }
    if current is None:
        return incoming
    return incoming if priority.get(incoming, 0) > priority.get(current, 0) else current
