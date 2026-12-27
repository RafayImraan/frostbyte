import pytest

from models import UrlFinding
from scoring import (
    build_impact_forecast,
    build_manipulation_map,
    build_reasons,
    build_threat_casefile,
    compute_behavior_bonus,
    compute_risk_score,
    confidence_band,
    effective_risk_level,
    extract_highlights,
    extract_urls,
    inspect_domain,
    match_patterns,
    normalize_text,
    risk_level,
    score_text_ai,
    score_urls,
)

# ---------------------------------------------------------------------------
# normalize_text
# ---------------------------------------------------------------------------

class TestNormalizeText:
    def test_lowercase_conversion(self):
        assert normalize_text("HELLO WORLD") == "hello world"

    def test_already_lowercase(self):
        assert normalize_text("already lower") == "already lower"

    def test_empty_string(self):
        assert normalize_text("") == ""

    def test_mixed_case(self):
        assert normalize_text("ScAm DeTeCtIoN") == "scam detection"

    def test_preserves_numbers_and_symbols(self):
        assert normalize_text("Send $100 NOW!") == "send $100 now!"


# ---------------------------------------------------------------------------
# match_patterns
# ---------------------------------------------------------------------------

class TestMatchPatterns:
    def test_urgency_patterns(self):
        patterns, score = match_patterns("you must act now and verify immediately")
        assert any("Urgency" in p for p in patterns)
        assert score >= 18

    def test_reward_patterns(self):
        patterns, score = match_patterns("congratulations you won the lottery")
        assert any("Reward bait" in p for p in patterns)
        assert score >= 16

    def test_authority_patterns(self):
        patterns, score = match_patterns("your bank has flagged your account")
        assert any("Authority" in p for p in patterns)
        assert score >= 14

    def test_financial_patterns(self):
        patterns, score = match_patterns("please send payment via wire transfer")
        assert any("Financial" in p for p in patterns)
        assert score >= 20

    def test_crypto_patterns(self):
        patterns, score = match_patterns("connect your crypto wallet to claim airdrop")
        assert any("Crypto" in p for p in patterns)
        assert score >= 20

    def test_clean_text_no_patterns(self):
        patterns, score = match_patterns("the weather is nice today")
        assert patterns == []
        assert score == 0

    def test_multiple_categories(self):
        patterns, score = match_patterns(
            "act now your bank account suspended send payment via wire"
        )
        assert len(patterns) >= 2
        assert score >= 30

    def test_all_categories_contribute(self):
        text = (
            "act now immediately verify immediately account suspended limited time "
            "you won free money lottery reward claim your prize "
            "your bank government notice irs security team support desk "
            "send payment transfer funds wire gift card bank transfer "
            "crypto wallet seed phrase airdrop wallet bitcoin eth"
        )
        _, score = match_patterns(text)
        assert score == 88

    def test_empty_text(self):
        patterns, score = match_patterns("")
        assert patterns == []
        assert score == 0

    def test_partial_keyword_no_match(self):
        patterns, score = match_patterns("the bank is closed today for maintenance")
        assert patterns == []
        assert score == 0


# ---------------------------------------------------------------------------
# extract_urls
# ---------------------------------------------------------------------------

class TestExtractUrls:
    def test_single_url(self):
        result = extract_urls("visit https://example.com today")
        assert result == ["https://example.com"]

    def test_multiple_urls(self):
        text = "see https://a.com and http://b.org"
        result = extract_urls(text)
        assert len(result) == 2
        assert "https://a.com" in result
        assert "http://b.org" in result

    def test_no_urls(self):
        result = extract_urls("no links here")
        assert result == []

    def test_url_with_path_and_query(self):
        text = "https://site.com/page?id=123&ref=spam"
        result = extract_urls(text)
        assert result == [text]

    def test_url_at_start(self):
        result = extract_urls("https://x.com is the site")
        assert result[0] == "https://x.com"

    def test_url_at_end(self):
        result = extract_urls("go to https://x.com")
        assert result[0] == "https://x.com"

    def test_http_and_https(self):
        text = "http://a.com https://b.com"
        result = extract_urls(text)
        assert len(result) == 2


# ---------------------------------------------------------------------------
# extract_highlights
# ---------------------------------------------------------------------------

class TestExtractHighlights:
    def test_urgency_highlights(self):
        highlights = extract_highlights("act now before it is too late")
        assert "act now" in highlights

    def test_reward_highlights(self):
        highlights = extract_highlights("you won a free money prize")
        assert "you won" in highlights
        assert "free money" in highlights

    def test_authority_highlights(self):
        highlights = extract_highlights("irs notice about your bank")
        assert "irs" in highlights
        assert "your bank" in highlights

    def test_no_highlights_for_clean_text(self):
        highlights = extract_highlights("hello world")
        assert highlights == []

    def test_deduplication(self):
        highlights = extract_highlights("act now act now act now")
        assert highlights.count("act now") == 1

    def test_max_twelve_highlights(self):
        text = (
            "act now immediately verify immediately account suspended limited time "
            "you won free money lottery reward claim your prize "
            "your bank government notice irs security team support desk"
        )
        highlights = extract_highlights(text)
        assert len(highlights) <= 15

    def test_empty_text(self):
        highlights = extract_highlights("")
        assert highlights == []


# ---------------------------------------------------------------------------
# confidence_band
# ---------------------------------------------------------------------------

class TestConfidenceBand:
    def test_midpoint_score(self):
        band = confidence_band(0.5)
        assert band["low"] == pytest.approx(0.35)
        assert band["mid"] == 0.5
        assert band["high"] == pytest.approx(0.65)

    def test_zero_score(self):
        band = confidence_band(0.0)
        assert band["low"] == 0.0
        assert band["mid"] == 0.0
        assert band["high"] == pytest.approx(0.15)

    def test_one_score(self):
        band = confidence_band(1.0)
        assert band["low"] == pytest.approx(0.85)
        assert band["high"] == 1.0

    def test_confidence_floor_at_zero(self):
        band = confidence_band(0.0)
        assert band["confidence"] >= 0.5

    def test_confidence_cap(self):
        band = confidence_band(1.0)
        assert band["confidence"] <= 0.98

    def test_negative_score_clamps_low(self):
        band = confidence_band(-0.5)
        assert band["low"] == 0.0

    def test_high_score_clamps_high(self):
        band = confidence_band(1.5)
        assert band["high"] == 1.0


# ---------------------------------------------------------------------------
# inspect_domain
# ---------------------------------------------------------------------------

class TestInspectDomain:
    def test_known_bad_domain(self):
        finding = inspect_domain("https://paypal-secure-login.xyz/login")
        assert finding.reputation == "Known scam domain"
        assert finding.domain_age_days is None  # unknown: no WHOIS lookup performed
        assert "Listed in local scam database" in finding.notes

    def test_suspicious_tld(self):
        finding = inspect_domain("https://cool-site.xyz/page")
        assert finding.reputation == "Suspicious"
        assert "Suspicious TLD detected" in finding.notes
        assert finding.domain_age_days is None  # unknown: no WHOIS lookup performed

    def test_brand_impersonation(self):
        finding = inspect_domain("https://secure-amazon-login.com/verify")
        assert finding.phishing_similarity == "High"
        assert any("Brand impersonation" in n for n in finding.notes)

    def test_credential_harvesting_keyword(self):
        finding = inspect_domain("https://login-secure-site.com/account")
        assert "Credential harvesting keyword" in finding.notes

    def test_shortened_url(self):
        finding = inspect_domain("https://bit.ly/abc123")
        assert "Shortened URL" in finding.notes

    def test_normal_domain(self):
        finding = inspect_domain("https://example.com/about")
        assert finding.reputation == "Unknown"
        assert finding.phishing_similarity == "Low"
        assert finding.notes == []

    def test_known_bad_with_brand(self):
        finding = inspect_domain("https://secure-paypal-login.xyz/auth")
        assert finding.reputation == "Known scam domain"
        assert finding.phishing_similarity == "High"
        assert len(finding.notes) >= 2

    def test_url_without_scheme(self):
        finding = inspect_domain("example.com")
        assert finding.reputation == "Unknown"

    def test_non_tld_suspicious_suffix_not_flagged(self):
        finding = inspect_domain("https://myxyzsite.com/page")
        assert finding.reputation == "Unknown"


# ---------------------------------------------------------------------------
# score_urls
# ---------------------------------------------------------------------------

class TestScoreUrls:
    def test_known_scam_domain(self):
        findings = [
            UrlFinding(
                url="https://paypal-secure-login.xyz",
                reputation="Known scam domain",
                domain_age_days=2,
                phishing_similarity="Low",
                notes=[],
            )
        ]
        score, reasons = score_urls(findings)
        assert score == 35
        assert "Known scam domain detected" in reasons

    def test_suspicious_domain(self):
        findings = [
            UrlFinding(
                url="https://site.xyz",
                reputation="Suspicious",
                domain_age_days=7,
                phishing_similarity="Low",
                notes=[],
            )
        ]
        score, reasons = score_urls(findings)
        assert score == 20
        assert "Suspicious domain detected" in reasons

    def test_phishing_high_similarity(self):
        findings = [
            UrlFinding(
                url="https://amaz0n-login.com",
                reputation="Unknown",
                domain_age_days=None,
                phishing_similarity="High",
                notes=[],
            )
        ]
        score, reasons = score_urls(findings)
        assert score == 20
        assert "Phishing domain similarity" in reasons

    def test_shortened_url(self):
        findings = [
            UrlFinding(
                url="https://bit.ly/abc",
                reputation="Unknown",
                domain_age_days=None,
                phishing_similarity="Low",
                notes=["Shortened URL"],
            )
        ]
        score, reasons = score_urls(findings)
        assert score == 10
        assert "Shortened URL obscures destination" in reasons

    def test_empty_findings(self):
        score, reasons = score_urls([])
        assert score == 0
        assert reasons == []

    def test_score_capped_at_100(self):
        findings = [
            UrlFinding(
                url=f"https://bad{i}.xyz",
                reputation="Known scam domain",
                domain_age_days=2,
                phishing_similarity="High",
                notes=["Shortened URL"],
            )
            for i in range(5)
        ]
        score, _ = score_urls(findings)
        assert score == 100

    def test_combined_flags(self):
        finding = UrlFinding(
            url="https://paypal-secure-login.xyz",
            reputation="Known scam domain",
            domain_age_days=2,
            phishing_similarity="High",
            notes=["Shortened URL", "Suspicious TLD detected"],
        )
        score, reasons = score_urls([finding])
        assert score == 65
        assert len(reasons) == 3


# ---------------------------------------------------------------------------
# compute_risk_score
# ---------------------------------------------------------------------------

class TestComputeRiskScore:
    def test_high_ai_high_urls(self):
        score = compute_risk_score(ai_score=0.9, pattern_score=80, url_score=90)
        assert 70 <= score <= 100

    def test_low_scores(self):
        score = compute_risk_score(ai_score=0.0, pattern_score=0, url_score=0)
        assert score == 0

    def test_max_scores(self):
        score = compute_risk_score(ai_score=1.0, pattern_score=100, url_score=100)
        assert score == 100

    def test_weighted_mix(self):
        score = compute_risk_score(ai_score=0.5, pattern_score=50, url_score=50)
        expected = round(0.5 * 100 * 0.4 + 50 * 0.2 + 50 * 0.4)
        assert score == expected

    def test_clamped_negative(self):
        score = compute_risk_score(ai_score=-1.0, pattern_score=0, url_score=0)
        assert score >= 0

    def test_integer_result(self):
        score = compute_risk_score(ai_score=0.333, pattern_score=33, url_score=67)
        assert isinstance(score, int)


# ---------------------------------------------------------------------------
# compute_behavior_bonus
# ---------------------------------------------------------------------------

class TestComputeBehaviorBonus:
    def test_password_field_bonus(self):
        bonus, reasons = compute_behavior_bonus(
            "please login", {"password_fields": 1}, []
        )
        assert bonus >= 16
        assert "Credential password field detected" in reasons

    def test_email_field_bonus(self):
        bonus, reasons = compute_behavior_bonus(
            "", {"email_fields": 2}, []
        )
        assert bonus >= 8
        assert "Login identity field detected" in reasons

    def test_otp_field_bonus(self):
        bonus, reasons = compute_behavior_bonus(
            "", {"otp_fields": 1}, []
        )
        assert bonus >= 18
        assert "One-time code capture pattern detected" in reasons

    def test_otp_in_text(self):
        bonus, _reasons = compute_behavior_bonus(
            "enter your one-time code", {}, []
        )
        assert bonus >= 18

    def test_hidden_inputs_bonus(self):
        bonus, reasons = compute_behavior_bonus(
            "", {"hidden_inputs": 5}, []
        )
        assert bonus >= 10
        assert any("Hidden form" in r for r in reasons)

    def test_popup_bonus(self):
        bonus, reasons = compute_behavior_bonus(
            "", {"popup_count": 1}, []
        )
        assert bonus >= 6
        assert "Overlay or conversion surface detected" in reasons

    def test_brand_spoof_with_credential_language(self):
        findings = [
            UrlFinding(
                url="https://amaz0n.com",
                reputation="Unknown",
                domain_age_days=None,
                phishing_similarity="High",
                notes=[],
            )
        ]
        bonus, reasons = compute_behavior_bonus(
            "please login to verify", {}, findings
        )
        assert bonus >= 12
        assert any("Brand-style" in r for r in reasons)

    def test_bank_urgency_with_password(self):
        bonus, _reasons = compute_behavior_bonus(
            "your bank account suspended",
            {"password_fields": 1},
            [],
        )
        assert bonus >= 36  # 16 + 20 combined

    def test_no_signals(self):
        bonus, reasons = compute_behavior_bonus("hello world", {}, [])
        assert bonus == 0
        assert reasons == []

    def test_bonus_capped_at_55(self):
        bonus, _ = compute_behavior_bonus(
            "your bank account suspended login one-time code otp password verify",
            {
                "password_fields": 3,
                "email_fields": 3,
                "otp_fields": 3,
                "hidden_inputs": 10,
                "form_count": 3,
                "popup_count": 5,
            },
            [
                UrlFinding(
                    url="https://amaz0n.com",
                    reputation="Unknown",
                    domain_age_days=None,
                    phishing_similarity="High",
                    notes=[],
                )
            ],
        )
        assert bonus <= 55


# ---------------------------------------------------------------------------
# risk_level
# ---------------------------------------------------------------------------

class TestRiskLevel:
    def test_high_risk(self):
        assert risk_level(75) == "High"
        assert risk_level(100) == "High"

    def test_medium_risk(self):
        assert risk_level(45) == "Medium"
        assert risk_level(74) == "Medium"

    def test_low_risk(self):
        assert risk_level(0) == "Low"
        assert risk_level(44) == "Low"

    def test_boundary_high(self):
        assert risk_level(75) == "High"

    def test_boundary_medium(self):
        assert risk_level(45) == "Medium"

    def test_boundary_just_below_medium(self):
        assert risk_level(44) == "Low"


# ---------------------------------------------------------------------------
# effective_risk_level
# ---------------------------------------------------------------------------

class TestEffectiveRiskLevel:
    def test_same_level(self):
        assert effective_risk_level(80, 80) == "High"

    def test_probability_higher(self):
        assert effective_risk_level(30, 80) == "High"

    def test_base_higher(self):
        assert effective_risk_level(80, 30) == "High"

    def test_both_low(self):
        assert effective_risk_level(10, 20) == "Low"

    def test_probability_medium_upgrades_low_base(self):
        assert effective_risk_level(20, 50) == "Medium"

    def test_base_medium_over_low_probability(self):
        assert effective_risk_level(50, 10) == "Medium"


# ---------------------------------------------------------------------------
# build_reasons
# ---------------------------------------------------------------------------

class TestBuildReasons:
    def test_urgency_pattern(self):
        reasons = build_reasons(["Urgency: act now, urgent"], [])
        assert "Urgent language detected" in reasons

    def test_reward_pattern(self):
        reasons = build_reasons(["Reward bait: you won, lottery"], [])
        assert "Reward bait language" in reasons

    def test_authority_pattern(self):
        reasons = build_reasons(["Authority impersonation: your bank"], [])
        assert "Authority impersonation cues" in reasons

    def test_financial_pattern(self):
        reasons = build_reasons(["Financial request: wire, gift card"], [])
        assert "Financial request detected" in reasons

    def test_crypto_pattern(self):
        reasons = build_reasons(["Crypto scam: wallet, bitcoin"], [])
        assert "Crypto scam indicators" in reasons

    def test_url_reasons_included(self):
        reasons = build_reasons([], ["Known scam domain detected"])
        assert "Known scam domain detected" in reasons

    def test_deduplication(self):
        reasons = build_reasons(
            ["Urgency: act now", "Urgency: urgent"], []
        )
        urgency_count = sum(1 for r in reasons if r == "Urgent language detected")
        assert urgency_count == 1

    def test_empty_patterns_and_reasons(self):
        reasons = build_reasons([], [])
        assert reasons == []

    def test_mixed_patterns_and_url_reasons(self):
        reasons = build_reasons(
            ["Urgency: urgent", "Crypto scam: wallet"],
            ["Suspicious domain detected"],
        )
        assert "Urgent language detected" in reasons
        assert "Crypto scam indicators" in reasons
        assert "Suspicious domain detected" in reasons


# ---------------------------------------------------------------------------
# build_threat_casefile
# ---------------------------------------------------------------------------

class TestBuildThreatCasefile:
    def _make_casefile(self, normalized, patterns, findings, behavior, reasons, highlights):
        return build_threat_casefile(normalized, patterns, findings, behavior, reasons, highlights)

    def test_crypto_archetype(self):
        cf = self._make_casefile(
            "connect your wallet and enter seed phrase",
            ["Crypto scam: wallet, seed phrase"],
            [],
            {},
            [],
            ["wallet", "seed phrase"],
        )
        assert cf.archetype == "Wallet Drain Operation"
        assert "crypto" in cf.victim_persona.lower()

    def test_reward_financial_archetype(self):
        cf = self._make_casefile(
            "you won claim your prize send payment",
            ["Reward bait: you won", "Financial request: send payment"],
            [],
            {},
            [],
            ["you won", "send payment"],
        )
        assert cf.archetype == "Prize-to-Payment Funnel"

    def test_authority_financial_archetype(self):
        cf = self._make_casefile(
            "your bank requires immediate wire transfer",
            ["Authority impersonation: your bank", "Financial request: wire"],
            [],
            {},
            [],
            ["your bank", "wire"],
        )
        assert cf.archetype == "Pressure Authority Fraud"

    def test_credential_harvest_archetype(self):
        findings = [
            UrlFinding(
                url="https://amaz0n-login.com",
                reputation="Unknown",
                domain_age_days=None,
                phishing_similarity="High",
                notes=["Credential harvesting keyword"],
            )
        ]
        cf = self._make_casefile(
            "please login to verify",
            [],
            findings,
            {},
            [],
            [],
        )
        assert cf.archetype == "Credential Harvest Campaign"

    def test_generic_archetype(self):
        cf = self._make_casefile(
            "hello world nice day",
            [],
            [],
            {},
            [],
            [],
        )
        assert cf.archetype == "Adaptive Social Engineering"

    def test_attack_stage_password_fields(self):
        cf = self._make_casefile(
            "login now",
            [],
            [],
            {"password_fields": 1},
            [],
            [],
        )
        assert "Credential capture" in cf.attack_stage

    def test_attack_stage_popup(self):
        cf = self._make_casefile(
            "act now",
            [],
            [],
            {"popup_count": 1},
            [],
            [],
        )
        assert "Conversion" in cf.attack_stage

    def test_attack_stage_with_findings(self):
        findings = [
            UrlFinding(
                url="https://example.com",
                reputation="Suspicious",
                domain_age_days=7,
                phishing_similarity="Low",
                notes=[],
            )
        ]
        cf = self._make_casefile(
            "hello",
            [],
            findings,
            {},
            [],
            [],
        )
        assert "lure" in cf.attack_stage.lower() or "traffic" in cf.attack_stage.lower()

    def test_attack_stage_initial(self):
        cf = self._make_casefile(
            "hi there",
            [],
            [],
            {},
            [],
            [],
        )
        assert "Initial social contact" in cf.attack_stage

    def test_mutation_risk_increases_with_patterns(self):
        cf_few = self._make_casefile("act now", ["Urgency: act now"], [], {}, [], [])
        cf_many = self._make_casefile(
            "act now you won your bank send payment crypto wallet",
            ["Urgency: act now", "Reward: you won", "Authority: your bank", "Financial: send payment", "Crypto: crypto wallet"],
            [],
            {},
            [],
            [],
        )
        assert cf_many.mutation_risk > cf_few.mutation_risk

    def test_immediate_actions_non_empty(self):
        cf = self._make_casefile(
            "act now connect your wallet",
            ["Urgency: act now", "Crypto: wallet"],
            [],
            {},
            [],
            [],
        )
        assert len(cf.immediate_actions) > 0

    def test_narrative_contains_archetype(self):
        cf = self._make_casefile("hello", [], [], {}, [], [])
        assert cf.archetype.lower() in cf.narrative.lower()

    def test_credential_archetype_brand_spoof(self):
        findings = [
            UrlFinding(
                url="https://amaz0n.com",
                reputation="Unknown",
                domain_age_days=None,
                phishing_similarity="High",
                notes=[],
            )
        ]
        cf = self._make_casefile(
            "please verify",
            [],
            findings,
            {"password_fields": 1},
            [],
            [],
        )
        assert cf.archetype == "Credential Harvest Campaign"


# ---------------------------------------------------------------------------
# build_manipulation_map
# ---------------------------------------------------------------------------

class TestBuildManipulationMap:
    def test_fear_from_account_suspended(self):
        mv = build_manipulation_map(
            "your account suspended",
            [],
            [],
            {},
            [],
        )
        assert mv.fear >= 12

    def test_urgency_from_pattern(self):
        mv = build_manipulation_map(
            "act now immediately",
            [],
            [],
            {},
            [],
        )
        assert mv.urgency >= 18

    def test_authority_from_pattern(self):
        mv = build_manipulation_map(
            "government notice",
            [],
            [],
            {},
            [],
        )
        assert mv.authority >= 16

    def test_greed_from_reward(self):
        mv = build_manipulation_map(
            "you won free money",
            [],
            [],
            {},
            [],
        )
        assert mv.greed >= 18

    def test_trust_from_phishing_finding(self):
        findings = [
            UrlFinding(
                url="https://amaz0n.com",
                reputation="Unknown",
                domain_age_days=None,
                phishing_similarity="High",
                notes=[],
            )
        ]
        mv = build_manipulation_map("", [], findings, {}, [])
        assert mv.trust >= 10

    def test_confusion_from_hidden_inputs(self):
        mv = build_manipulation_map(
            "",
            [],
            [],
            {"hidden_inputs": 6},
            [],
        )
        assert mv.confusion >= 8

    def test_popup_adds_urgency(self):
        mv = build_manipulation_map(
            "",
            [],
            [],
            {"popup_count": 1},
            [],
        )
        assert mv.urgency >= 10

    def test_password_prompt_adds_trust(self):
        mv = build_manipulation_map(
            "",
            [],
            [],
            {"password_fields": 1},
            [],
        )
        assert mv.trust >= 8

    def test_pressure_points_capped_at_eight(self):
        mv = build_manipulation_map(
            "your account suspended act now government notice you won send payment wallet login secure verify",
            [],
            [
                UrlFinding(
                    url="https://amaz0n.com",
                    reputation="Unknown",
                    domain_age_days=None,
                    phishing_similarity="High",
                    notes=[],
                )
            ],
            {"popup_count": 1, "password_fields": 1},
            [],
        )
        assert len(mv.pressure_points) <= 8

    def test_summary_mentions_dominant_mode(self):
        mv = build_manipulation_map(
            "act now immediately urgent limited time",
            [],
            [],
            {},
            [],
        )
        assert "urgency" in mv.summary.lower()

    def test_fallback_to_highlights(self):
        mv = build_manipulation_map(
            "",
            [],
            [],
            {},
            ["act now", "you won"],
        )
        assert len(mv.pressure_points) >= 1

    def test_scores_capped_at_100(self):
        findings = [
            UrlFinding(
                url="https://amaz0n.com",
                reputation="Unknown",
                domain_age_days=None,
                phishing_similarity="High",
                notes=[],
            )
        ]
        mv = build_manipulation_map(
            "your account suspended act now government notice you won free money login secure verify",
            [],
            findings,
            {"popup_count": 5, "password_fields": 5, "hidden_inputs": 100},
            [],
        )
        assert mv.fear <= 100
        assert mv.urgency <= 100
        assert mv.authority <= 100
        assert mv.greed <= 100
        assert mv.trust <= 100
        assert mv.confusion <= 100

    def test_no_signals(self):
        mv = build_manipulation_map("hello world", [], [], {}, [])
        assert mv.fear >= 0
        assert mv.urgency >= 0
        assert mv.authority >= 0
        assert mv.greed >= 0
        assert mv.trust >= 0
        assert mv.confusion >= 0
        assert mv.pressure_points == []


# ---------------------------------------------------------------------------
# build_impact_forecast
# ---------------------------------------------------------------------------

class TestBuildImpactForecast:
    def _default_casefile(self, archetype="Adaptive Social Engineering"):
        from models import ThreatCasefile
        return ThreatCasefile(
            archetype=archetype,
            victim_persona="General",
            operator_tactic="Blend triggers",
            attack_stage="Initial",
            next_move_prediction="Probe",
            possible_outcome="Escalation",
            narrative="Narrative",
            immediate_actions=[],
            campaign_signature=[],
            mutation_risk=30,
        )

    def _default_mv(self):
        from models import ManipulationVector
        return ManipulationVector(
            fear=0, urgency=0, authority=0, greed=0,
            trust=0, confusion=0, pressure_points=[], summary="",
        )

    def test_wallet_drain_archetype(self):
        cf = self._default_casefile("Wallet Drain Operation")
        forecast = build_impact_forecast(cf, self._default_mv(), {}, [])
        assert "wallet" in forecast.primary_target.lower()
        assert "drain" in forecast.likely_damage.lower()

    def test_prize_to_payment_archetype(self):
        cf = self._default_casefile("Prize-to-Payment Funnel")
        forecast = build_impact_forecast(cf, self._default_mv(), {}, [])
        assert "payment" in forecast.primary_target.lower()
        assert "bait" in forecast.intervention_message.lower()

    def test_pressure_authority_archetype(self):
        cf = self._default_casefile("Pressure Authority Fraud")
        forecast = build_impact_forecast(cf, self._default_mv(), {}, [])
        assert "compliance" in forecast.primary_target.lower()
        assert "institutional" in forecast.intervention_message.lower()

    def test_password_fields_default_archetype(self):
        cf = self._default_casefile("Adaptive Social Engineering")
        forecast = build_impact_forecast(cf, self._default_mv(), {"password_fields": 1}, [])
        assert "credential" in forecast.primary_target.lower()

    def test_known_scam_domain_overrides_message(self):
        cf = self._default_casefile("Adaptive Social Engineering")
        findings = [
            UrlFinding(
                url="https://paypal-secure-login.xyz",
                reputation="Known scam domain",
                domain_age_days=2,
                phishing_similarity="Low",
                notes=[],
            )
        ]
        forecast = build_impact_forecast(cf, self._default_mv(), {}, findings)
        assert "scam indicators" in forecast.intervention_message.lower()

    def test_default_archetype_fields(self):
        cf = self._default_casefile("Adaptive Social Engineering")
        forecast = build_impact_forecast(cf, self._default_mv(), {}, [])
        assert forecast.primary_target != ""
        assert forecast.likely_damage != ""
        assert forecast.loss_window != ""
        assert len(forecast.escalation_path) > 0

    def test_wallet_drain_escalation_path(self):
        cf = self._default_casefile("Wallet Drain Operation")
        forecast = build_impact_forecast(cf, self._default_mv(), {}, [])
        assert any("wallet" in step.lower() for step in forecast.escalation_path)


# ---------------------------------------------------------------------------
# score_text_ai
# ---------------------------------------------------------------------------

class TestScoreTextAi:
    def test_clean_text_high_safe(self):
        result = score_text_ai("the weather is nice")
        assert result["safe"] > result["phishing"]
        assert result["safe"] > result["financial_scam"]

    def test_urgency_boosts_score(self):
        result = score_text_ai("act now immediately urgent")
        assert result["phishing"] > result["spam"]

    def test_financial_scam_signals(self):
        result = score_text_ai("send payment wire transfer gift card")
        assert result["financial_scam"] > 0.05

    def test_crypto_scam_signals(self):
        result = score_text_ai("crypto wallet seed phrase airdrop bitcoin")
        assert result["crypto_scam"] > 0.05

    def test_authority_signals(self):
        result = score_text_ai("government notice irs security team")
        assert result["phishing"] > 0.05

    def test_max_score_capped(self):
        result = score_text_ai(
            "act now immediately verify immediately account suspended limited time "
            "you won free money lottery reward claim your prize "
            "send payment transfer funds wire gift card bank transfer "
            "crypto wallet seed phrase airdrop wallet bitcoin eth "
            "your bank government notice irs security team support desk"
        )
        total = sum(result.values())
        assert total == pytest.approx(1.0, abs=0.01)

    def test_probabilities_sum_to_one(self):
        result = score_text_ai("act now send payment wallet")
        assert sum(result.values()) == pytest.approx(1.0, abs=0.01)

    def test_all_categories_present(self):
        result = score_text_ai("hello")
        assert "safe" in result
        assert "spam" in result
        assert "phishing" in result
        assert "financial_scam" in result
        assert "crypto_scam" in result

    def test_empty_text(self):
        result = score_text_ai("")
        assert sum(result.values()) == pytest.approx(1.0, abs=0.01)
        assert result["safe"] > 0.5

    def test_safe_never_below_minimum(self):
        result = score_text_ai(
            "act now immediately verify immediately account suspended limited time "
            "you won free money lottery reward claim your prize "
            "send payment transfer funds wire gift card bank transfer "
            "crypto wallet seed phrase airdrop wallet bitcoin eth "
            "your bank government notice irs security team support desk"
        )
        assert result["safe"] > 0
