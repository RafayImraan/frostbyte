"""Scam detection scoring, pattern matching, casefile generation, and manipulation mapping."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from constants import (
    AUTHORITY,
    BRANDS,
    CONFIRMATION_SEEKING,
    CRYPTO,
    FINANCIAL,
    IMPERSONATION,
    INVOICE,
    JOB_FRAUD,
    KNOWN_BAD_DOMAINS,
    REWARD,
    ROMANCE,
    SHORTENERS,
    SUSPICIOUS_TLDS,
    TECH_SUPPORT,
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


def extract_urls(text: str) -> list[str]:
    return URL_REGEX.findall(text)


def normalize_text(text: str) -> str:
    return text.lower()


def _fuzzy_match(text: str, phrases: list[str]) -> list[str]:
    """Match phrases with fuzzy boundary detection — handles word insertions between tokens."""
    hits: list[str] = []
    for phrase in phrases:
        if phrase in text:
            hits.append(phrase)
            continue
        words = phrase.split()
        if len(words) < 2:
            continue
        pattern = r"\b" + r"\s+".join(re.escape(w) for w in words) + r"\b"
        if re.search(pattern, text):
            hits.append(phrase)
    return hits


def match_patterns(text: str) -> tuple[list[str], int]:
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
    ]:
        hits = _fuzzy_match(text, phrases)
        if hits:
            patterns.append(f"{label}: {', '.join(hits[:5])}")
            score += weight
    return patterns, min(score, 100)


def extract_highlights(text: str) -> list[str]:
    all_phrases = (
        URGENCY + REWARD + AUTHORITY + FINANCIAL + CRYPTO +
        TECH_SUPPORT + ROMANCE + JOB_FRAUD + INVOICE + CONFIRMATION_SEEKING
    )
    hits: list[str] = []
    for phrase in all_phrases:
        if phrase in text and phrase not in hits:
            hits.append(phrase)
    return hits[:15]


def confidence_band(score: float) -> dict[str, float]:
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


def _count_phrase_hits(text: str, phrases: list[str]) -> int:
    return sum(1 for p in phrases if p in text)


def build_manipulation_map(
    normalized: str,
    patterns: list[str],
    findings: list[UrlFinding],
    behavior_signals: dict[str, object],
    highlights: list[str],
) -> ManipulationVector:
    pressure_points: list[dict[str, str]] = []

    urgency_hits = _count_phrase_hits(normalized, URGENCY)
    authority_hits = _count_phrase_hits(normalized, AUTHORITY)
    reward_hits = _count_phrase_hits(normalized, REWARD)
    financial_hits = _count_phrase_hits(normalized, FINANCIAL)
    tech_support_hits = _count_phrase_hits(normalized, TECH_SUPPORT)
    romance_hits = _count_phrase_hits(normalized, ROMANCE)
    confirmation_hits = _count_phrase_hits(normalized, CONFIRMATION_SEEKING)
    impersonation_hits = _count_phrase_hits(normalized, IMPERSONATION)

    fear_triggers = ["account suspended", "security alert", "locked", "fraud alert",
                     "account compromised", "unauthorized access", "will be closed",
                     "permanent ban", "legal action", "police report"]
    fear_hits = _count_phrase_hits(normalized, fear_triggers)

    scores: dict[str, int] = {
        "fear": min(100, 12 + fear_hits * 15 + (10 if tech_support_hits > 0 else 0)),
        "urgency": min(100, 18 + urgency_hits * 8 + (12 if confirmation_hits > 0 else 0)),
        "authority": min(100, 16 + authority_hits * 10 + impersonation_hits * 8),
        "greed": min(100, 18 + reward_hits * 12),
        "trust": min(100, 10 + (14 if any(f.phishing_similarity == "High" for f in findings) else 0) + (8 if int(behavior_signals.get("password_fields", 0) or 0) > 0 else 0) + confirmation_hits * 6),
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
            if phrase in normalized:
                hit_count = _count_phrase_hits(normalized, [phrase])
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

    if not pressure_points and highlights:
        for hit in highlights[:3]:
            pressure_points.append({
                "label": "Signal",
                "trigger": hit,
                "meaning": "Suspicious language pattern detected during heuristic analysis.",
            })

    for key in scores:
        scores[key] = min(100, scores[key])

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
) -> ThreatCasefile:
    has_crypto = any("crypto" in p.lower() or "Crypto scam" in p for p in patterns) or any(t in normalized for t in ["wallet", "bitcoin", "eth", "seed phrase", "airdrop", "metamask", "defi", "token"])
    has_reward = any("reward" in p.lower() or "Reward bait" in p for p in patterns) or any(t in normalized for t in ["you won", "free money", "lottery", "claim your prize", "congratulations", "selected winner"])
    has_authority = any("authority" in p.lower() or "Authority impersonation" in p for p in patterns) or any(t in normalized for t in AUTHORITY[:12])
    has_financial = any("financial" in p.lower() or "Financial request" in p for p in patterns) or any(t in normalized for t in FINANCIAL[:12])
    has_login = any("Credential harvesting keyword" in note for f in findings for note in f.notes)
    brand_spoof = any(f.phishing_similarity == "High" for f in findings)
    popup_count = int(behavior_signals.get("popup_count", 0) or 0)
    hidden_inputs = int(behavior_signals.get("hidden_inputs", 0) or 0)
    password_fields = int(behavior_signals.get("password_fields", 0) or 0)
    otp_fields = int(behavior_signals.get("otp_fields", 0) or 0)
    email_fields = int(behavior_signals.get("email_fields", 0) or 0)
    form_count = int(behavior_signals.get("form_count", 0) or 0)

    has_tech_support = any("Tech support" in p for p in patterns) or any(t in normalized for t in TECH_SUPPORT[:8])
    has_romance = any("Romance" in p for p in patterns) or any(t in normalized for t in ROMANCE[:8])
    has_job_fraud = any("Job fraud" in p for p in patterns) or any(t in normalized for t in JOB_FRAUD[:8])
    has_invoice = any("Invoice" in p for p in patterns) or any(t in normalized for t in INVOICE[:8])
    has_confirmation = any("Confirmation seeking" in p for p in patterns) or any(t in normalized for t in CONFIRMATION_SEEKING[:6])

    has_financial_request = any(t in normalized for t in ["send payment", "wire transfer", "gift card", "bitcoin payment", "crypto payment"])
    has_remote_access = any(t in normalized for t in ["teamviewer", "anydesk", "remote access", "screen share", "remote desktop"])
    has_stranded_story = any(t in normalized for t in ["stranded", "stuck abroad", "hospital", "medical emergency", "lost wallet", "travel money"])
    has_investment = any(t in normalized for t in ["investment", "guaranteed returns", "trading", "passive income", "financial freedom"])
    has_inheritance = any(t in normalized for t in ["inheritance", "beneficiary", "unclaimed funds", "next of kin", "estate"])
    has_subscription_scam = any(t in normalized for t in ["subscription expired", "license expired", "activation key", "your computer is infected"])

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


def _get_archetype_details(archetype: str, normalized: str, behavior_signals: dict, findings: list[UrlFinding]) -> dict[str, str]:
    password_fields = int(behavior_signals.get("password_fields", 0) or 0)
    otp_fields = int(behavior_signals.get("otp_fields", 0) or 0)
    brand_spoof = any(f.phishing_similarity == "High" for f in findings)
    brand_name = "a trusted brand"
    for f in findings:
        if f.phishing_similarity == "High":
            for note in f.notes:
                if "Brand impersonation" in note:
                    brand_name = note.split("detected: ")[-1]
                    break

    details = {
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
        "Adaptive Social Engineering": {
            "victim_persona": "General-purpose target with exploitable trust or fear",
            "operator_tactic": "Blend emotional triggers with ambiguous trust signals to probe for any exploitable vulnerability",
            "next_move_prediction": "The attacker will test multiple vectors — financial, credential, or identity — based on what the victim responds to.",
            "possible_outcome": "Escalation into follow-up phishing, targeted fraud, or multi-stage social engineering.",
        },
    }

    return details.get(archetype, details["Adaptive Social Engineering"])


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

    if archetype in ("Credential Harvest Campaign", "Account Takeover Pretext", "Multi-Stage Data Harvest"):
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


def inspect_domain(url: str) -> UrlFinding:
    notes: list[str] = []
    reputation = "Unknown"
    phishing_similarity = "Low"
    domain_age_days = None

    domain_match = re.search(r"https?://([^/]+)", url)
    domain = domain_match.group(1) if domain_match else url
    domain_lower = domain.lower()

    if any(domain_lower.endswith(tld) for tld in SUSPICIOUS_TLDS):
        notes.append("Suspicious TLD detected")

    if any(shortener == domain_lower for shortener in SHORTENERS):
        notes.append("Shortened URL")

    if "login" in domain_lower or "verify" in domain_lower or "secure" in domain_lower:
        notes.append("Credential harvesting keyword")

    for brand in BRANDS:
        if brand in domain_lower and not domain_lower.startswith(brand):
            phishing_similarity = "High"
            notes.append(f"Brand impersonation detected: {brand}")
            break

    if domain_lower in KNOWN_BAD_DOMAINS:
        reputation = "Known scam domain"
        domain_age_days = 2
        notes.append("Listed in local scam database")
    elif notes:
        reputation = "Suspicious"
        domain_age_days = 7 if any(tld for tld in SUSPICIOUS_TLDS if domain_lower.endswith(tld)) else 30

    return UrlFinding(
        url=url,
        reputation=reputation,
        domain_age_days=domain_age_days,
        phishing_similarity=phishing_similarity,
        notes=notes,
    )


def score_urls(findings: list[UrlFinding]) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    for finding in findings:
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
    has_credential_language = any(term in normalized for term in ["password", "login", "verify", "otp", "security code", "one-time code"])
    brand_spoof = any(f.phishing_similarity == "High" for f in findings)

    if password_fields > 0:
        bonus += 16
        reasons.append("Credential password field detected")
    if email_fields > 0:
        bonus += 8
        reasons.append("Login identity field detected")
    if otp_fields > 0 or "one-time code" in normalized or "otp" in normalized:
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


def score_text_ai(text: str) -> dict[str, float]:
    score = 0.1
    if any(phrase in text for phrase in URGENCY + REWARD):
        score += 0.35
    if any(phrase in text for phrase in FINANCIAL):
        score += 0.25
    if any(phrase in text for phrase in CRYPTO):
        score += 0.25
    if any(phrase in text for phrase in AUTHORITY):
        score += 0.2
    if any(phrase in text for phrase in TECH_SUPPORT):
        score += 0.2
    if any(phrase in text for phrase in ROMANCE):
        score += 0.15
    score = min(score, 0.95)

    categories = {
        "safe": max(0.05, 1 - score),
        "spam": min(0.2, score * 0.25),
        "phishing": min(0.9, score * 0.6),
        "financial_scam": min(0.9, score * 0.45),
        "crypto_scam": min(0.9, score * 0.4),
    }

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
    patterns, pattern_score = match_patterns(normalized)
    url_score, url_reasons = score_urls(url_findings)
    risk_score_value = compute_risk_score(
        1 - response.categories["safe"],
        pattern_score,
        min(100, url_score + intel_score),
    )
    reasons = build_reasons(patterns, url_reasons + intel_reasons)
    scan_status = "complete"
    response.risk_score = risk_score_value
    response.scam_probability = round(max((1 - response.categories["safe"]) * 100, risk_score_value * 0.9))
    response.risk_level = effective_risk_level(risk_score_value, response.scam_probability)
    response.reasons = reasons
    response.url_findings = url_findings
    response.threat_intel_status = intel_status
    response.scan_status = scan_status
    response.threat_casefile = build_threat_casefile(normalized, patterns, url_findings, response.behavior_signals, reasons, response.highlights)
    response.manipulation_map = build_manipulation_map(normalized, patterns, url_findings, response.behavior_signals, response.highlights)
    response.impact_forecast = build_impact_forecast(response.threat_casefile, response.manipulation_map, response.behavior_signals, url_findings)
    response.created_at = datetime.now(timezone.utc).isoformat()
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
