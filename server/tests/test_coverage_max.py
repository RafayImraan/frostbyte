"""MAX-coverage regression tests: every major scam/message type must be
detected, and benign near-misses (security advice, genuine delivery/bill/
loan wording) must stay Low.
"""
import pytest
from fastapi.testclient import TestClient

from main import app, request_counts
from scoring import extract_urls, normalize_text


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    request_counts.clear()
    yield
    request_counts.clear()


client = TestClient(app)


def analyze(text):
    r = client.post("/analyze", json={"text": text})
    assert r.status_code == 200
    return r.json()


def assert_scam(text, *pattern_markers):
    body = analyze(text)
    assert body["risk_level"] in ("Medium", "High"), body
    joined = " | ".join(body["patterns"])
    for marker in pattern_markers:
        assert marker.lower() in joined.lower(), (marker, joined)
    return body


# ---------------------------------------------------------------- scam types

def test_delivery_scam_detected():
    assert_scam(
        "USPS: Your package is held at customs. Pay the delivery fee to "
        "release your parcel: http://usps-redelivery.xyz/track",
        "Delivery scam",
    )


def test_code_harvest_detected():
    assert_scam(
        "Alert from your bank: share the OTP and enter your CVV to update "
        "your KYC, otherwise your account will be suspended.",
        "Credential harvesting",
    )


def test_loan_fraud_detected():
    assert_scam(
        "Congratulations! Your loan is approved instantly with no documents. "
        "Pay the loan disbursement fee to receive the amount today.",
        "Loan fraud",
    )


def test_government_legal_fraud_detected():
    assert_scam(
        "Police notice: An arrest warrant has been issued against you. "
        "You will be arrested unless you pay the fine immediately.",
        "Government/legal fraud",
    )


def test_ehsaas_scheme_fraud_detected():
    assert_scam(
        "Ehsaas program payment released hai, grant money approved for you. "
        "Apna CNIC number bhej do.",
        "Government/legal fraud",
    )


def test_sextortion_detected():
    body = assert_scam(
        "We recorded you through your webcam. Send money or your video "
        "will be leaked online tomorrow.",
        "Sextortion",
    )
    assert body["threat_casefile"]["archetype"] == "Sextortion / Blackmail"


def test_billing_utility_scam_detected():
    assert_scam(
        "Your subscription payment failed and your electricity bill is "
        "overdue. The meter will be disconnected today.",
        "Billing/utility scam",
    )


def test_family_emergency_detected():
    assert_scam(
        "Mom please send money urgently. I met with an accident and your "
        "son is in trouble, hospital bills are due.",
        "Family emergency",
    )


def test_roman_urdu_scam_detected():
    assert_scam(
        "Aapka account band ho jayega! Fauri tor par paisay bhejo easypaisa "
        "par. OTP bata do warna account band.",
        "Local-language scam",
    )


def test_urdu_script_scam_detected():
    assert_scam(
        "آپ کا اکاؤنٹ بند کر دیا جائے گا، فوری پیسے بھیجیں",
        "Local-language scam",
    )


def test_task_job_scam_detected():
    assert_scam(
        "Earn money by liking videos on Telegram! Payment per like daily, "
        "whatsapp task work, pay a small fee to start.",
        "Job fraud",
    )


def test_qr_cashback_scam_detected():
    body = assert_scam(
        "Your cashback is pending. Scan this QR code to claim your cashback "
        "now, reward points will expire today.",
        "Reward",
    )
    assert any("cashback" in h or "qr code" in h for h in body["highlights"])


def test_mobile_wallet_payment_scam_detected():
    assert_scam(
        "Parcel milne ke liye pehle send money to easypaisa account, "
        "easypaisa number par bhejo 5000 rupees.",
        "Financial request",
    )


# ------------------------------------------------------------- evasion forms

def test_defanged_url_extracted_and_flagged():
    body = analyze(
        "Verify your account at hxxp://paypal-secure[.]xyz/login immediately"
    )
    assert body["url_findings"], body
    assert body["url_findings"][0]["phishing_similarity"] == "High"
    assert body["risk_level"] in ("Medium", "High")


def test_bare_domain_extracted_and_flagged():
    urls = extract_urls("please go to secure-paypal.xyz today")
    assert "secure-paypal.xyz" in urls
    body = analyze(
        "Confirm your delivery address at dhl-package-verify.top "
        "to receive your parcel"
    )
    assert body["url_findings"]
    assert body["url_findings"][0]["phishing_similarity"] == "High"


def test_spaced_letter_evasion_detected():
    assert normalize_text("V E R I F Y your account") == "verify your account"
    body = analyze(
        "Urgent!!! V E R I F Y your bank account immediately or it will be "
        "suspended: http://secure-login.xyz"
    )
    assert body["risk_level"] in ("Medium", "High")


def test_email_domain_not_treated_as_link():
    assert extract_urls("mail me at bob@gmail.com please") == []


# ------------------------------------------------------- benign near-misses

@pytest.mark.parametrize("text", [
    "Never share your OTP or CVV with anyone. Your bank will never ask for these.",
    "Your parcel was delivered today, thank you so much!",
    "We are hiring a software engineer. Please apply through our careers page, there is no fee.",
    "Our bank offers personal loans; visit a branch to learn about rates and eligibility.",
    "Reminder: your electricity bill for this month is generated. You can view it in the mobile app.",
    "The meeting has been rescheduled to Friday. Please update your calendar and confirm your attendance.",
    "Ammi ne kaha hai kal dopahar ko ghar aa jana, khana tayyar hoga.",
    "I recorded the lecture today and shared the notes with my class.",
])
def test_benign_near_misses_stay_low(text):
    body = analyze(text)
    assert body["risk_level"] == "Low", body
