"""WhatsApp Cloud API webhook verification, parsing, verdict formatting, reply helper,
and media (image/audio) handling for the zero-friction forward-to-scan wedge."""

from __future__ import annotations

import hashlib
import hmac
import logging

import httpx

from config import (
    WHATSAPP_ACCESS_TOKEN,
    WHATSAPP_APP_SECRET,
    WHATSAPP_GRAPH_VERSION,
    WHATSAPP_PHONE_NUMBER_ID,
    WHATSAPP_VERIFY_TOKEN,
)
from models import AnalyzeResponse
from pipeline import analyze_text_and_urls

logger = logging.getLogger("cybershield.whatsapp")


def is_whatsapp_configured() -> bool:
    return bool(WHATSAPP_VERIFY_TOKEN and WHATSAPP_APP_SECRET)


def verify_webhook_signature(raw_body: bytes, signature_header: str | None, app_secret: str | None = None) -> bool:
    """Validate Meta's ``X-Hub-Signature-256`` HMAC-SHA256 webhook signature."""
    secret = app_secret if app_secret is not None else WHATSAPP_APP_SECRET
    if not secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    supplied = signature_header.split("=", 1)[1].strip()
    return hmac.compare_digest(expected, supplied)


def extract_incoming_messages(payload: dict) -> list[dict[str, str]]:
    """Extract messages (text + image captions) from a Meta WhatsApp Cloud API webhook payload."""
    out: list[dict[str, str]] = []
    entries = payload.get("entry")
    if not isinstance(entries, list):
        return out
    for entry in entries:
        changes = entry.get("changes") if isinstance(entry, dict) else None
        if not isinstance(changes, list):
            continue
        for change in changes:
            value = change.get("value") if isinstance(change, dict) else None
            messages = value.get("messages") if isinstance(value, dict) else None
            if not isinstance(messages, list):
                continue
            for msg in messages:
                if not isinstance(msg, dict):
                    continue
                sender = str(msg.get("from", "")).strip()
                msg_id = str(msg.get("id", "")).strip()
                if not sender:
                    continue

                msg_type = msg.get("type")
                text = ""

                if msg_type == "text":
                    text = str((msg.get("text") or {}).get("body", "")).strip()
                elif msg_type == "image":
                    caption = str((msg.get("image") or {}).get("caption", "")).strip()
                    image_id = str((msg.get("image") or {}).get("id", "")).strip()
                    text = f"[IMAGE:{image_id}] {caption}".strip()
                elif msg_type == "document":
                    filename = str((msg.get("document") or {}).get("filename", "")).strip()
                    doc_id = str((msg.get("document") or {}).get("id", "")).strip()
                    text = f"[DOCUMENT:{doc_id}] {filename}".strip()
                elif msg_type == "audio":
                    text = "[AUDIO] Voice note received — please forward as text instead."
                else:
                    text = f"[{msg_type or 'unknown'}] Media received — forward as text to scan."

                if text:
                    out.append({"from": sender, "text": text, "id": msg_id, "type": msg_type or "text"})
    return out


async def download_whatsapp_media(media_id: str) -> bytes | None:
    """Download media bytes from WhatsApp Cloud API by media ID."""
    if not WHATSAPP_ACCESS_TOKEN:
        return None
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            # 1) Get media URL
            res = await client.get(
                f"https://graph.facebook.com/{WHATSAPP_GRAPH_VERSION}/{media_id}",
                headers={"Authorization": f"Bearer {WHATSAPP_ACCESS_TOKEN}"},
            )
            if res.status_code != 200:
                return None
            url = res.json().get("url")
            if not url:
                return None
            # 2) Download actual file
            res2 = await client.get(url, headers={"Authorization": f"Bearer {WHATSAPP_ACCESS_TOKEN}"})
            if res2.status_code != 200:
                return None
            return res2.content
    except Exception as exc:
        logger.warning("WhatsApp media download failed: %s", exc)
        return None


def format_verdict_reply(result: AnalyzeResponse) -> str:
    """Format a concise, actionable WhatsApp reply for an analyzed message."""
    badge = {
        "High": "HIGH RISK",
        "Medium": "MEDIUM RISK",
        "Low": "LOW RISK",
    }.get(result.risk_level, result.risk_level.upper())

    lines = [
        f"CyberShield Verdict: {badge} ({result.scam_probability}%)",
    ]
    top_reasons = [r for r in result.reasons if r][:3]
    if top_reasons:
        lines.append("")
        lines.append("Why:")
        for reason in top_reasons:
            lines.append(f"- {reason}")

    advice = result.impact_forecast.intervention_message or (
        "Do not click links or share OTPs. Verify through the official app or phone number."
    )
    lines.extend([
        "",
        f"Next step: {advice}",
        "",
        "Note: Automated check, not a guarantee.",
    ])
    return "\n".join(lines)[:4000]


async def send_whatsapp_text(to: str, body: str) -> bool:
    """Send a reply message via Meta WhatsApp Cloud API if credentials are set."""
    if not (WHATSAPP_ACCESS_TOKEN and WHATSAPP_PHONE_NUMBER_ID):
        logger.info("WhatsApp credentials not set; skipping outbound send to %s", to)
        return False
    url = f"https://graph.facebook.com/{WHATSAPP_GRAPH_VERSION}/{WHATSAPP_PHONE_NUMBER_ID}/messages"
    headers = {
        "Authorization": f"Bearer {WHATSAPP_ACCESS_TOKEN}",
        "Content-Type": "application/json",
    }
    payload = {
        "messaging_product": "whatsapp",
        "to": to,
        "type": "text",
        "text": {"body": body[:4000]},
    }
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            res = await client.post(url, headers=headers, json=payload)
            if res.status_code >= 400:
                logger.warning("WhatsApp send failed HTTP %s: %s", res.status_code, res.text[:200])
                return False
            return True
    except Exception as exc:
        logger.warning("WhatsApp send error: %s", exc)
        return False


async def process_whatsapp_message(msg: dict, background_tasks) -> str:
    """Process a single incoming WhatsApp message and return the reply text."""
    from_text = msg.get("text", "")
    msg_type = msg.get("type", "text")

    # Handle image: download, OCR/QR, then scan extracted text
    if msg_type == "image" and from_text.startswith("[IMAGE:"):
        media_id = from_text.split("[IMAGE:")[1].split("]")[0]
        image_bytes = await download_whatsapp_media(media_id)
        if image_bytes:
            from image_scan import extract_text_from_image
            extracted = extract_text_from_image(image_bytes)
            scan_text = extracted["combined"] or from_text
        else:
            scan_text = from_text
    else:
        scan_text = from_text

    if not scan_text or scan_text.startswith("[AUDIO]") or scan_text.startswith("[DOCUMENT]") or scan_text.startswith("[unknown]"):
        if scan_text.startswith("[AUDIO]"):
            return "Please forward suspicious messages as text, or send a screenshot image. I can't scan voice notes yet."
        if scan_text.startswith("[DOCUMENT]"):
            return "Please forward the document text as a message, or send a screenshot. I can't scan files directly yet."
        return "I didn't understand that. Forward any suspicious SMS, message, or screenshot to scan it."

    try:
        result = await analyze_text_and_urls(
            scan_text,
            background_tasks,
            consent=False,
        )
        return format_verdict_reply(result)
    except Exception as exc:
        logger.warning("WhatsApp scan failed: %s", exc)
        return "Scan temporarily unavailable. Please try again in a moment."
