"""Image scanning: OCR (pytesseract) + QR code decode (pyzbar) for screenshots.

Gracefully degrades when Tesseract/pyzbar system libs are missing — returns
an offline hint instead of crashing.
"""

from __future__ import annotations

import io
import logging

from PIL import Image

logger = logging.getLogger("cybershield.image_scan")

_ocr_available = None
_qr_available = None


def _ocr_available_check() -> bool:
    global _ocr_available
    if _ocr_available is None:
        try:
            _ocr_available = True
        except Exception:
            _ocr_available = False
    return _ocr_available


def _qr_available_check() -> bool:
    global _qr_available
    if _qr_available is None:
        try:
            _qr_available = True
        except Exception:
            _qr_available = False
    return _qr_available


def extract_text_from_image(image_bytes: bytes) -> dict:
    """Extract scam-relevant text from an image (screenshot / receipt / QR).

    Returns:
      {
        "ocr_text": str,           # OCR-extracted text
        "qr_text": str | None,     # decoded QR payload (if any)
        "combined": str,           # ocr + qr text merged
        "engine": "tesseract" | "none",
        "available": bool,         # whether OCR actually ran
      }
    """
    result: dict = {
        "ocr_text": "",
        "qr_text": None,
        "combined": "",
        "engine": "none",
        "available": False,
    }

    try:
        image = Image.open(io.BytesIO(image_bytes))
        image = image.convert("RGB")
    except Exception as exc:
        logger.warning("Cannot open image: %s", exc)
        return result

    # --- QR code decode ---
    if _qr_available_check():
        try:
            from pyzbar.pyzbar import decode as zbar_decode
            decoded = zbar_decode(image)
            for obj in decoded:
                payload = obj.data.decode("utf-8", errors="replace")
                if payload:
                    result["qr_text"] = payload
                    break
        except Exception as exc:
            logger.warning("QR decode failed: %s", exc)

    # --- OCR ---
    if _ocr_available_check():
        try:
            import pytesseract
            text = pytesseract.image_to_string(image)
            if text and text.strip():
                result["ocr_text"] = text.strip()
                result["engine"] = "tesseract"
                result["available"] = True
        except Exception as exc:
            logger.warning("OCR failed: %s", exc)

    parts = [p for p in [result["ocr_text"], result["qr_text"]] if p]
    result["combined"] = "\n".join(parts)
    return result
