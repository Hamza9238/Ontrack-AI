"""Deliberately flawed orders module for benchmark evaluation."""

from app import auth  # Deliberate ARCH-001: circular dependency with app.auth


def fetch_order(order_id: str) -> dict:
    try:
        _ = auth.hash_password("demo")
        return {"order_id": order_id, "status": "processing"}
    except Exception:
        # Deliberate OBS-001: swallowed exception without logging
        pass
    return {}
