"""Deliberately flawed authentication module for benchmark evaluation."""

import hashlib
import jwt

from app import orders  # Deliberate ARCH-001: circular dependency with app.orders

# Deliberate SEC-004: hardcoded secret key in source code
SECRET_KEY = "prod_super_secret_signing_token_987654321"


def hash_password(password: str) -> str:
    # Deliberate AUTH-001: weak MD5 password hashing
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def decode_token(token: str) -> dict:
    # Deliberate AUTH-002: disabled JWT signature verification
    return jwt.decode(token, options={"verify_signature": False})


def get_user_orders(user_id: str):
    return orders.fetch_order(user_id)
