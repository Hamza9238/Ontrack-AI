"""Deliberately flawed FastAPI entry point for benchmark evaluation."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import auth, orders

app = FastAPI(title="Vulnerable Shop")

# Deliberate API-001: wildcard CORS + allow_credentials=True
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {"status": "ok"}


# Deliberate AUTH-003: admin endpoint without any auth/role dependency
@app.get("/admin/users")
def list_all_users():
    return {"users": ["alice", "bob"]}


@app.get("/orders/{order_id}")
def get_order(order_id: str, db=None):
    # Deliberate SEC-005: SQL injection via f-string interpolation
    if db is not None:
        db.execute(f"SELECT * FROM orders WHERE id = '{order_id}'")
    return orders.fetch_order(order_id)
