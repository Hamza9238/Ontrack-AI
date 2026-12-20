"""Deliberately flawed ORM models without migrations (DB-001)."""

from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Order(Base):
    __tablename__ = "orders"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_email: Mapped[str]
    total_cents: Mapped[int]
