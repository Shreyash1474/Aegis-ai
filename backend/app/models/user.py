"""User account model for AEGIS-AI authentication."""

from sqlalchemy import BigInteger, CheckConstraint, UniqueConstraint
from sqlmodel import Field

from app.models.base import TimestampedModel


class User(TimestampedModel, table=True):
    """Authenticated platform user."""

    __tablename__ = "users"

    __table_args__ = (
        UniqueConstraint(
            "email",
            name="uq_users_email",
        ),
        CheckConstraint(
            "email IS NULL OR email = lower(email)",
            name="ck_users_email_lowercase",
        ),
        UniqueConstraint(
            "username",
            name="uq_users_username",
        ),
        CheckConstraint(
            "role IN ('admin', 'analyst', 'demo')",
            name="ck_users_role",
        ),
        CheckConstraint(
            "username = lower(username)",
            name="ck_users_username_lowercase",
        ),
    )

    session_generation: int = Field(
        default=1,
        sa_type=BigInteger,
        nullable=False,
        repr=False,
    )

    username: str = Field(
        max_length=64,
        nullable=False,
    )

    password_hash: str = Field(
        max_length=512,
        nullable=False,
        repr=False,
    )

    role: str = Field(
        default="analyst",
        max_length=16,
        nullable=False,
    )

    is_active: bool = Field(
        default=True,
        nullable=False,
    )


    full_name: str | None = Field(
        default=None,
        max_length=120,
        nullable=True,
    )

    email: str | None = Field(
        default=None,
        max_length=254,
        nullable=True,
    )

    email_verified: bool = Field(
        default=False,
        nullable=False,
    )
