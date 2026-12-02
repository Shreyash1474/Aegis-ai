"""Authentication request and response schemas."""

from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr
from typing import Literal


class LoginRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    username: str = Field(
        min_length=1,
        max_length=128,
    )

    password: SecretStr = Field(
        min_length=1,
        max_length=128,
    )


class AuthenticatedUser(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    role: Literal["admin", "analyst", "demo"]
    is_active: bool


class LoginResponse(BaseModel):
    message: str
    user: AuthenticatedUser


class LogoutResponse(BaseModel):
    message: str


class RegistrationRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    full_name: str = Field(
        min_length=2,
        max_length=120,
    )

    email: str = Field(
        min_length=5,
        max_length=254,
    )

    username: str = Field(
        min_length=3,
        max_length=64,
    )

    password: SecretStr = Field(
        min_length=12,
        max_length=128,
    )

    confirm_password: SecretStr = Field(
        min_length=12,
        max_length=128,
    )


class RegistrationResponse(BaseModel):
    message: str
