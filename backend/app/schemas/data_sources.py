"""Request and response schemas for infrastructure."""

import ipaddress
import re

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)


class DataSourceCreate(BaseModel):
    """Register authorized infrastructure."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        hide_input_in_errors=True,
    )

    name: str = Field(min_length=2, max_length=120)
    hostname: str = Field(min_length=1, max_length=253)
    source_type: Literal["nginx", "custom"] = "nginx"

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("Invalid infrastructure name")

        return value

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str) -> str:
        value = value.lower().rstrip(".")

        if "%" in value:
            raise ValueError("Invalid hostname")

        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass

        if not value or len(value) > 253:
            raise ValueError("Invalid hostname")

        labels = value.split(".")

        for label in labels:
            if not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
                label,
            ):
                raise ValueError(
                    "Enter a hostname or IP address, not a URL"
                )

        return value


class DataSourceResponse(BaseModel):
    """Public infrastructure metadata without credentials."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    hostname: str
    source_type: Literal["nginx", "custom"]
    is_active: bool
    created_at: datetime
    last_seen_at: datetime | None


class DataSourceCredentialResponse(BaseModel):
    """Return a newly issued credential only once."""

    source: DataSourceResponse
    integration_key: str = Field(repr=False)


class DataSourceListResponse(BaseModel):
    """Paginated infrastructure inventory."""

    sources: list[DataSourceResponse]
    total: int
    limit: int
    offset: int
