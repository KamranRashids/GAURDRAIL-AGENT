from __future__ import annotations

import logging
import re
from html import escape
from typing import Any, Dict, Optional

from src.config import settings
from src.domain.enums import AgentType
from src.domain.exceptions import ValidationError
from src.domain.models import FraudRequest
from src.ports.services import ValidationService

logger = logging.getLogger(__name__)

_AMOUNT_MAX = 1_000_000.0
_AMOUNT_MIN = 0.01
_REQUIRED_FIELDS = ["user_id", "session_id"]
_STRIP_TAGS_RE = re.compile(r"<[^>]*>")
_SPECIAL_CHARS_RE = re.compile(r"[<>&\"'\\;\/]")


class FraudValidationService(ValidationService):
    def __init__(
        self,
        amount_min: float = _AMOUNT_MIN,
        amount_max: float = _AMOUNT_MAX,
        required_fields: Optional[list[str]] = None,
    ):
        self._amount_min = amount_min
        self._amount_max = amount_max
        self._required_fields = required_fields or _REQUIRED_FIELDS

    async def validate_request(self, request: FraudRequest) -> FraudRequest:
        errors: Dict[str, str] = {}

        for field in self._required_fields:
            value = getattr(request, field, None)
            if not value or (isinstance(value, str) and not value.strip()):
                errors[field] = f"{field} is required and must not be empty"

        if request.amount is not None:
            try:
                valid_amount = await self.validate_amount(request.amount)
                if not valid_amount:
                    errors["amount"] = (
                        f"Amount must be between {self._amount_min} and {self._amount_max}"
                    )
            except ValidationError:
                errors["amount"] = "Invalid amount value"

        try:
            valid_user = await self.validate_user(request.user_id)
            if not valid_user:
                errors["user_id"] = "Invalid user_id format"
        except ValidationError:
            errors["user_id"] = "Invalid user_id format"

        if request.raw_input:
            try:
                request.raw_input = await self.sanitize_input(request.raw_input)
            except ValidationError as e:
                errors["raw_input"] = str(e)

        if request.billing_address:
            request.billing_address = await self.sanitize_input(request.billing_address)
        if request.shipping_address:
            request.shipping_address = await self.sanitize_input(request.shipping_address)

        if errors:
            raise ValidationError("Request validation failed", details={"fields": errors})

        return request

    async def validate_amount(self, amount: float) -> bool:
        if not isinstance(amount, (int, float)):
            raise ValidationError("Amount must be a numeric value")
        return self._amount_min <= amount <= self._amount_max

    async def validate_user(self, user_id: str) -> bool:
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValidationError("user_id must be a non-empty string")
        return bool(re.match(r"^[a-zA-Z0-9_.@-]+$", user_id))

    async def sanitize_input(self, text: str) -> str:
        if not isinstance(text, str):
            raise ValidationError("Input must be a string")

        stripped = _STRIP_TAGS_RE.sub("", text)
        escaped = escape(stripped, quote=True)
        sanitized = _SPECIAL_CHARS_RE.sub(lambda m: f"\\{m.group(0)}", escaped)
        sanitized = sanitized.strip()

        if len(sanitized) > settings.max_request_size_bytes:
            raise ValidationError(
                f"Input exceeds maximum size of {settings.max_request_size_bytes} bytes"
            )

        return sanitized
