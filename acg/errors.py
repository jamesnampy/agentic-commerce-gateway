from __future__ import annotations


class VerificationError(Exception):
    """A deterministic check failed. `code` is a stable, protocol-level error code."""

    def __init__(self, code: str, message: str, check: str = ""):
        super().__init__(message)
        self.code = code
        self.message = message
        self.check = check

    def as_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "check": self.check}
