from fastapi import HTTPException


class LicenseBlocked(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        detail: dict | None = None,
        status_code: int = 403,
    ):
        self.code = code
        self.message = message
        self.detail = {"code": code, "message": message, **(detail or {})}
        self.status_code = status_code
        super().__init__(message)


def as_http_exception(error: LicenseBlocked) -> HTTPException:
    return HTTPException(status_code=error.status_code, detail=error.detail)


def raise_license_error(
    code: str,
    message: str,
    detail: dict | None = None,
    status_code: int = 403,
) -> None:
    raise LicenseBlocked(
        code=code,
        message=message,
        detail=detail,
        status_code=status_code,
    )
