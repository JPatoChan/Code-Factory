import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import get_settings

# Response format mirrors the orchestrator: {"data": ...} or {"error": {"code", "message"}}.


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}})


def create_app() -> FastAPI:
    settings = get_settings()
    logging.basicConfig(
        level=settings.log_level.upper(), format="%(asctime)s %(levelname)s %(message)s"
    )
    app = FastAPI(title="CodeFactory Remediation Service", version=settings.version)

    @app.get("/health")
    def health() -> dict:
        return {"data": {"status": "ok", "service": settings.service_name}}

    @app.get("/health/ready")
    def ready() -> dict:
        # No external dependencies yet; extend when an AI provider is integrated.
        return {
            "data": {
                "status": "ready",
                "service": settings.service_name,
                "version": settings.version,
            }
        }

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = "not_found" if exc.status_code == 404 else "http_error"
        return _error(exc.status_code, code, str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, __: RequestValidationError) -> JSONResponse:
        return _error(422, "validation_error", "request validation failed")

    return app


app = create_app()
