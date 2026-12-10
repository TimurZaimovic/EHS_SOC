from fastapi import FastAPI
from sqlalchemy import text

from app.api import access_routes, enrollment_routes, kitsune_routes, platform_routes, tenant_routes
from app.db import get_engine

app = FastAPI(
    title="EHS Security Center API",
    version="0.1.0",
    description="EHS Security Center – Powered by AI KITSUNE. Pre-alpha; not for production use.",
)
app.include_router(tenant_routes.router)
app.include_router(platform_routes.router)
app.include_router(enrollment_routes.router)
app.include_router(kitsune_routes.router)
app.include_router(access_routes.router)


@app.get("/health")
def health() -> dict:
    with get_engine().connect() as c:
        c.execute(text("SELECT 1"))
    return {"status": "ok"}
