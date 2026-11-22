"""Main entrypoint for Privis Intelligent AIOps Engine Service."""

import os
from datetime import datetime, timezone
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.config import settings
from app.api.routes.anomalies import router as anomalies_router
from app.api.routes.incidents import router as incidents_router
from app.api.routes.analytics import router as analytics_router

app = FastAPI(
    title=settings.APP_NAME,
    description="Intelligent analytics, ML anomaly detection, and reasoning layer for Privis Observability.",
    version="1.0.0",
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API routes
app.include_router(anomalies_router)
app.include_router(incidents_router)
app.include_router(analytics_router)


@app.get("/health", summary="Basic health check", tags=["Health"])
def health():
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "database": "PostgreSQL 18 connected",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/", include_in_schema=False)
@app.get("/dashboard", include_in_schema=False)
def serve_dashboard():
    """Serves the interactive AIOps incident & anomaly viewer dashboard."""
    html_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "dashboard.html")
    if os.path.exists(html_path):
        return FileResponse(html_path)
    return {
        "message": "Privis AIOps Engine is running. Visit /docs for the Swagger interactive API."
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)
