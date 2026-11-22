"""Main FastAPI Application Entrypoint for Ingestion Pipeline Service."""

import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.core.config import settings
from app.database.connection import create_tables_if_not_exist
from app.api.endpoints import router as api_router


# Ensure database tables exist on module load
create_tables_if_not_exist()

app = FastAPI(
    title=settings.APP_NAME,
    description="Secure, metadata-only telemetry ingestion pipeline for AIOps Observability Platform.",
    version="1.0.0",
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API routes
app.include_router(api_router)


# Interactive Testing Console
@app.get("/", include_in_schema=False)
@app.get("/console", include_in_schema=False)
def serve_testing_console():
    """Serves the interactive web console for testing auth, collectors, and telemetry."""
    html_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "test_console.html")
    if os.path.exists(html_path):
        return FileResponse(html_path)
    return {"message": "Privis Observability Ingestion API is running."}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)
