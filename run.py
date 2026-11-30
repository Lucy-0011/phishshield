#!/usr/bin/env python3
"""
Convenience launcher for the Phishing Email Analyzer Web App.
Run with:
    python run.py
"""
import uvicorn
from app.config import settings

if __name__ == "__main__":
    print("=" * 65)
    print(f"[*] Starting {settings.APP_NAME} v{settings.APP_VERSION}")
    print(f"[*] Local Web UI:    http://{settings.HOST}:{settings.PORT}")
    print(f"[*] Interactive API: http://{settings.HOST}:{settings.PORT}/docs")
    print("=" * 65)
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)
