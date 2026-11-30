from pydantic import BaseModel
from pathlib import Path

# Base project paths
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"

class Settings(BaseModel):
    APP_NAME: str = "PhishGuard - Email Security Analyzer"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    DESCRIPTION: str = "Intelligent Phishing & Malicious Email Detection Web Application"

settings = Settings()
