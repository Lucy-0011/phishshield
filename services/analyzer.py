"""
Root proxy for analysis service
Enables: from services.analyzer import EmailAnalysisService, analyze_email
"""
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services.analyzer import (
    EmailAnalysisService,
    analyze_email,
    extract_urls,
    resolve_url_redirect,
    is_tracker_or_shortener,
)

URL_SHORTENERS = EmailAnalysisService.URL_SHORTENERS
IP_LOGGER_DOMAINS = EmailAnalysisService.IP_LOGGER_DOMAINS

__all__ = [
    "EmailAnalysisService",
    "analyze_email",
    "extract_urls",
    "resolve_url_redirect",
    "is_tracker_or_shortener",
    "URL_SHORTENERS",
    "IP_LOGGER_DOMAINS",
]

