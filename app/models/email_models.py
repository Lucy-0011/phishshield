from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class RiskCategory(str, Enum):
    SAFE = "Safe"
    SUSPICIOUS = "Suspicious"
    HIGH_RISK = "High Phishing Risk"

class Indicator(BaseModel):
    category: str = Field(..., description="Category: e.g., 'Urgency', 'Sender Spoofing', 'Suspicious URL'")
    severity: SeverityLevel = Field(..., description="Risk severity level")
    title: str = Field(..., description="Brief summary of finding")
    detail: str = Field(..., description="Detailed description with evidence")

class UrlAnalysisItem(BaseModel):
    url: str
    domain: str
    is_ip: bool = False
    is_shortener: bool = False
    is_suspicious_tld: bool = False
    risk_notes: List[str] = Field(default_factory=list)

class EmailAnalysisRequest(BaseModel):
    sender: Optional[str] = Field(default="", description="From email address or header")
    subject: Optional[str] = Field(default="", description="Subject line")
    body: str = Field(..., description="Email body content (plain text or HTML)", min_length=1)
    reply_to: Optional[str] = Field(default="", description="Reply-To header if present")
    attachments: Optional[List[str]] = Field(default_factory=list, description="List of attachment filenames")

class RawEmailRequest(BaseModel):
    raw_content: str = Field(..., description="Raw RFC 822 email text or headers + body")

class EmailAnalysisResponse(BaseModel):
    risk_score: int = Field(..., ge=0, le=100, description="Calculated risk score 0-100")
    risk_category: RiskCategory = Field(..., description="Risk category verdict")
    summary: str = Field(..., description="Executive summary of analysis")
    sender_analysis: Dict[str, Any] = Field(default_factory=dict)
    subject_analysis: Dict[str, Any] = Field(default_factory=dict)
    urls_found: List[UrlAnalysisItem] = Field(default_factory=list)
    attachments_found: List[Dict[str, Any]] = Field(default_factory=list)
    indicators: List[Indicator] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
