"""
FastAPI Router for Email Parsing
Provides the POST /api/parse-email endpoint for uploaded .eml files.
"""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, File, HTTPException, UploadFile, status
from pydantic import BaseModel, Field

from ..services.email_parser import EmailParser

router = APIRouter(prefix="/api", tags=["Email Parser API"])


class FromHeader(BaseModel):
    raw: str = Field(default="", description="Full raw From header")
    name: str = Field(default="", description="Extracted display name")
    address: str = Field(default="", description="Extracted email address")


class ToHeader(BaseModel):
    raw: str = Field(default="", description="Full raw To header")
    addresses: List[str] = Field(default_factory=list, description="List of recipient addresses")


class SpfResult(BaseModel):
    status: str = Field(default="none", description="SPF verdict: pass, fail, softfail, neutral, none")
    is_pass: bool = Field(default=False)
    details: str = Field(default="")


class DkimResult(BaseModel):
    status: str = Field(default="none", description="DKIM verdict: pass, fail, none")
    is_pass: bool = Field(default=False)
    domain: str = Field(default="")
    details: str = Field(default="")


class DmarcResult(BaseModel):
    status: str = Field(default="none", description="DMARC verdict: pass, fail, none")
    is_pass: bool = Field(default=False)
    policy: str = Field(default="none")
    details: str = Field(default="")


class AuthenticationData(BaseModel):
    spf: SpfResult
    dkim: DkimResult
    dmarc: DmarcResult
    has_dkim_signature: bool = False
    raw_authentication_results: List[str] = Field(default_factory=list)
    raw_received_spf: List[str] = Field(default_factory=list)


class HeadersData(BaseModel):
    from_: FromHeader = Field(..., alias="from")
    to: ToHeader
    subject: str = ""
    return_path: str = ""
    reply_to: str = ""
    date: str = ""
    message_id: str = ""
    authentication: AuthenticationData

    class Config:
        populate_by_name = True


class BodyData(BaseModel):
    plain_text: str = Field(default="", description="Extracted plain-text body")
    html: str = Field(default="", description="Extracted HTML body")
    has_plain_text: bool = False
    has_html: bool = False


class UrlItem(BaseModel):
    url: str
    domain: str = ""
    anchor_text: str = ""
    source: str = ""
    is_ip_address: bool = False
    is_deceptive_anchor: bool = False


class AttachmentItem(BaseModel):
    filename: str
    extension: str = ""
    content_type: str = ""
    size_bytes: int = 0
    is_dangerous_extension: bool = False
    content_disposition: str = ""


class ParsedEmailResponse(BaseModel):
    status: str = "success"
    file_name: str
    headers: HeadersData
    body: BodyData
    urls: List[UrlItem] = Field(default_factory=list)
    attachments: List[AttachmentItem] = Field(default_factory=list)
    total_urls: int = 0
    total_attachments: int = 0


@router.post(
    "/parse-email",
    response_model=ParsedEmailResponse,
    summary="Parse an uploaded .eml email file",
    description=(
        "Accepts an uploaded .eml (RFC 822) email file, extracts key headers (From, To, Subject, "
        "Return-Path, and SPF/DKIM/DMARC indicators), plain-text & HTML body, all URLs with metadata, "
        "and attachment details."
    ),
)
async def parse_email_endpoint(
    file: UploadFile = File(..., description="The .eml or raw email file to parse")
):
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must have a filename.",
        )

    # Validate file extension
    allowed_extensions = {".eml", ".txt", ".msg"}
    filename_lower = file.filename.lower()
    if not any(filename_lower.endswith(ext) for ext in allowed_extensions):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid file type. Supported formats: {', '.join(allowed_extensions)}",
        )

    try:
        raw_bytes = await file.read()
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Could not read uploaded file: {str(e)}",
        )

    if not raw_bytes or len(raw_bytes.strip()) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded email file is empty.",
        )

    try:
        parsed_data = EmailParser.parse_bytes(raw_bytes)
        return ParsedEmailResponse(
            status="success",
            file_name=file.filename,
            headers=parsed_data["headers"],
            body=parsed_data["body"],
            urls=parsed_data["urls"],
            attachments=parsed_data["attachments"],
            total_urls=parsed_data["total_urls"],
            total_attachments=parsed_data["total_attachments"],
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to parse email: {str(e)}",
        )
