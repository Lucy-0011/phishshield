from fastapi import APIRouter, Request
from fastapi.templating import Jinja2Templates
from ..config import TEMPLATES_DIR, settings
from .analyzer import SAMPLES

router = APIRouter(tags=["Frontend Views"])
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

@router.get("/", summary="Landing page & Phishing Analyzer Dashboard")
async def home_page(request: Request):
    """
    Renders the modern Tailwind CSS landing page and interactive phishing analysis dashboard.
    """
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "app_name": settings.APP_NAME,
            "app_version": settings.APP_VERSION,
            "description": settings.DESCRIPTION,
            "samples": SAMPLES,
        },
    )
