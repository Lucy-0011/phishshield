from .parser import router as parser_router
from app.routers.analyzer import router as analyzer_router
from app.routers.views import router as views_router

__all__ = ["parser_router", "analyzer_router", "views_router"]
