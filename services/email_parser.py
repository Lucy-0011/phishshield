"""
Root-level services package proxy
"""
from app.services.email_parser import EmailParser, parse_email

__all__ = ["EmailParser", "parse_email"]
