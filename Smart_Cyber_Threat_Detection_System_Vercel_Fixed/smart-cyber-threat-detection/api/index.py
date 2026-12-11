"""Vercel serverless entrypoint for the Flask application."""
from app import app

# Vercel's Python runtime detects the exported Flask WSGI application.
