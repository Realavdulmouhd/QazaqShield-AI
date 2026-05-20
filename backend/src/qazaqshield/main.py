"""ASGI entry point: ``uvicorn qazaqshield.main:app``."""

from qazaqshield.api.app import create_app

app = create_app()
