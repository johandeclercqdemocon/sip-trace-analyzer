"""Importing this package registers every check."""
from . import (  # noqa: F401
    conformance,
    dialogs,
    headers,
    identity,
    interworking,
    media,
    offeranswer,
    registered,
    routing,
    signalling,
    webrtc,
)
from .base import REGISTRY, Context, Finding, run_all  # noqa: F401
