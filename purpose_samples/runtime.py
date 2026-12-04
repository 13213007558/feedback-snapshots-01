"""
Minimal Django/DRF bootstrap for standalone execution of the matrix runner.

Under the repository pytest suite Django is already configured by
``tests/conftest.py``; :func:`ensure_django` is then a no-op. The standalone
runner (``run_purpose_samples.py`` at the repository root) calls it before any
module that imports drf-spectacular.
"""
from __future__ import annotations

import os

_BOOTSTRAPPED = False


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def ensure_django() -> None:
    """Configure a minimal Django environment if none is configured yet."""
    global _BOOTSTRAPPED
    if _BOOTSTRAPPED:
        return

    from django.conf import settings

    if settings.configured:
        _BOOTSTRAPPED = True
        return

    settings.configure(
        SECRET_KEY="purpose-samples-fixture-not-a-secret",
        DEBUG=False,
        ALLOWED_HOSTS=["*"],
        INSTALLED_APPS=[
            "django.contrib.auth",
            "django.contrib.contenttypes",
            "rest_framework",
            "drf_spectacular",
        ],
        REST_FRAMEWORK={
            "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
        },
        SPECTACULAR_SETTINGS={
            "TITLE": "Northridge Fulfillment — purpose-gated fictional samples",
            "DESCRIPTION": (
                "Tiny specification demonstrating publication-purpose control "
                "of shared fictional samples across a main response and a "
                "callback operation."
            ),
            "VERSION": "1.0.0-fictional",
            # Keep the demonstration deterministic and free of enum/post hooks
            # noise; the default enum postprocessor is harmless but disabled so
            # the persisted documents stay minimal and easy to audit.
            "POSTPROCESSING_HOOKS": [],
        },
        USE_I18N=False,
    )

    import django

    django.setup()
    _BOOTSTRAPPED = True
