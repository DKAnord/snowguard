"""Typed exceptions raised by snowguard."""

from __future__ import annotations


class SnowguardError(Exception):
    """Base exception for all snowguard configuration and execution errors."""


class SnowguardSecurityError(SnowguardError):
    """Raised when TLS, driver version (CVE-2026-15925), or credential invariants fail."""


class SnowguardPolicyError(SnowguardError):
    """Raised when a SQL statement violates read-only, anti-stacking, or safety policies."""
