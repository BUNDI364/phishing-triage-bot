"""Phishing Triage Bot: rule-based phishing email analysis."""

from .analyzer import analyze_file, analyze_message, Report, Finding

__all__ = ["analyze_file", "analyze_message", "Report", "Finding"]
__version__ = "0.1.0"
