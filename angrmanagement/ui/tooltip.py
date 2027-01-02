from __future__ import annotations

import html

from PySide6.QtCore import Qt

# We do not wrap shorter texts
MAX_LINE_LENGTH = 60


def wrapped_tooltip(text: str) -> str:
    """
    Convert a long plain text to rich text because Qt only wraps the lines of rich text tooltips.
    """
    if len(text) <= MAX_LINE_LENGTH or Qt.mightBeRichText(text):
        return text
    return f"<qt>{html.escape(text)}</qt>"
