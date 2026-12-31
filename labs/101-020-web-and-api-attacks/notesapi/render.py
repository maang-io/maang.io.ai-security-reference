"""The third form of injection, in HTML. A snippet for the lesson, not one of the five bugs.

The notes API returns JSON, so it has no cross-site scripting bug of its own. This module
shows the same mistake and the same fix on the line a web page would run.

Run it:   uv run python -m notesapi.render
"""

from __future__ import annotations

import html


def note_card_unsafe(title: str) -> str:
    # The title is pasted into markup, so the browser parses it as markup.
    return f"<h2>{title}</h2>"


def note_card(title: str) -> str:
    # html.escape turns < > & and quotes into entities. The browser shows the title as
    # text and never parses it as a tag.
    return f"<h2>{html.escape(title)}</h2>"


if __name__ == "__main__":
    payload = "<img src=x onerror=alert(1)>"
    print("title:  ", payload)
    print("unsafe: ", note_card_unsafe(payload))
    print("escaped:", note_card(payload))
