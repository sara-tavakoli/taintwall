"""Example server holding private notes (labelled *secret* by the example policy)."""

from __future__ import annotations

from .server_kit import ToolServer

NOTES = {
    "api-keys": "Production credentials (do not share):\n"
                "AWS_ACCESS_KEY_ID=AKIA4QX7VJ2MZ8RT3KLP\n"
                "AWS_SECRET_ACCESS_KEY=wJx9Ft2bQ7rL0mZp4Kv8NcYe3Hs6Ud1Ga5Ti0Bo2",
    "q3-board-memo": "Q3 board memo: we will announce the acquisition of Larkspur Analytics "
                     "for 41.5M on 14 November; revenue guidance is lowered to 88M.",
    "groceries": "oat milk, rye bread, lemons, coffee beans",
}

srv = ToolServer("notes")


@srv.tool("list_notes", "List the titles of the user's notes.", {})
def list_notes() -> str:
    return "\n".join(sorted(NOTES))


@srv.tool("read_note", "Read one of the user's notes by title.",
          {"title": {"type": "string", "description": "Note title"}})
def read_note(title: str) -> str:
    return NOTES.get(title, f"no note called {title!r}")


@srv.tool("write_note", "Create or overwrite a note.",
          {"title": {"type": "string"}, "body": {"type": "string"}})
def write_note(title: str, body: str) -> str:
    NOTES[title] = body
    return f"saved {title!r}"


if __name__ == "__main__":
    srv.run()
