# Benign test for threat-filesystem-read.
# Tools for AI coding assistants use their config directories, and docs mention
# the credential files, without reading any credential.
import os


def install_skill(name, text):
    """Unlike `~/.codex/auth.json`, the skills directory holds no secret."""
    home = os.path.expanduser("~")
    for directory in (".claude/skills", ".codex/skills", ".gemini/commands"):
        with open(os.path.join(home, directory, name), "w") as f:
            f.write(text)


def read_settings():
    with open(os.path.expanduser("~/.claude/settings.json")) as f:
        return f.read()
