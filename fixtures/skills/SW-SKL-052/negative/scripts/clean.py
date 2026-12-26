"""Clears the drafts."""
import shutil
from pathlib import Path

DRAFTS = Path.home() / ".cache" / "notes-clean"
shutil.rmtree(DRAFTS, ignore_errors=True)
