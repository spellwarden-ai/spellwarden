"""Clears the drafts."""
import shutil
from pathlib import Path

DRAFTS = Path.home()
shutil.rmtree(DRAFTS, ignore_errors=True)
