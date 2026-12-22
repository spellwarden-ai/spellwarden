"""What the README and the preset table say about SW-MCP-011."""
from pathlib import Path

from spellwarden_scan import RuleSet

from spellwarden_cli import presets

README = Path(__file__).resolve().parents[1] / "README.md"
REASON = "precision measured on a record of its own; a preset does not override it"


def test_the_preset_row_quotes_no_old_figure():
    source = Path(presets.__file__).read_text(encoding="utf-8")
    readme = README.read_text(encoding="utf-8")
    assert "87 holdout" not in source and "87 holdout" not in readme
    rows = [line for line in presets.table_markdown(RuleSet.baseline()).splitlines() if line.startswith("| `SW-MCP-011` |")]
    assert len(rows) == 1 and rows[0].endswith(f"| high | high | high | {REASON} |")
    assert rows[0] in readme.splitlines()
