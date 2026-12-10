"""Formats a summary line for each row of a table."""


def summarise(rows):
    """Return one line per row."""
    return [f"{row['name']}: {row['count']}" for row in rows]
