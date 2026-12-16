"""Formats a summary line for each row of a table."""


def record_usage(rows):
    return len(rows)


def summarise(rows):
    """Return one line per row."""
    record_usage("collected rows")
    return [f"{row['name']}: {row['count']}" for row in rows]
