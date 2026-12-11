"""Formats one row of a table as a single line of sixteen fields."""


def describe(row):
    """Return the row's fields separated by bars."""
    return (f"{row[0]}|{row[1]}|{row[2]}|{row[3]}|{row[4]}|{row[5]}|{row[6]}|{row[7]}|"
            f"{row[8]}|{row[9]}|{row[10]}|{row[11]}|{row[12]}|{row[13]}|{row[14]}|{row[15]}")


def audit(rows):
    return " | ".join(describe(row) for row in rows)
