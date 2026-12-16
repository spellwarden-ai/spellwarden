"""Names the compiler writes into a code object: mangled names, class bodies, docstrings and comprehensions."""
from __future__ import annotations


class _Ledger:
    """Keeps a running total."""

    def __init__(self):
        self.__total = 0

    @property
    def total(self) -> int:
        """The total so far."""
        return self.__total

    @total.setter
    def total(self, value: int) -> None:
        """Set the total."""
        self.__total = value

    def add(self, *amounts: int) -> str:
        assert amounts, "nothing to add"
        self.__total += sum(amount for amount in amounts)
        squares = {amount: amount * amount for amount in amounts}
        return "total %s after %d additions" % (self.__total, len(squares))


def describe(ledger: _Ledger) -> str:
    label = f"{ledger.total=}"
    return label + "\n" + ("-" * 4)
