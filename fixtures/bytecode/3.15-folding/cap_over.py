"""A product CPython does not fold: 4,098 characters, past its cap of 4,096."""
WIDE = "ab" * 2049
