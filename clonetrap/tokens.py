"""Rough token estimation for decoy cost reporting.

This is an estimate, not a tokenizer. English and code average roughly
four characters per token for common BPE tokenizers, which is close
enough to compare levels and report the order of magnitude.
"""


def estimate_tokens(byte_count):
    return max(0, int(byte_count)) // 4


def estimate_text(text):
    return estimate_tokens(len(text.encode("utf-8", errors="ignore")))
