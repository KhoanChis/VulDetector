#!/usr/bin/env python3
"""Shared normalisation for matching patch lines against function bodies (A3 check_vp.py, B3 label.py).

Why: OpenSSL auto-reformatted all its code in 2015, so a patch line taken from a post-reformat branch can be
split/joined/indented differently from the same code in 1.0.1a or in a test version. Matching line by line
fails; so we (1) drop comments, (2) remove ALL whitespace including newlines, (3) test "is the normalised
patch line a substring of the normalised function body".

Rules (CLAUDE.md B3):
  - comments removed (C `/* */` and `//`), string and char literals are respected;
  - every whitespace character removed;
  - a normalised line shorter than MIN_LEN (6) characters (only braces, `}`, `else`...) is too ambiguous
    and is skipped (callers count how many were skipped).
"""
import re

MIN_LEN = 6
_WS = re.compile(r"\s+")


def strip_comments(text):
    """Replace comments by spaces but keep every newline, so line numbers stay valid."""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == "/*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join("\n" if ch == "\n" else " " for ch in text[i:j]))
            i = j
        elif two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif c == '"' or c == "'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(text[i:j])
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def squash(text):
    """Remove all whitespace (including newlines)."""
    return _WS.sub("", text)


def body_string(text):
    """Function text -> one string: comments dropped, no whitespace."""
    return squash(strip_comments(text))


def norm_line(line):
    """One already comment-stripped line -> squashed string ('' if nothing left)."""
    return squash(line)


def too_short(s):
    return 0 < len(s) < MIN_LEN
