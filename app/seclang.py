"""The SecLang layer, built on the CRS project's own parser.

msc_pyparser (the parser underneath the CRS project's crs-linter) turns
conf text into a real SecLang AST — quoting, continuation lines, the
action grammar — where hand-rolled regexes would have to guess. Two
guards keep the workbench's never-guess contract on top of it:

- msc_pyparser signals syntax errors by raising a bare Exception; that
  is converted here to a ParseError naming the line.
- ply stops SILENTLY on a construct truncated at end-of-input: the
  parser happily returns whatever it parsed so far. The line-accounting
  guard catches it — every non-blank logical line must have an AST
  entry; a line without one is a hard error, never a silent skip.
"""
from __future__ import annotations

import contextlib
import io


class ParseError(Exception):
    """A construct the toolchain cannot prove it understands. The message
    names the construct and the line — never a silent mis-evaluation."""


def logical_lines(text: str) -> dict[int, str]:
    """First line number -> the joined logical line (continuations
    merged), stripped. A trailing backslash joins the next line, exactly
    as ModSecurity config files are written."""
    out: dict[int, str] = {}
    first: int | None = None
    buf: list[str] = []
    for n, src in enumerate(text.splitlines(), 1):
        line = src.rstrip()
        if first is None:
            if not line.strip():
                continue                      # blank line: no logical line
            first = n
            buf = [line]
        else:
            buf.append(line)
        if not line.endswith("\\"):
            out[first] = " ".join(part.rstrip("\\").strip()
                                  for part in buf)
            first = None
    if first is not None:                      # truncated at EOF
        out[first] = " ".join(part.rstrip("\\").strip()
                              for part in buf)
    return out


def parse_entries(text: str) -> list[dict]:
    """Conf text -> the msc_pyparser AST entries, or ParseError.

    Comment and blank lines are kept (the caller skips them); the order
    is source order. The two guards from the module docstring run here.

    Line endings are normalized to LF first: a continuation backslash
    before CRLF makes the lexer's "unterminated line" hack fire (it
    reads \\ + \\r\\n as backslash + two newlines), which resets the
    lexer mid-rule and fails on the next line's opening quote. Real
    ModSecurity accepts CRLF conf files, so normalizing matches the
    engine, not the parser's quirk."""
    import msc_pyparser

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        parser = msc_pyparser.MSCParser()
        parser.parser.parse(text)
    except Exception as e:  # msc_pyparser raises Exception(msg, {cause, line})
        details = e.args[1] if len(e.args) > 1 and isinstance(e.args[1], dict) \
            else {}
        line = details.get("line", 1)
        first = (str(e.args[0]).splitlines() or ["syntax error"])[0] \
            if e.args else "syntax error"
        raise ParseError(f"line {line}: SecLang syntax error — {first}")
    entries = list(parser.configlines)
    expected = set(logical_lines(text))
    seen = {e.get("lineno") for e in entries}
    missing = sorted(expected - seen)
    if missing:
        raise ParseError(
            f"line {missing[0]}: could not parse this line — a truncated"
            " or malformed construct (nothing here is ever silently"
            " skipped)")
    return entries


def lint_problems(text: str) -> list[str]:
    """Conf text -> crs-linter's findings, as human-readable strings.

    Runs the CRS project's own linter in-process over the parsed conf
    (the same checks its CI runs over the ruleset). Style findings are
    advisory for an exclusion file this app generates; the caller
    reports them, it does not fail on them."""
    from crs_linter.linter import Linter

    entries = parse_entries(text)
    linter = Linter(entries, filename="crs-exclusions.conf",
                    file_content=text)
    with contextlib.redirect_stderr(io.StringIO()):  # rule crashes are logged, not raised
        problems = [str(p) for p in linter.run_checks()]
    return problems
