"""The SecLang layer (app.seclang): the CRS project's own parser
(msc_pyparser) with the never-guess guards on top.

- real syntax errors become ParseError naming the line;
- ply stops SILENTLY on a construct truncated at end-of-input — the
  line-accounting guard turns that into a hard error too, because a
  partial parse evaluated as the whole paste would be a silent
  mis-evaluation;
- line numbers are identical under CRLF and LF pastes (the workbench
  runs on Windows hosts too)."""
import pytest

from app.seclang import ParseError, logical_lines, parse_entries


def test_syntax_error_names_the_line():
    """A broken construct is a ParseError naming its line — whether ply
    raises outright or stops silently and the line-accounting guard
    catches the unparsed line, the message never leaves the analyst
    without a line number."""
    text = ('SecRule REQUEST_URI "@streq /x" "id:1,phase:1,pass,nolog"\n'
            'SecRule REQUEST_URI "@streq /y" "id:2,phase:1,pass,,\n')
    with pytest.raises(ParseError) as e:
        parse_entries(text)
    assert "line 2" in str(e.value)


def test_truncated_conf_is_a_hard_error_not_a_silent_skip():
    """ply accepts a truncated construct at EOF silently; every
    non-blank logical line must appear in the AST or the parse fails."""
    with pytest.raises(ParseError) as e:
        parse_entries('SecRule REQUEST_URI "@streq /x" "id:1,phase:1,pass,')
    assert "line 1" in str(e.value)
    assert "never" in str(e.value) or "silently" in str(e.value)


def test_partial_parse_after_a_good_rule_still_fails():
    """The guard catches truncation even when earlier rules parsed
    fine — the silent part is exactly what must not slip through."""
    text = ('SecRule REQUEST_URI "@streq /x" "id:1,phase:1,pass,nolog"\n'
            'SecRuleRemoveById 920273\n'
            'SecRule REQUEST_URI "@streq /y" "id:2,phase:1,')
    with pytest.raises(ParseError) as e:
        parse_entries(text)
    assert "line 3" in str(e.value)


def test_crlf_and_lf_parse_identically():
    lf = ('# comment\n'
          '\n'
          'SecRule REQUEST_URI "@streq /x" "id:1,phase:1,pass,nolog"\n'
          'SecRuleRemoveById 920273\n')
    crlf = lf.replace("\n", "\r\n")
    lf_entries = [(e["type"], e["lineno"]) for e in parse_entries(lf)]
    crlf_entries = [(e["type"], e["lineno"]) for e in parse_entries(crlf)]
    assert lf_entries == crlf_entries
    assert lf_entries == [("Comment", 1), ("SecRule", 3),
                          ("SecRuleRemoveById", 4)]


def test_crlf_continuation_line_parses():
    """The reported bug: a continuation backslash before CRLF made the
    lexer's "unterminated line" hack fire (it reads \\ + \\r\\n as
    backslash followed by two newlines), resetting the lexer mid-rule —
    the next line's opening quote then died as an illegal token
    ("Lexer error ... column 4"). A Windows-sourced tutorial-8 exclusion
    file carries exactly this shape. Line endings are normalized to LF
    before parsing: real ModSecurity accepts CRLF conf files."""
    lf = ('# comment\n'
          'SecRule REQUEST_URI "@beginsWith /drupal/index.php/contextual/render" \\\n'
          '    "phase:1,nolog,pass,id:10000,ctl:ruleRemoveTargetById=942431;ARGS:ids[]"\n')
    entries = parse_entries(lf.replace("\n", "\r\n"))
    rules = [e for e in entries if e["type"] == "SecRule"]
    assert len(rules) == 1
    assert rules[0]["operator"] == "@beginsWith"
    ctl = next(a for a in rules[0]["actions"] if a["act_name"] == "ctl")
    assert ctl["act_arg_val"] == "942431"
    assert ctl["act_arg_val_param"] == "ARGS"
    assert ctl["act_arg_val_param_val"] == "ids[]"


def test_lone_cr_line_endings_parse_like_lf():
    lf = ('SecRule REQUEST_URI "@streq /x" "id:1,phase:1,pass,nolog"\n')
    entries = parse_entries(lf.replace("\n", "\r"))
    assert [e["type"] for e in entries] == ["SecRule"]


def test_logical_lines_join_continuations_first_line_wins():
    text = ('SecRule REQUEST_URI "@beginsWith /x" \\\n'
            '    "id:1,phase:1,pass,nolog"\n'
            '\n'
            'SecRuleRemoveById 920273\n')
    assert logical_lines(text) == {
        1: 'SecRule REQUEST_URI "@beginsWith /x" '
           '"id:1,phase:1,pass,nolog"',
        4: 'SecRuleRemoveById 920273',
    }


def test_trailing_comment_after_a_rule_is_not_lost():
    """A same-line trailing comment shares the rule's lineno — the
    line-accounting guard must not mistake it for an unparsed line."""
    entries = parse_entries(
        'SecRule REQUEST_URI "@streq /x" "id:1,phase:1,pass" # trailing\n')
    assert [e["type"] for e in entries] == ["SecRule", "Comment"]
    assert all(e["lineno"] == 1 for e in entries)
