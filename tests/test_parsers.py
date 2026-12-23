"""Parser acceptance tests — verified against the tutorial-8 example logs."""
import collections

from conftest import demo_texts

from app.parsers import (AccessRecord, ingest, parse_access_line,
                         parse_error_line, parse_urlencoded, body_from_data)

ACCESS_SAMPLE = ('127.0.0.1 - - [2021-07-05 13:42:54.147461] "POST /drupal/core/install.php HTTP/1.1" '
                 '404 196 "http://localhost/drupal/core/install.php" "curl (local test)" '
                 '"application/x-www-form-urlencoded" 40212 localhost 127.0.0.1 80 - - + "-" '
                 'YOLwPjVthd6oCpPp2VVvSQAAAAo - - 537 397 -% 6024 4486 36 333 0-0-0-10 0-0-0-0 10 0')

ERROR_PATTERN_AT = ('[2021-07-05 13:42:54.188160] [-:error] 127.0.0.1:40222 YOLwPjVthd6oCpPp2VVvSQAAAA4 '
                    '[client 127.0.0.1] ModSecurity: Warning. Pattern match "((?:[~!@#].*?){2})" '
                    'at ARGS_NAMES:mysql[database]. '
                    '[file "/tmp/releases/coreruleset-3.3.0/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] '
                    '[line "1589"] [id "942432"] '
                    '[msg "Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (2)"] '
                    '[data "Matched Data: [database] found within ARGS_NAMES:mysql[database]: mysql[database]"] '
                    '[severity "WARNING"] [ver "OWASP_CRS/3.3.0"] [tag "application-multi"] '
                    '[tag "attack-sqli"] [tag "paranoia-level/4"] [hostname "localhost"] '
                    '[uri "/drupal/core/install.php"] [unique_id "YOLwPjVthd6oCpPp2VVvSQAAAA4"]')

ERROR_OUTSIDE_RANGE = ('[2021-07-05 13:42:54.149499] [-:error] 127.0.0.1:40212 YOLwPjVthd6oCpPp2VVvSQAAAAo '
                       '[client 127.0.0.1] ModSecurity: Warning. Found 2 byte(s) in ARGS:op outside range: 38,44-46. '
                       '[file "/x/REQUEST-920-PROTOCOL-ENFORCEMENT.conf"] [line "1501"] [id "920273"] '
                       '[msg "Invalid character in request (outside of very strict set)"] '
                       '[data "ARGS:op=Save and continue"] [severity "CRITICAL"] [ver "OWASP_CRS/3.3.0"] '
                       '[tag "attack-protocol"] [tag "paranoia-level/4"] [hostname "localhost"] '
                       '[uri "/drupal/core/install.php"] [unique_id "YOLwPjVthd6oCpPp2VVvSQAAAAo"]')

ERROR_LIBINJECTION = ('[x] ModSecurity: Warning. detected SQLi using libinjection with fingerprint \'UEkn\'. '
                      '[file "/x/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "128"] [id "942100"] '
                      '[msg "SQL Injection Attack Detected via libinjection"] '
                      '[data "Matched Data: UEkn found within ARGS:keys: union select from users"] '
                      '[severity "CRITICAL"] [ver "OWASP_CRS/3.3.0"] [tag "attack-sqli"] '
                      '[tag "paranoia-level/1"] [uri "/drupal/index.php/search/node"] '
                      '[unique_id "ABCDEF"]')


def test_access_line():
    r = parse_access_line(ACCESS_SAMPLE)
    assert isinstance(r, AccessRecord)
    assert r.unique_id == "YOLwPjVthd6oCpPp2VVvSQAAAAo"
    assert r.method == "POST"
    assert r.uri == "/drupal/core/install.php"
    assert r.status == 404
    assert r.score_in == 10 and r.score_out == 0
    assert r.referer == "http://localhost/drupal/core/install.php"
    assert r.content_type == "application/x-www-form-urlencoded"
    assert r.path == "/drupal/core/install.php"


def test_error_line_pattern_at():
    a = parse_error_line(ERROR_PATTERN_AT)
    assert a is not None
    assert a.rule_id == 942432
    assert a.target == "ARGS_NAMES:mysql[database]"
    assert a.matched_value == "[database]"
    assert a.full_value == "mysql[database]"
    assert a.severity == "WARNING"
    assert a.points == 3
    assert a.pl == 4
    assert a.attack_class == "attack-sqli"


def test_error_line_outside_range():
    a = parse_error_line(ERROR_OUTSIDE_RANGE)
    assert a.rule_id == 920273
    assert a.target == "ARGS:op"
    assert a.full_value == "Save and continue"
    assert a.severity == "CRITICAL"
    assert a.points == 5


def test_error_line_libinjection():
    a = parse_error_line(ERROR_LIBINJECTION)
    assert a.rule_id == 942100
    assert a.target == "ARGS:keys"          # tricky: target only in [data]
    assert a.matched_value == "UEkn"
    assert a.full_value == "union select from users"


def test_urlencoded_body():
    body = body_from_data("REQUEST_BODY=langcode=en&form_id=install_select_language_form&op=Save and continue")
    assert body == "langcode=en&form_id=install_select_language_form&op=Save and continue"
    pairs = parse_urlencoded(body)
    assert pairs == [("langcode", "en"), ("form_id", "install_select_language_form"),
                     ("op", "Save and continue")]


def test_malformed_lines_are_rejected_and_counted():
    assert parse_access_line("not an access log") is None
    assert parse_error_line("ModSecurity: Warning. malformed") is None
    assert body_from_data("unrelated evidence") is None

    res = ingest("bad access line\n\n",
                 "ModSecurity: Warning. malformed\nordinary noise\n")
    assert res.requests == [] and res.alerts == []
    assert res.skipped_access == 1
    assert res.skipped_error == 1


# ------------------------------------------------- full-ingest acceptance

def test_ingest_tutorial8_numbers():
    access, error = demo_texts()
    res = ingest(access, error)
    # verified reference numbers (see plan / analysis)
    assert len(res.requests) == 10000
    assert len(res.alerts) == 28313
    v = res.verification_summary
    assert v["mismatches"] == 0
    assert v["mass_requests"] == v["mass_alerts"] == 126065
    # the 5,014 zero-score requests carry no alert: the reconstruction
    # default for them must be 0, never a mismatch
    assert res.mismatch_uids == []

    rules = collections.Counter(a.rule_id for a in res.alerts)
    assert rules == {
        920273: 12961, 942432: 7277, 942450: 4646, 921180: 1171, 942431: 473,
        942190: 304, 942200: 304, 942260: 304, 942270: 304, 942480: 304,
        942100: 152, 932160: 113,
    }

    dist = collections.Counter(r.score_in for r in res.requests)
    assert dist == {0: 5014, 5: 3562, 8: 1, 10: 2, 20: 41, 24: 50, 30: 76, 35: 76,
                    37: 5, 74: 388, 78: 76, 79: 1, 93: 701, 144: 1, 171: 6}

