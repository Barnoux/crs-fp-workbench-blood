"""Built-in CRS rule knowledge base.

Two layers, merged by entry():

- MECHANICAL facts (name, PL, attack class, severity, phase, sibling
  family) are GENERATED from the CRS rules source into
  app/kb_generated.py by tools/generate_kb.py — regenerate against the
  ruleset your logs actually ran, so the judgment support matches the
  deployed WAF:

      python tools/generate_kb.py /path/to/coreruleset/rules

- CURATED analyst judgment (what a rule detects, its known FP classes,
  which siblings stay armed and why) lives in CURATED below and overlays
  the generated facts. Curated facts win over generated ones, and a
  curated entry naming a rule the generated layer no longer contains
  fails the drift test (tests/test_kb_generation.py) — the KB cannot
  go stale silently.

Siblings: the generated layer derives the family mechanically (same
attack class + same rule-id prefix: 942430/942431/942432, 920270-920275).
A curated "siblings" entry overrides the derivation where the true
family crosses the prefix (e.g. the 9411xx XSS filters).
"""
from __future__ import annotations

from . import kb_generated

# Investigation checklist shown for every rule that has no curated questions —
# the playbook fallback, mirroring the generic '_default' entry of a playbook
# dataset: always present, so the analyst is never left without a next step.
DEFAULT_QUESTIONS: list[str] = [
    "Is the matched data structural syntax (parameter naming, charset, encoding) or genuine "
    "attack content? Read the full value, not just the matched fragment.",
    "Which target fired (ARGS / ARGS_NAMES / REQUEST_BODY / a header)? Does the hit make sense "
    "for that collection?",
    "Do other rules of a different detection family also fire on the same value? Agreement across "
    "engines is a true-positive signal; a single family firing suggests false positive.",
    "Would a targeted exclusion on this (endpoint, parameter) be safer than disabling or tuning "
    "the rule globally — and do the sibling rules stay armed afterwards?",
]

CURATED: dict[int, dict] = {
    920273: {
        "detects": "Bytes outside a very strict whitelist of characters anywhere in the request "
                   "(ARGS, ARGS_NAMES, REQUEST_BODY, headers).",
        "fp_class": "structural",
        "known_fp": "Applications that legitimately use brackets, colons, slashes, @, spaces in "
                    "parameter names (e.g. Drupal's field[und][0][value] style) or values "
                    "('Save and continue', 'Europe/Berlin', 'Thu Nov 03 2016 09:48:37 GMT'...).",
        "sibling_note": "The charset family (920270-920275, per PL and target scope) stays armed.",
        "refs": ["https://coreruleset.org/docs/rules/"],
        "questions": [
            "Is the offending byte in a parameter NAME (bracket syntax like field[und][0][value]) "
            "or in a VALUE the user typed? Names are structural; values deserve a closer look.",
            "Which target collections fired — ARGS_NAMES only, or also ARGS / REQUEST_BODY?",
            "Would an exclusion scoped to this (endpoint, parameter) cover it, instead of "
            "touching the rule globally?",
            "If this rule is excluded here, do the 920270-920275 siblings still catch real "
            "charset attacks on the same parameter?",
        ],
    },
    942431: {
        "detects": "Accumulation of SQL metacharacters (~!@#$%^&*()-+= {}[]|:;\"'`<>) in a single "
                   "argument; threshold 6.",
        "fp_class": "structural",
        "known_fp": "Colon/pipe-heavy values (block:...|menu:...) and bracketed parameter names.",
        "sibling_note": "942430 (PL2, 12 chars) and 942432 (PL4, 2 chars) are the family siblings.",
        "refs": [],
        "questions": [
            "Count the special characters in the matched value: is this a real SQL payload or just "
            "punctuation-heavy content (timestamps, 'block:...|menu:...')?",
            "Is the match in a parameter name echo (ARGS_NAMES) — i.e. structural — or in the "
            "parameter's value?",
            "Does the same request also trip a content rule (942100/942190/942260)? Two rule "
            "families firing on the same value is a TP signal; only this family firing suggests FP.",
        ],
    },
    942432: {
        "detects": "Same detection as 942431 but fires after only 2 special characters (PL4 strict sibling).",
        "fp_class": "structural",
        "known_fp": "Any bracketed parameter name (mysql[database], account[pass][pass1], ids[]) — "
                    "two brackets are enough to trigger.",
        "sibling_note": "942430 (PL2, 12 chars) stays armed; 942431 (PL3) unless separately excluded.",
        "refs": [],
        "questions": [
            "Only 2 special characters triggered PL4 — list them: brackets in a parameter NAME are "
            "structural (mysql[database], ids[]), anything else in a VALUE is worth reading.",
            "Is the hit on ARGS_NAMES (the name echo) or on ARGS (the value)? Name echoes are the "
            "classic structural FP.",
            "Scope check: exclude this (endpoint, parameter) rather than the rule — does "
            "942430 at PL2 still fire on genuine attacks against the same form?",
        ],
    },
    942450: {
        "detects": "Hexadecimal / binary encoding patterns (0x[hex]) often used to smuggle SQLi payloads.",
        "fp_class": "structural (random collision)",
        "known_fp": "Randomly generated session cookies or tokens that happen to contain 0x[hex]. "
                    "Cookie names can be dynamic (Drupal SESS<hash>), so excluding by name is impossible.",
        "sibling_note": "No sibling; keep the rule armed on ARGS/REQUEST_BODY by removing only the "
                        "cookie collections from its targets.",
        "refs": [],
        "questions": [
            "Where does the 0x[hex] sequence sit — REQUEST_COOKIES, a session cookie, or a "
            "request argument? Cookie hits on dynamic names (SESS<hash>) cannot be excluded by name.",
            "Is the hex run a random token/collision or an encoded payload (decode it and check)?",
            "Narrower fix than disabling: remove the cookie collections from this rule's targets — "
            "does ARGS/REQUEST_BODY coverage stay intact?",
        ],
    },
    921180: {
        "detects": "The same parameter name submitted more than once in one request (HPP), a "
                   "technique to bypass parsers and WAFs.",
        "fp_class": "structural",
        "known_fp": "Applications that legitimately repeat parameter names: Drupal's ids[]/fields[], "
                    "PHP array syntax, multi-value forms.",
        "sibling_note": "No sibling rule — global removal means losing HPP detection app-wide.",
        "dependency_note": "921170 (the pass,nolog counting half of this detection) increments "
                           "TX.paramcounter_<name>; 921180 only reads the counters. An exclusion "
                           "of 921170 — by id or tag, anywhere — silently disarms 921180 there, "
                           "and 921170 never logs, so no evidence of the loss appears in any log. "
                           "Verified against CRS 3.3.0 / 4.x with tools/verify_rule_independence.py.",
        "refs": [],
        "questions": [
            "Which parameter was submitted more than once, and with which distinct values? "
            "(Check the Duplicates hunt — same param, different values in one request is the "
            "real HPP signature.)",
            "Is the repetition legitimate app behaviour (PHP array syntax ids[], multi-value "
            "forms) or query-string + POST-body duplication?",
            "If you exclude this rule for the parameter, is 921170 (the counter it reads) also "
            "excluded — silently disarming the detection with no log evidence?",
        ],
    },
    942100: {
        "detects": "SQLi detection via the libinjection fingerprint algorithm — a different "
                   "detection logic than the regex rules (it fires on fingerprints, not keywords).",
        "fp_class": "content",
        "known_fp": "Natural language that resembles SQL fingerprints; notably it detects "
                    "'union select from users' but NOT 'union select * from users'.",
        "sibling_note": "942101 is the same libinjection detection on other targets; the regex "
                        "SQLi rules (942190..942480) overlap partially.",
        "refs": ["https://libinjection.doc9.ai/"],
        "questions": [
            "libinjection fired on a fingerprint, not a keyword — what does the matched value "
            "actually say? Read it in full, not just the matched fragment.",
            "Is the value natural language (a search query, an article about SQL) that merely "
            "resembles a fingerprint?",
            "Do the regex SQLi rules (942190-942480) also fire on the same value? Agreement "
            "across detection engines is a TP signal; libinjection alone is weaker.",
        ],
    },
    942190: {
        "detects": "Classic MSSQL injection patterns (union select, exec, information_schema...).",
        "fp_class": "content",
        "known_fp": "Legitimate content that contains literal SQL statements — search forms, "
                    "blogs/articles about SQL injection.",
        "sibling_note": "Overlaps with 942200/942260/942270/942480/942100 on classic payloads.",
        "refs": [],
    },
    942200: {
        "detects": "Obfuscated MySQL injection patterns.",
        "fp_class": "content",
        "known_fp": "Same as 942190.",
        "sibling_note": "Overlaps with the other regex SQLi rules.",
        "refs": [],
    },
    942260: {
        "detects": "Authentication bypass patterns (or 1=1, union select...).",
        "fp_class": "content",
        "known_fp": "Same as 942190.",
        "sibling_note": "Overlaps with the other regex SQLi rules.",
        "refs": [],
    },
    942270: {
        "detects": "Basic SQLi keywords common to MySQL/Oracle/MSSQL.",
        "fp_class": "content",
        "known_fp": "Same as 942190.",
        "sibling_note": "Overlaps with the other regex SQLi rules.",
        "refs": [],
    },
    942480: {
        "detects": "Broad SQLi keyword group (select, insert, union...).",
        "fp_class": "content",
        "known_fp": "Same as 942190.",
        "sibling_note": "Overlaps with the other regex SQLi rules.",
        "refs": [],
    },
    932160: {
        "detects": "Shell code sequences (backticks, $(), shell keywords) in arguments.",
        "fp_class": "content",
        "known_fp": "Rare; command-like text in legitimate values is possible on admin UIs.",
        "siblings": [932161],
        "sibling_note": "932161 is the REQUEST_HEADERS variant; other 932xxx RCE families stay armed.",
        "refs": [],
    },
    941120: {
        "detects": "HTML event-handler attributes (onerror=, onload=...) in arguments.",
        "fp_class": "content",
        "known_fp": "Applications that legitimately echo handler-like strings; on JSON "
                    "APIs the matched text is usually inside data values.",
        "siblings": [941100, 941110, 941130, 941140],
        "sibling_note": "The 9411xx XSS filter family stays armed.",
        "refs": [],
    },
    930120: {
        "detects": "Sensitive OS file paths (etc/passwd, win.ini...) in arguments.",
        "fp_class": "content",
        "known_fp": "Almost never a false positive — verify the matched parameter.",
        "sibling_note": "930121 is the PL2 REQUEST_HEADERS sibling; the 9301xx LFI family stays armed.",
        "refs": [],
        "questions": [
            "This almost never false-positives: which parameter carried the path, and is there a "
            "legitimate file-picker/download feature on that endpoint?",
            "Does the same request show other LFI/RFI signs (931130, traversal ../ sequences)?",
            "Before any exclusion, confirm the endpoint is not supposed to accept file paths at all.",
        ],
    },
    942460: {
        "detects": "Runs of non-word characters (==|/, ~~**, etc.) in an argument.",
        "fp_class": "structural (random collision)",
        "known_fp": "Base64/key material with repeated separator characters; vault "
                    "ciphertext blobs hit this on JSON API traffic.",
        "refs": [],
    },
    942120: {
        "detects": "Authentication-bypass SQL patterns (or 1=1 style, nested escapes).",
        "fp_class": "content",
        "known_fp": "Rarely false-positive; check the matched value for real login forms.",
        "sibling_note": "942130 and 942131 are the neighbouring boolean-based SQLi rules.",
        "refs": [],
    },
    932236: {
        "detects": "Direct unix command names (cat, ls, wget...) in arguments or names.",
        "fp_class": "content",
        "known_fp": "Almost never; a command name as parameter VALUE is the signal to judge.",
        "sibling_note": "932230/932235 and the rest of the 93223x family stay armed.",
        "refs": [],
    },
    920230: {
        "detects": "Arguments that are URL-encoded more than once (bypass trick).",
        "fp_class": "structural",
        "known_fp": "Base64 blobs with % sequences; APIs echoing encoded data.",
        "refs": [],
    },
    920300: {
        "detects": "No Accept header in the request (tooling signature).",
        "fp_class": "structural",
        "known_fp": "API clients, health checks, mobile apps without Accept.",
        "refs": [],
    },
    920320: {
        "detects": "Empty or absent User-Agent (tooling signature).",
        "fp_class": "structural",
        "known_fp": "Monitoring probes, load balancers, custom clients.",
        "refs": [],
    },
    920120: {
        "detects": "Attempted multipart/form-data bypass (PL1).",
        "fp_class": "structural",
        "known_fp": "Multipart structure can be legitimate; inspect the boundary, headers and payload.",
        "sibling_note": "920121 is the PL2 multipart-bypass sibling.",
        "refs": [],
    },
    920121: {
        "detects": "Attempted multipart/form-data bypass (PL2).",
        "fp_class": "structural",
        "known_fp": "Multipart structure can be legitimate; inspect the boundary, headers and payload.",
        "sibling_note": "920120 is the PL1 multipart-bypass sibling.",
        "refs": [],
    },
    913100: {
        "detects": "Known security-scanner signatures (User-Agent, paths).",
        "fp_class": "content",
        "known_fp": "Your own scheduled scans (nuclei, nikto, uptime probes with odd UAs).",
        "refs": [],
        "questions": [
            "Which scanner signature matched — User-Agent, a path, or both? Cross-check the "
            "source IP against your monitoring/scan infrastructure (Hunt → Source IPs).",
            "Is the same IP also sending the benign requests (health checks)? One NAT, many clients.",
            "Whitelist the scanner by its exact UA + IP scope rather than removing the rule.",
        ],
    },
    931130: {
        "detects": "URL-style remote inclusion patterns in arguments.",
        "fp_class": "content",
        "known_fp": "Applications that legitimately take URLs as parameters.",
        "sibling_note": "931131 is the RFI sibling; the 9311xx family stays armed.",
        "refs": [],
    },
}


# Rules whose exclusion silently disarms OTHER rules. The dependent reads
# state its feeder writes (TX counters, reputation variables); excluding
# the feeder — by id or tag, anywhere — silences the dependent there, and
# the loss leaves no log evidence. Chains verified against the CRS source
# with tools/verify_rule_independence.py; extend only with a chain that
# reading proves. A chain is listed only while every rule it names exists
# in the generated layer (kb_generated) — e.g. the CRS 3.3.0 http:bl chain
# (910140 → 910150/160/170/180) is omitted here because that family is not
# in the current generated facts.
FEEDERS: dict[int, list[int]] = {
    921170: [921180],   # HPP: 921170 (pass,nolog) counts, 921180 fires
}


def phase(rule_id: int) -> int | None:
    """The rule's execution phase — a MECHANICAL fact from the generated
    layer (regenerate the KB against the ruleset your logs actually ran).
    None when the rule is unknown: reachability logic treats unknown as
    reachable, never dead-marks without evidence."""
    return kb_generated.RULES.get(rule_id, {}).get("phase")


def rules_with_tag(tag: str) -> frozenset[int] | None:
    """The rules carrying a tag — answered from the generated layer's
    MECHANICAL facts, without regenerating the KB for tags:

    - 'OWASP_CRS' is every rule in the generated layer (true for CRS
      rules — they all carry the tag);
    - an 'attack-*' tag matches the rule's attack_class, which the CRS
      source derives from the same tag;
    - any other tag ('paranoia-level-N', 'language-*', ...) is answered
    None: never guessed, because an undercount here would understate
    what a tag-based exclusion disarms."""
    if tag == "OWASP_CRS":
        return frozenset(kb_generated.RULES)
    if tag.startswith("attack-"):
        return frozenset(
            rid for rid, e in kb_generated.RULES.items()
            if e.get("attack_class") == tag)
    return None


def _stub(rule_id: int, alert_meta: dict) -> dict:
    """Fallback for a rule neither layer knows (custom/local rules)."""
    meta = alert_meta or {}
    return {
        "name": meta.get("msg", f"Rule {rule_id}"),
        "pl": meta.get("pl"),
        "attack_class": meta.get("attack_class"),
        "severity": None,
        "detects": "No built-in knowledge for this rule. Check the CRS documentation.",
        "fp_class": "unknown",
        "known_fp": "Unknown — judge from the evidence: is the matched data structural syntax "
                    "(parameter naming) or genuine attack content?",
        "siblings": [],
        "sibling_note": "",
        "refs": ["https://coreruleset.org/docs/rules/"],
        "questions": DEFAULT_QUESTIONS,
    }


def entry(rule_id: int, alert_meta: dict | None = None) -> dict:
    """KB entry for a rule: generated mechanical facts overlaid with the
    curated judgment, degrading to a synthesized stub when unknown."""
    gen = kb_generated.RULES.get(rule_id)
    if gen is None:
        return _stub(rule_id, alert_meta)
    e = dict(gen)
    siblings = e.get("siblings") or []
    if siblings:
        e["sibling_note"] = e.get("sibling_note") or (
            ", ".join(str(s) for s in siblings) + " stay armed.")
    else:
        e.setdefault("sibling_note", "")
    e.setdefault("detects", f"Detection per the CRS rule source: {gen['name']}.")
    e.setdefault("fp_class", "unknown")
    e.setdefault("known_fp",
                 "No curated FP knowledge for this rule — judge from the evidence: is the "
                 "matched data structural syntax (parameter naming) or genuine attack content?")
    e.setdefault("refs", ["https://coreruleset.org/docs/rules/"])
    e.setdefault("questions", DEFAULT_QUESTIONS)
    e.update(CURATED.get(rule_id, {}))
    return e
