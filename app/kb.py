"""Built-in CRS rule knowledge base.

Encodes the "why does this rule exist / what are its known FP classes /
which siblings stay armed" knowledge an analyst needs for judgment.
Siblings/PL values follow CRS 3.3.x; entries degrade gracefully to a
synthesized stub when a rule is unknown.
"""
from __future__ import annotations

KB: dict[int, dict] = {
    920273: {
        "name": "Invalid character in request (outside of very strict set)",
        "pl": 4, "attack_class": "attack-protocol",
        "detects": "Bytes outside a very strict whitelist of characters anywhere in the request "
                   "(ARGS, ARGS_NAMES, REQUEST_BODY, headers).",
        "fp_class": "structural",
        "known_fp": "Applications that legitimately use brackets, colons, slashes, @, spaces in "
                    "parameter names (e.g. Drupal's field[und][0][value] style) or values "
                    "('Save and continue', 'Europe/Berlin', 'Thu Nov 03 2016 09:48:37 GMT'...).",
        "siblings": [920272, 920274],
        "sibling_note": "920272 (PL2, relaxed charset) and 920274 (PL4, extended strict set) stay armed.",
        "refs": ["https://coreruleset.org/docs/rules/"],
    },
    920274: {
        "name": "Invalid character in request (outside of extended strict set)",
        "pl": 4, "attack_class": "attack-protocol",
        "detects": "Same family as 920273 with an extended strict charset.",
        "fp_class": "structural",
        "known_fp": "Same as 920273.",
        "siblings": [920272, 920273],
        "sibling_note": "920272 (PL2) stays armed.",
        "refs": [],
    },
    942431: {
        "name": "Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (6)",
        "pl": 3, "attack_class": "attack-sqli",
        "detects": "Accumulation of SQL metacharacters (~!@#$%^&*()-+= {}[]|:;\"'`<>) in a single "
                   "argument; threshold 6.",
        "fp_class": "structural",
        "known_fp": "Colon/pipe-heavy values (block:...|menu:...) and bracketed parameter names.",
        "siblings": [942430, 942432],
        "sibling_note": "942430 (PL2, 12 chars) and 942432 (PL4, 2 chars) are the family siblings.",
        "refs": [],
    },
    942432: {
        "name": "Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (2)",
        "pl": 4, "attack_class": "attack-sqli",
        "detects": "Same detection as 942431 but fires after only 2 special characters (PL4 strict sibling).",
        "fp_class": "structural",
        "known_fp": "Any bracketed parameter name (mysql[database], account[pass][pass1], ids[]) — "
                    "two brackets are enough to trigger.",
        "siblings": [942430, 942431],
        "sibling_note": "942430 (PL2, 12 chars) stays armed; 942431 (PL3) unless separately excluded.",
        "refs": [],
    },
    942450: {
        "name": "SQL Hex Encoding Identified",
        "pl": 2, "attack_class": "attack-sqli",
        "detects": "Hexadecimal encoding patterns (0x[hex]) often used to smuggle SQLi payloads.",
        "fp_class": "structural (random collision)",
        "known_fp": "Randomly generated session cookies or tokens that happen to contain 0x[hex]. "
                    "Cookie names can be dynamic (Drupal SESS<hash>), so excluding by name is impossible.",
        "siblings": [],
        "sibling_note": "No sibling; keep the rule armed on ARGS/REQUEST_BODY by removing only the "
                        "cookie collections from its targets.",
        "refs": [],
    },
    921180: {
        "name": "HTTP Parameter Pollution",
        "pl": 3, "attack_class": "attack-protocol",
        "detects": "The same parameter name submitted more than once in one request (HPP), a "
                   "technique to bypass parsers and WAFs.",
        "fp_class": "structural",
        "known_fp": "Applications that legitimately repeat parameter names: Drupal's ids[]/fields[], "
                    "PHP array syntax, multi-value forms.",
        "siblings": [],
        "sibling_note": "No sibling rule — global removal means losing HPP detection app-wide.",
        "refs": [],
    },
    942100: {
        "name": "SQL Injection Attack Detected via libinjection",
        "pl": 1, "attack_class": "attack-sqli",
        "detects": "SQLi detection via the libinjection fingerprint algorithm — a different "
                   "detection logic than the regex rules (it fires on fingerprints, not keywords).",
        "fp_class": "content",
        "known_fp": "Natural language that resembles SQL fingerprints; notably it detects "
                    "'union select from users' but NOT 'union select * from users'.",
        "siblings": [],
        "sibling_note": "Base-layer PL1 rule; the regex SQLi rules (942190..942480) overlap partially.",
        "refs": ["https://libinjection.doc9.ai/"],
    },
    942190: {
        "name": "Detects MSSQL code execution and information gathering attempts",
        "pl": 1, "attack_class": "attack-sqli",
        "detects": "Classic MSSQL injection patterns (union select, exec, information_schema...).",
        "fp_class": "content",
        "known_fp": "Legitimate content that contains literal SQL statements — search forms, "
                    "blogs/articles about SQL injection.",
        "siblings": [],
        "sibling_note": "Overlaps with 942200/942260/942270/942480/942100 on classic payloads.",
        "refs": [],
    },
    942200: {
        "name": "Detects MySQL comment-/space-obfuscated injections and backtick termination",
        "pl": 2, "attack_class": "attack-sqli",
        "detects": "Obfuscated MySQL injection patterns.",
        "fp_class": "content",
        "known_fp": "Same as 942190.",
        "siblings": [], "sibling_note": "Overlaps with the other regex SQLi rules.", "refs": [],
    },
    942260: {
        "name": "Detects basic SQL authentication bypass attempts 2/3",
        "pl": 2, "attack_class": "attack-sqli",
        "detects": "Authentication bypass patterns (or 1=1, union select...).",
        "fp_class": "content",
        "known_fp": "Same as 942190.",
        "siblings": [], "sibling_note": "Overlaps with the other regex SQLi rules.", "refs": [],
    },
    942270: {
        "name": "Looking for basic sql injection. Common attack string for mysql, oracle and others",
        "pl": 1, "attack_class": "attack-sqli",
        "detects": "Basic SQLi keywords common to MySQL/Oracle/MSSQL.",
        "fp_class": "content",
        "known_fp": "Same as 942190.",
        "siblings": [], "sibling_note": "Overlaps with the other regex SQLi rules.", "refs": [],
    },
    942480: {
        "name": "SQL Injection Attack",
        "pl": 2, "attack_class": "attack-sqli",
        "detects": "Broad SQLi keyword group (select, insert, union...).",
        "fp_class": "content",
        "known_fp": "Same as 942190.",
        "siblings": [], "sibling_note": "Overlaps with the other regex SQLi rules.", "refs": [],
    },
    932160: {
        "name": "Remote Command Execution: Unix Shell Code Found",
        "pl": 1, "attack_class": "attack-rce",
        "detects": "Unix shell patterns (bin/bash, usr/bin, shell paths) usable for command execution.",
        "fp_class": "content",
        "known_fp": "Password or passphrase fields containing shell-looking paths (hashed by the "
                    "app, never executed); documentation about shell commands.",
        "siblings": [],
        "sibling_note": "PL1 base rule; often the only rule standing on password fields.",
        "refs": [],
    },
}


def entry(rule_id: int, alert_meta: dict | None = None) -> dict:
    """KB entry for a rule, with graceful fallback synthesized from alert metadata."""
    e = KB.get(rule_id)
    if e:
        return dict(e)
    meta = alert_meta or {}
    return {
        "name": meta.get("msg", f"Rule {rule_id}"),
        "pl": meta.get("pl"),
        "attack_class": meta.get("attack_class"),
        "detects": "No built-in knowledge for this rule. Check the CRS documentation.",
        "fp_class": "unknown",
        "known_fp": "Unknown — judge from the evidence: is the matched data structural syntax "
                    "(parameter naming) or genuine attack content?",
        "siblings": [],
        "sibling_note": "",
        "refs": ["https://coreruleset.org/docs/rules/"],
    }


KB[942420] = {
    "name": "Restricted SQL Character Anomaly Detection (cookies)",
    "pl": 4, "attack_class": "attack-sqli",
    "detects": "Accumulation of SQL special characters in a cookie value.",
    "fp_class": "structural (random collision)",
    "known_fp": "Random session cookies (base64-ish) routinely exceed the special-"
                "character threshold. Vaultwarden/Drupal style session cookies hit "
                "it constantly.",
    "siblings": [942421, 942422],
    "sibling_note": "942421/942422 are the cookie sibling variants at lower PLs.",
    "refs": [],
}
KB[942430] = {
    "name": "Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (12)",
    "pl": 2, "attack_class": "attack-sqli",
    "detects": "12+ SQL special characters accumulated in one argument.",
    "fp_class": "structural",
    "known_fp": "Long structured values: JSON payloads, base64 blobs, path-like values.",
    "siblings": [942431, 942432],
    "sibling_note": "942431 (PL3, 6 chars) and 942432 (PL4, 2 chars) are the stricter siblings.",
    "refs": [],
}
KB[942460] = {
    "name": "Meta-Character Anomaly Detection - Repetitive Non-Word Characters",
    "pl": 3, "attack_class": "attack-sqli",
    "detects": "Runs of non-word characters (==|/, ~~**, etc.) in an argument.",
    "fp_class": "structural (random collision)",
    "known_fp": "Base64/key material with repeated separator characters; vault "
                "ciphertext blobs hit this on JSON API traffic.",
    "siblings": [], "sibling_note": "",
    "refs": [],
}
KB[942120] = {
    "name": "SQL Injection Authentication Bypass (nested)",
    "pl": 2, "attack_class": "attack-sqli",
    "detects": "Authentication-bypass SQL patterns (or 1=1 style, nested escapes).",
    "fp_class": "content",
    "known_fp": "Rarely false-positive; check the matched value for real login forms.",
    "siblings": [942110, 942130],
    "sibling_note": "942110 and 942130 are the neighbouring auth-bypass rules.",
    "refs": [],
}
KB[941120] = {
    "name": "XSS Filter - Category 2: Event Handler Vector",
    "pl": 1, "attack_class": "attack-xss",
    "detects": "HTML event-handler attributes (onerror=, onload=...) in arguments.",
    "fp_class": "content",
    "known_fp": "Applications that legitimately echo handler-like strings; on JSON "
                "APIs the matched text is usually inside data values.",
    "siblings": [941100, 941110, 941130, 941140],
    "sibling_note": "The 9411xx XSS filter family stays armed.",
    "refs": [],
}
KB[930120] = {
    "name": "OS File Access Attempt",
    "pl": 1, "attack_class": "attack-lfi",
    "detects": "Sensitive OS file paths (etc/passwd, win.ini...) in arguments.",
    "fp_class": "content",
    "known_fp": "Almost never a false positive — verify the matched parameter.",
    "siblings": [930100, 930110, 930121],
    "sibling_note": "The 9301xx LFI family stays armed.",
    "refs": [],
}
KB[932160] = {
    "name": "Remote Command Execution: Unix Shell Code Found",
    "pl": 1, "attack_class": "attack-rce",
    "detects": "Shell code sequences (backticks, $(), shell keywords) in arguments.",
    "fp_class": "content",
    "known_fp": "Rare; command-like text in legitimate values is possible on admin UIs.",
    "siblings": [932100, 932105, 932110, 932115],
    "sibling_note": "The 9321xx shell-detection family stays armed.",
    "refs": [],
}
KB[932236] = {
    "name": "Remote Command Execution: Unix Command Injection (command without evasion)",
    "pl": 2, "attack_class": "attack-rce",
    "detects": "Direct unix command names (cat, ls, wget...) in arguments or names.",
    "fp_class": "content",
    "known_fp": "Almost never; a command name as parameter VALUE is the signal to judge.",
    "siblings": [932230, 932235],
    "sibling_note": "932230/932235 are the neighbouring command-injection rules.",
    "refs": [],
}
for _rid, _name, _sib in [(932240, "Remote Command Execution: Unix Command Injection", []),
                          (932370, "Remote Command Execution: Shellshock (CVE-2014-6271)", []),
                          (932380, "Remote Command Execution: Windows Command Injection", [])]:
    KB[_rid] = {
        "name": _name,
        "pl": 2, "attack_class": "attack-rce",
        "detects": _name + " — command injection pattern in arguments.",
        "fp_class": "content",
        "known_fp": "Judge from the matched value; command-like content in "
                    "legitimate values is the exception, not the rule.",
        "siblings": _sib, "sibling_note": "",
        "refs": [],
    }
KB[932125] = {
    "name": "Remote Command Execution: Windows Command Injection",
    "pl": 1, "attack_class": "attack-rce",
    "detects": "Windows command patterns in arguments.",
    "fp_class": "content", "known_fp": "Rarely a false positive.",
    "siblings": [], "sibling_note": "", "refs": [],
}
KB[920230] = {
    "name": "Multiple URL Encodings Detected",
    "pl": 2, "attack_class": "attack-protocol",
    "detects": "Arguments that are URL-encoded more than once (bypass trick).",
    "fp_class": "structural",
    "known_fp": "Base64 blobs with % sequences; APIs echoing encoded data.",
    "siblings": [920220, 920240], "sibling_note": "", "refs": [],
}
KB[920272] = {
    "name": "Invalid character in request (outside of whitelist)",
    "pl": 2, "attack_class": "attack-protocol",
    "detects": "Bytes outside the relaxed PL2 whitelist anywhere in the request.",
    "fp_class": "structural",
    "known_fp": "Same as 920273/920274 but more permissive charset.",
    "siblings": [920273, 920274], "sibling_note": "920273 (PL4 strict) stays armed.",
    "refs": [],
}
KB[920300] = {
    "name": "Request Missing an Accept Header",
    "pl": 2, "attack_class": "attack-protocol",
    "detects": "No Accept header in the request (tooling signature).",
    "fp_class": "structural",
    "known_fp": "API clients, health checks, mobile apps without Accept.",
    "siblings": [], "sibling_note": "", "refs": [],
}
KB[920320] = {
    "name": "Missing User Agent Header",
    "pl": 3, "attack_class": "attack-protocol",
    "detects": "Empty or absent User-Agent (tooling signature).",
    "fp_class": "structural",
    "known_fp": "Monitoring probes, load balancers, custom clients.",
    "siblings": [920310, 920330], "sibling_note": "", "refs": [],
}
KB[920120] = {
    "name": "Partial Content Request Anomaly",
    "pl": 3, "attack_class": "attack-protocol",
    "detects": "Partial-content (Range) anomalies.",
    "fp_class": "structural",
    "known_fp": "Download managers, media players, PDF range requests.",
    "siblings": [920121], "sibling_note": "", "refs": [],
}
KB[920121] = {
    "name": "Partial Content Request Anomaly (multiple ranges)",
    "pl": 3, "attack_class": "attack-protocol",
    "detects": "Suspicious multi-range requests.",
    "fp_class": "structural",
    "known_fp": "Download managers resuming downloads.",
    "siblings": [920120], "sibling_note": "", "refs": [],
}
KB[913100] = {
    "name": "Scanner Detection: Security Scanner",
    "pl": 1, "attack_class": "attack-reputation",
    "detects": "Known security-scanner signatures (User-Agent, paths).",
    "fp_class": "content",
    "known_fp": "Your own scheduled scans (nuclei, nikto, uptime probes with odd UAs).",
    "siblings": [], "sibling_note": "", "refs": [],
}
KB[931130] = {
    "name": "Remote File Inclusion (RFI)",
    "pl": 1, "attack_class": "attack-rfi",
    "detects": "URL-style remote inclusion patterns in arguments.",
    "fp_class": "content",
    "known_fp": "Applications that legitimately take URLs as parameters.",
    "siblings": [931100, 931110, 931120], "sibling_note": "", "refs": [],
}
