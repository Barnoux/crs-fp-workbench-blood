"""The glossary layer: bespoke workbench terms defined at point of use.

The app's vocabulary is its own (mass, blind spot, residual detection,
feeder, pattern, fill, sub-split…) — an analyst meets each term where
it decides something. Every such term renders as a defined term
(<dfn>) whose one-line plain-language definition is present in the
page for assistive tech and revealed on hover/focus for everyone else.
No JavaScript required — the reveal is CSS.
"""


def test_worklist_defines_its_jargon_at_point_of_use(client_with_shared_demo):
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}")
    assert r.status_code == 200
    # a defined term: the visible word, the definition in the page (in
    # the accessibility tree, not hover-only), keyboard-reachable
    assert '<dfn class="term" tabindex="0"' in r.text
    # 'mass' — the word the whole scoring model rides on — is defined
    # in plain language right in the rules-lens table header
    assert "total points of the alerts" in r.text
    # the judgments column says judgments, not the label/verdict soup
    assert "Judgments (FP / TP / open)" in r.text


def test_candidates_lens_defines_residual_detection(client_with_shared_demo):
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}/judgments", params={"lens": "candidates"})
    assert r.status_code == 200
    # the cost grammar's residual is defined in plain words, in the page
    assert "still fire on the same traffic" in r.text

    # the patterns lens header speaks judgments, not the soup
    r = client.get(f"/p/{pid}/judgments")
    assert "judgment patterns and their live coverage" in r.text


def test_overview_defines_the_threshold(client_with_shared_demo):
    client, pid = client_with_shared_demo

    r = client.get(f"/p/{pid}/overview")
    assert r.status_code == 200
    assert '<dfn class="term" tabindex="0"' in r.text
    assert "blocks a request" in r.text     # threshold, in plain words


def test_glossary_css_reveals_on_hover_and_focus_without_layout_shift():
    """The popover: positioned absolutely (no layout shift on reveal),
    revealed on hover AND focus (keyboard), in-tree when hidden
    (opacity, not display:none — assistive tech reads it always)."""
    css = open("app/static/style.css", encoding="utf-8").read()
    assert ".term-def" in css
    assert ".term:focus .term-def" in css
    assert "position: absolute" in css
