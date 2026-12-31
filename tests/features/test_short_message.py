"""The short message: at most five lines and 400 characters, and nothing in it that the evidence does not say."""

from __future__ import annotations

import itertools
import json

import pytest

from advisory_radar import adobe, core, delivery, messages
from advisory_radar.config import DEFAULT_THRESHOLDS, Thresholds
from advisory_radar.watchlist import Policy, Product

NOW = 4082438400  # 2099-05-14
DAY = 86400
CVE, OTHER = "CVE-2099-10002", "CVE-2099-10003"
GHSA = "GHSA-aaaa-bbbb-cccc"
LINK = "https://vendor.example.com/advisory/10002"
#: The longest link for which the limit is promised.
LONG_LINK = "https://vendor.example.com/" + "a" * 173
TAKEOVER = Thresholds(level_rule="takeover")
LOGIN = Thresholds(level_rule="takeover", include_login_required=True)
RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
ACCOUNT = RCE.replace("PR:N", "PR:L")
CLICK = RCE.replace("UI:N", "UI:R")
LOCAL = RCE.replace("AV:N", "AV:L")
ADJACENT = RCE.replace("AV:N", "AV:A")
DOS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
MINOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
NGINX = Policy((), (), (Product("nginx", ("nginx",), (), False),))
ANY = Policy((), (), ())
TAKEN = "remote takeover risk, no login needed"
RUNS_CODE = "remote code execution, no login needed"


def texts(language, prefix):
    return [value for key, value in messages.CATALOGUE[language].items() if key.startswith(prefix)]


def facts(score=9.8, vector=RCE, *, cwe=(), points=None, affected="", fixed="", complete=True, epss=None, ssvc=None):
    evidence = {
        "cvss": [["CNA", "3.1", score, vector]] if vector else [],
        "ssvc": points or {},
        "cwe": list(cwe),
        "affected": affected,
        **({"fixed": fixed} if fixed else {}),
    }
    remote = core.remote_unauth(vector)
    return core.CveFacts(score, ssvc, epss, None, complete, remote_unauth=remote, evidence=evidence)


UNREAD = facts(None, "", complete=False)


class Lookups:
    """The lookups of ``classify_new``, answered with fixed facts."""

    tracker_left = 5

    def __init__(self, found=None, *, php=None, node=None, osv=None):
        self.found, self.php, self.node, self.osv = found or {}, php, node, osv

    def announcement_read(self):
        return False

    def changelog_read(self, version):
        return False

    def nodejs_read(self, slug):
        return False

    def php_cves(self, version):
        return self.php

    def nodejs_page(self, slug):
        return self.node

    def ghsa(self, ghsa):
        return self.osv

    def cves(self, cves, **ignored):
        return {cve: self.found[cve] for cve in cves}


def checked(entry):
    """The entry, with its message as ``lines``, after the limits of every message were checked."""
    title, body = entry["title"], entry["body"]
    assert "\n" not in title and body.startswith("\n")
    lines = [line.rstrip() for line in body[1:].split("\n")]
    assert 1 + len(lines) <= 5 and all(lines), body
    assert len(title) + len(body) <= 400, (len(title) + len(body), title, body)
    return {**entry, "lines": [title, *lines]}


def new_message(
    found=None,
    *,
    title="nginx security advisory",
    text="",
    link=LINK,
    language="en",
    policy=NGINX,
    kev=(),
    known=True,
    rule=TAKEOVER,
    state=None,
    **lookups,
):
    """The one message that a new advisory about the CVEs of ``found`` queues. A release's page names its CVEs."""
    state = core.new_state() if state is None else state
    ids = [] if lookups.keys() & {"php", "node"} else list(found or ())
    ids += [identifier for identifier in core.extract_ids(text) if identifier not in ids]
    if dsa := core.dsa_id(title):
        ids.append(dsa)
    item = core.Item("g1", title, link, text, NOW, tuple(ids))
    core.classify_new(
        state,
        [item],
        Lookups(found, **lookups),
        frozenset(kev),
        known,
        NOW,
        "",
        policy,
        thresholds=rule,
        language=language,
    )
    [entry] = state["pending"]
    return checked(entry)


def escalation(
    level, found, reason, *, cve=CVE, before="sent", kev=False, title="nginx advisory", link=LINK, **options
):
    state = core.new_state()
    core._queue_escalation(
        state,
        cve,
        level,
        found,
        reason,
        NOW,
        before=before,
        since=NOW,
        title=title,
        link=link,
        kev=kev or (True if reason == "kev" else kev),
        thresholds=TAKEOVER,
        **{"language": "en", **options},
    )
    [entry] = state["pending"]
    return checked(entry)


def impact(entry):
    return entry["title"].rpartition(" - ")[2]


# --- the exact text ----------------------------------------------------------------------------


def test_the_example_of_the_documentation():
    found = facts(cwe=["CWE-78"], affected="nginx 0 before 1.31.2")
    entry = new_message({CVE: found, **{f"CVE-2099-{n}": facts(5.0, LOCAL) for n in range(10003, 10006)}})
    assert entry["lines"] == [
        "CRITICAL: nginx - remote code execution, no login needed",
        "CVE-2099-10002 (+3 more) - CVSS 9.8 - no known exploitation yet",
        "Affected: before 1.31.2. Fixed version: unknown",
        f"<{LINK}>",
    ]
    assert entry["body"].count("  \n") == 2, "a Markdown renderer keeps the lines apart"
    assert entry["tag"] == "critical" and entry["source"] == "nginx security advisory", "the page keeps the heading"


def test_the_same_message_in_polish():
    found = facts(cwe=["CWE-78"], affected="nginx 0 before 1.31.2", fixed="1.31.2")
    assert new_message({CVE: found, OTHER: facts(5.0, LOCAL)}, language="pl")["lines"] == [
        "KRYTYCZNE: nginx - zdalne wykonanie kodu, bez logowania",
        "CVE-2099-10002 (+1 więcej) - CVSS 9.8 - brak znanych ataków",
        "Podatne: przed 1.31.2. Poprawka: patrz link",
        f"<{LINK}>",
    ]


def test_an_escalation_says_what_the_reader_was_told_before():
    assert escalation("critical", facts(7.8, LOCAL), "kev", before="panel")["lines"] == [
        "NOW EXPLOITED: nginx advisory - local access only",
        "CVE-2099-10002 - CVSS 7.8 - exploited (CISA KEV)",
        "Affected: unknown. Fixed version: unknown",
        "Previously recorded in the panel and not sent (2099-05-14)",
        f"<{LINK}>",
    ]
    assert escalation("critical", facts(cwe=["CWE-94"]), "takeover", language="pl")["lines"] == [
        "TERAZ KRYTYCZNE: nginx advisory - zdalne wykonanie kodu, bez logowania",
        "CVE-2099-10002 - CVSS 9.8 - brak znanych ataków",
        "Podatne: brak danych. Poprawka: brak danych",
        "Wcześniej wysłane jako ostrzeżenie (2099-05-14)",
        f"<{LINK}>",
    ]
    rise = escalation("warning", facts(7.8, LOCAL), None, before="suppressed")
    assert rise["title"] == "NOW WARNING: nginx advisory - local access only"


# --- every kind of message, both languages, short and long links -------------------------------

HOSTILE = "漢字 [x](https://evil.example.com) @everyone <@123>\u202e\n# **b** `c` & more " * 6
WIDE = facts(affected="; ".join(f"widget {n}.0.0 before {n}.31.{n}" for n in range(1, 11)))
REASONS = {
    "kev": UNREAD,
    "ssvc": facts(ssvc="active"),
    "takeover": facts(cwe=["CWE-502"]),
    "login": facts(vector=ACCOUNT, cwe=["CWE-287"]),
    "remote": core.CveFacts(9.8, None, None, None, True, remote_unauth=True),  # stored by an earlier release
    "epss": facts(9.1, LOCAL, epss=0.5),
}
EDGES = [
    facts(10.0, vector, points={"Technical Impact": "total"})
    for vector in (RCE, ACCOUNT, CLICK, CLICK.replace("PR:N", "PR:L"), LOCAL, ADJACENT, DOS, "junk")
]
BEFORE = [key.rpartition(".")[2] for key in messages.CATALOGUE["en"] if key.startswith("escalation.before.")]
MANY = {f"CVE-2099-{number}": UNREAD for number in range(20000, 20120)}


def every_message(**options):
    """New messages of every rule, evidence and catalogue state, then escalations of every reason and record."""
    longest = "CVE-2099-1000002"
    for known, rule, kev in itertools.product((True, False), (TAKEOVER, LOGIN, DEFAULT_THRESHOLDS), ((), (longest,))):
        for found in (*REASONS.values(), *EDGES, WIDE, facts(None, ""), facts(6.0, LOCAL, complete=False)):
            for rest in ({}, MANY):
                yield new_message({longest: found, **rest}, kev=kev, known=known, rule=rule, policy=ANY, **options)
    options["cve"] = longest
    for before in BEFORE:
        for reason, found in REASONS.items():
            yield escalation("critical", found, reason, before=before, **options)
        for found in EDGES:
            yield escalation("critical", found, "kev", before=before, **options)
            if before in ("suppressed", "low_impact"):  # What a rise to warning can start from.
                yield escalation("warning", found, None, before=before, kev=None, **options)
    yield escalation("warning", UNREAD, None, before="panel", unmeasured={longest: UNREAD, **MANY}, **options)


@pytest.mark.parametrize("link", [LINK, LONG_LINK], ids=["link", "long-link"])
@pytest.mark.parametrize("title", ["nginx", HOSTILE], ids=["short", "long"])
@pytest.mark.parametrize("language", ["en", "pl"])
def test_every_advisory_message_keeps_the_limits_and_says_the_five_things(language, title, link):
    impacts = [text.split("{")[0] for text in texts(language, "impact.")]
    for entry in every_message(language=language, title=title, link=link):
        heading, about, versions = entry["lines"][:3]
        assert heading.partition(": ")[2].partition(" - ")[0].strip(), heading
        assert any(text in impact(entry) for text in impacts), heading
        assert about.startswith("CVE-2099-") and about.endswith(tuple(texts(language, "exploitation."))), about
        assert {"en": "Fixed version: ", "pl": "Poprawka: "}[language] in versions
        assert entry["lines"][-1] == f"<{link}>", "a link is never cut"
        if entry["kind"] == "escalation":
            assert "(2099-05-14)" in entry["lines"][3], "what the reader was told before"
        shown = f"{entry['title']} {about} {versions}"
        assert "\u202e" not in shown and "@everyone" not in shown and "](" not in shown and "**" not in shown


@pytest.mark.parametrize("link", [LINK, LONG_LINK], ids=["link", "long-link"])
@pytest.mark.parametrize("language", ["en", "pl"])
def test_every_adobe_message_keeps_the_limits_and_its_answers(language, link):
    def say(key):
        return messages.text(language, f"adobe.{key}")

    bulletin = adobe.Bulletin("APSB99-12345", 1, (CVE,), link)
    versions = tuple(f"2.4.{n}-2099-oct" for n in range(40))
    tables = (), (("Adobe Commerce", versions), ("Magento Open Source", versions))
    answers = itertools.product((True, False, None), ("critical", "moderate"), (9.8, None), tables, ("", "A hotfix."))
    for (login, severity, score, fixed, hotfix), exploited in itertools.product(answers, ("yes", "no", "unknown")):
        detail = adobe.Detail((adobe.CveDetail(CVE, severity, login, score),), (), fixed, hotfix, False)
        entry = checked(core._adobe_new_message(bulletin, detail, exploited, language, kev_listed=exploited == "yes"))
        heading, about, versions_line = entry["lines"][:3]
        assert "APSB99-12345" in heading and entry["lines"][-1] == f"<{link}>"
        assert say("exploited.kev" if exploited == "yes" else f"exploited.{exploited}") in about
        assert ("9.8" if score else say("unknown")) in about
        assert versions_line.startswith({"en": "Fixed", "pl": "Poprawka: "}[language])
        assert say("decision") in entry["lines"]
    entry = checked(core._adobe_kev_message(bulletin, [CVE, OTHER], language))
    assert entry["tag"] == "critical" and say("exploited.kev") in entry["lines"][1]
    assert CVE in entry["lines"][1] or link == LONG_LINK
    assert say("decision") in entry["lines"]
    entry = checked(core._adobe_new_message(bulletin, None, "unknown", language))
    assert entry["lines"][1].count(say("unknown")) == 3 and say("unknown") in entry["lines"][2]


def test_an_adobe_bulletin_shows_whole_fixed_versions():
    fixed = (("Adobe Commerce", tuple(f"2.4.{n}-p1" for n in range(9, 0, -1))),)
    detail = adobe.Detail((adobe.CveDetail(CVE, "critical", False, 9.8),), (), fixed, "", True)
    bulletin = adobe.Bulletin("APSB99-02", 2, (CVE,), LINK)
    assert checked(core._adobe_new_message(bulletin, detail, "yes", kev_listed=False))["lines"] == [
        "CRITICAL: Adobe Commerce APSB99-02",
        "Exploited: yes - highest CVSS 9.8 - login needed: no",
        "Fixed version: Adobe Commerce 2.4.9-p1, 2.4.8-p1, 2.4.7-p1, 2.4.6-p1, …",
        "To decide: must customers be told?",
        f"<{LINK}>",
    ]


def test_a_link_past_the_promise_is_whole_and_one_past_the_channel_limit_is_left_out():
    def render(size):
        link = f"https://vendor.example.com/{'a' * size}"
        decider = core.Decider(CVE, facts(), "takeover")
        return link, *core.render("critical", decider, HOSTILE, [CVE], link, kev_known=True, thresholds=TAKEOVER)

    link, title, body = render(900)
    assert body.endswith(f"\n<{link}>") and len(title + body) <= core.MESSAGE_LIMIT - 100
    link, title, body = render(2500)
    assert "vendor.example.com" not in body and len(title + body) <= 400


@pytest.mark.parametrize("link", ["", "http://vendor.example.com/a", "https://u:p@vendor.example.com/", "https://a b/"])
def test_a_link_that_is_not_public_is_left_out(link):
    assert len(new_message({CVE: facts()}, link=link)["lines"]) == 3


# --- the subject -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("title", "link", "products", "subject"),
    [
        ("DSA-9999-1 curl - security update", "https://lists.debian.org/x", ("debian",), "curl"),
        ("PHP 8.4.26 released!", "https://www.php.net/releases/8.4.26.php", ("php",), "PHP 8.4.26"),
        ("PHP 8.4.26 released!", LINK, (), "PHP 8.4.26 released!"),
        ("October Security Releases", "https://nodejs.org/en/blog/vulnerability/october-2099", (), "Node.js"),
        ("Example update", LINK, ("nginx",), "nginx"),
        ("Example update", LINK, ("nginx", "php"), "Example update"),
        ("Example update", LINK, (), "Example update"),
    ],
)
def test_the_subject_is_the_name_a_reader_recognises(title, link, products, subject):
    assert core._subject(title, link, products) == subject


def test_a_debian_advisory_names_its_package():
    entry = new_message(
        {CVE: facts(7.8, LOCAL)}, title="DSA-9999-1 curl - security update", policy=Policy(("curl",), (), ())
    )
    assert entry["title"] == "WARNING: curl - local access only"
    assert entry["lines"][1].startswith(f"{CVE} - "), "the DSA is not one more vulnerability"


# --- what is never claimed ---------------------------------------------------------------------


@pytest.mark.parametrize("language", ["en", "pl"])
@pytest.mark.parametrize(
    ("title", "link"),
    [
        ("PHP 8.4.26 released!", "https://www.php.net/releases/8.4.26.php"),
        ("October Security Releases", "https://nodejs.org/en/blog/vulnerability/october-2099-security-releases"),
    ],
)
def test_a_release_whose_page_stays_unreadable_keeps_the_limits(title, link, language):
    state = core.new_state()
    state["enrich_retry"] = {"g1": NOW - core.ENRICH_RETRY_SECONDS}
    entry = new_message(title=title, link=link, text="Bugs were fixed. " * 9, language=language, state=state, php=None)
    assert messages.text(language, "note.enrich_failed") in entry["body"] and entry["lines"][-1] == f"<{link}>"


def test_a_range_that_does_not_fit_points_at_the_link():
    entry = new_message({CVE: facts(affected=f"{'x' * 130} 1.0 before 2.0")})
    assert entry["lines"][2] == "Affected: see the link. Fixed version: unknown"


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("A crafted request allows remote code execution.", RUNS_CODE),
        ("An attacker can execute arbitrary code. No evidence of exploitation.", TAKEN),  # Says less, never more.
        ("This does not allow\nremote code execution.", TAKEN),
        ("This does not allow information disclosure; remote code execution; or data loss.", TAKEN),
        ("The flaw does not, e.g. through uploads, allow remote code execution.", TAKEN),
        ("An authentication bypass in the console.", "login bypass"),
        ("This does not allow remote code execution.", TAKEN),
        ("Remote code execution isn't possible.", TAKEN),
        ("Is remote code execution possible? The vendor denies it.", TAKEN),
        ("Remote code execution. The update prevents arbitrary code execution.", TAKEN),
        ("No evidence of exploitation.", TAKEN),
        ("Remote code execution is only theoretically possible.", TAKEN),
        ("Remote code execution is hardly feasible.", TAKEN),
        ("Remote code execution was excluded by the vendor.", TAKEN),
        ("It cannot be used for an authentication bypass.", TAKEN),
        ("Remote code execution is unavailable.", TAKEN),
        ("Remote code execution has been switched off since 2.0.", TAKEN),
        ("Remote code execution unavailable.", TAKEN),
        ("This release disables remote code execution.", TAKEN),
        ("Authentication bypass is a thing of the past.", TAKEN),
        ("Remote code execution is possible.", RUNS_CODE),
        ("A remote code execution vulnerability was found in the parser.", RUNS_CODE),
    ],
)
def test_the_vendor_text_is_a_claim_only_when_nothing_denies_it(text, said):
    entry = new_message({CVE: facts()}, text=text)
    assert impact(entry) == said
    assert "no known exploitation yet" in entry["body"]


def test_the_facts_of_two_cves_are_never_mixed():
    other = facts(6.0, LOCAL, cwe=["CWE-94"], affected="nginx 0 before 9.9.9", fixed="9.9.9")
    entry = new_message({OTHER: other, CVE: facts()}, text="Remote code execution.")
    assert impact(entry) == TAKEN, "neither the weakness nor the text is about the CVE that decided"
    assert entry["lines"][1] == f"{CVE} (+1 more) - CVSS 9.8 - no known exploitation yet"
    assert "9.9.9" not in entry["body"]
    # A CVE that an earlier message claimed is not in this one, but the text can still be about it.
    state = core.new_state()
    state["seen"][OTHER] = {"at": NOW, "outcome": "delivered"}
    entry = new_message({CVE: facts(), OTHER: other}, text="Remote code execution.", state=state)
    assert impact(entry) == TAKEN and "more" not in entry["body"]


def test_the_cve_that_is_the_warning_speaks_and_not_a_suppressed_one_with_a_higher_score():
    entry = new_message({OTHER: facts(7.5, DOS), CVE: UNREAD})
    assert entry["lines"][:2] == [
        "WARNING: nginx - not scored yet, details may change",
        f"{CVE} (+1 more) - no known exploitation yet",
    ]
    entry = new_message({CVE: facts(5.0, LOCAL), OTHER: UNREAD})
    assert entry["lines"][1] == f"{CVE} (+1 more, 1 not measured) - CVSS 5.0 - no known exploitation yet"


@pytest.mark.parametrize(
    ("found", "said"),
    [
        (facts(cwe=["CWE-78"], vector=LOCAL), "local access only"),
        (facts(cwe=["CWE-78"], vector=ACCOUNT), "remote code execution, needs a login"),
        (facts(cwe=["CWE-78"], vector=CLICK), "remote code execution, needs user interaction"),
        (facts(cwe=["CWE-306"]), "login bypass"),
        (facts(cwe=["CWE-79"]), TAKEN),
        (facts(cwe=["CWE-502"], vector=DOS), "denial of service only"),
        (facts(cwe=["CWE-502"], vector=DOS, complete=False), "impact not known yet"),
        (facts(cwe=["CWE-78"], vector=""), "impact not known yet"),
        (facts(cwe=["CWE-78"], vector="AV:N/AC:L/Au:N/C:C/I:C/A:C"), "impact not known yet"),
        (core.CveFacts(None, None, None, None, False), "impact not known yet"),
        (facts(vector="", points={"Technical Impact": "total", "Automatable": "yes"}), "remote takeover risk"),
    ],
)
def test_an_exploited_cve_says_only_what_is_known(found, said):
    entry = new_message({CVE: found}, kev=(CVE,))
    assert entry["title"] == f"EXPLOITED: nginx - {said}"
    assert "exploited (CISA KEV)" in entry["body"]


def test_the_reasons_of_each_rule_have_words():
    assert impact(new_message({CVE: facts(9.1, ACCOUNT)}, rule=LOGIN)) == "remote takeover risk, needs an account"
    assert impact(new_message({CVE: facts()}, rule=DEFAULT_THRESHOLDS)) == TAKEN
    lowered = Thresholds(critical_cvss=7.0)
    assert impact(new_message({CVE: facts(7.5, DOS)}, rule=lowered)) == "denial of service only"
    forecast = new_message({CVE: facts(9.1, LOCAL, epss=0.5)}, rule=DEFAULT_THRESHOLDS)
    assert forecast["title"] == "CRITICAL: nginx - high attack forecast (EPSS)"
    assert "no known exploitation yet" in forecast["body"], "a forecast is no observation"
    forecast = new_message({CVE: facts(9.1, CLICK, epss=0.5, cwe=["CWE-94"])})
    assert impact(forecast) == "remote code execution, high attack forecast (EPSS)"
    assert new_message({CVE: facts(ssvc="active")})["title"].startswith("EXPLOITED: ")


@pytest.mark.parametrize(
    ("found", "rule", "english", "polish"),
    [
        (facts(7.5, RCE), TAKEOVER, "score below 8.0", "ocena poniżej 8.0"),
        (facts(7.5, RCE), DEFAULT_THRESHOLDS, "remote attack, no login needed", "atak zdalny bez logowania"),
        (facts(vector=ACCOUNT), TAKEOVER, "needs a login", "wymaga logowania"),
        (facts(vector=CLICK), TAKEOVER, "needs user interaction", "wymaga działania użytkownika"),
        (facts(vector=LOCAL), TAKEOVER, "local access only", "tylko z dostępem lokalnym"),
        (facts(vector=ADJACENT), TAKEOVER, "adjacent network only", "tylko z sieci lokalnej"),
        (facts(7.5, DOS), DEFAULT_THRESHOLDS, "denial of service only", "tylko odmowa usługi"),
        (facts(5.3, MINOR), DEFAULT_THRESHOLDS, "low impact", "niewielki skutek"),
        (facts(vector=""), TAKEOVER, "no readable CVSS vector", "brak czytelnego wektora CVSS"),
        (facts(6.0, LOCAL, complete=False), TAKEOVER, "not fully measured", "niepełne dane"),
        (
            facts(None, ""),
            TAKEOVER,
            "not scored yet, details may change",
            "jeszcze bez oceny, szczegóły mogą się zmienić",
        ),
    ],
)
def test_a_warning_says_why_it_is_no_more(found, rule, english, polish):
    for language, words in (("en", english), ("pl", polish)):
        entry = new_message({CVE: found}, rule=rule, language=language)
        assert entry["tag"] == "warning" and impact(entry) == words
        assert ("CVSS" in entry["lines"][1]) == (found.cvss is not None), "a score is printed only when it was measured"


@pytest.mark.parametrize(
    "said",
    [
        "This flaw is actively exploited.",
        "We are aware of attacks that use this flaw.",
        "The flaw has been widely exploited.",
        "Exploitation has been observed.",
        "Fixes a zero-day.",
        "It was exploited\nin the wild.",
        "Exploited in targeted attacks.",
        "Servers are under active attack.",
        "Attackers are exploiting this flaw.",
        "Known to be exploited since May.",
        "Attacks have been observed.",
        "Exploitation of this vulnerability has been observed.",
        f"Exploitation of {CVE} on unmitigated appliances has been observed.",
        "Attackers are already exploiting this flaw.",
        "Attackers have exploited this flaw.",
        "The flaw is being actively attacked.",
        "Threat actors exploit this vulnerability to deploy web shells.",
    ],
)
@pytest.mark.parametrize("cves", [(CVE,), (CVE, "CVE-2099-0999")])
def test_no_message_denies_the_attacks_that_the_vendor_writes_about(said, cves):
    entry = new_message({cve: facts() for cve in cves}, text=said)
    assert "exploitation status unknown" in entry["body"], "CISA confirms it or nobody does: this is no claim either"
    assert entry["title"].startswith("CRITICAL")


@pytest.mark.parametrize(
    "said",
    [
        "It can be exploited by a remote attacker.",
        "Successful exploitation gives full control.",
        "Attackers could exploit this flaw.",
        "Exploitation of this flaw is possible over the network.",
        "No evidence of misuse.",
    ],
)
def test_a_text_about_what_an_attacker_could_do_is_no_report_of_attacks(said):
    assert "no known exploitation yet" in new_message({CVE: facts()}, text=said)["body"]


def test_an_unread_kev_catalogue_is_unknown_and_never_a_no():
    for language, unknown in (("en", "exploitation status unknown"), ("pl", "nie wiadomo, czy są ataki")):
        assert new_message({CVE: facts()}, known=False, language=language)["lines"][1].endswith(unknown)
    # A hit in the cached copy still counts, and so does CISA's own record.
    assert "exploited (CISA KEV)" in new_message({CVE: facts()}, known=False, kev=(CVE,))["body"]
    assert "exploited (CISA SSVC)" in new_message({CVE: facts(ssvc="active")}, known=False)["body"]
    assert "status unknown" in escalation("critical", facts(), "takeover", kev=None)["body"]


def test_an_advisory_without_a_cve_is_named_and_its_label_stays_approximate():
    osv = core.OsvFacts((), 9.0, True, False, {"cvss": [], "cwe": ["CWE-94"]})
    entry = new_message(text=f"Remote code execution. {GHSA}", osv=osv)
    assert entry["lines"][:2] == [
        "CRITICAL: nginx - rated critical (GHSA)",
        f"{GHSA} - CVSS 9.0 (approximate) - exploitation status unknown",
    ], "without a vector nothing says that it is reachable, and KEV lists no GHSA"
    osv = core.OsvFacts((), 8.9, True, False, {"cvss": [["GHSA/OSV", "3.1", None, RCE]], "cwe": ["CWE-94"]})
    entry = new_message({OTHER: facts(4.0, LOCAL)}, text=GHSA, osv=osv)
    assert entry["lines"][:2] == [
        f"CRITICAL: nginx - {RUNS_CODE}",
        f"{GHSA} (+1 more) - CVSS 8.9 (approximate) - exploitation status unknown",
    ], "the advisory that decided speaks, not the CVE beside it"


# --- versions ----------------------------------------------------------------------------------

RANGE = {"version": "0", "lessThan": "1.31.2", "status": "affected"}


@pytest.mark.parametrize(
    ("versions", "product", "fixed"),
    [
        ([RANGE], {}, "1.31.2"),
        ([RANGE, {"version": "2.0", "status": "unaffected"}], {}, "1.31.2"),
        ([RANGE, {"version": "2.0", "lessThan": "2.1.0", "status": "affected"}], {}, None),
        ([RANGE], {"defaultStatus": "affected"}, None),
        ([RANGE], {"defaultStatus": "unknown"}, None),
        ([RANGE, {"version": "1.31.2", "status": "unaffected"}], {"defaultStatus": "unknown"}, "1.31.2"),
        ([{**RANGE, "version": "22.0.10"}], {}, None),
        ([{**RANGE, "version": "1.31.2"}], {}, "1.31.2"),
        ([{**RANGE, "status": "unknown"}], {}, None),
        ([{**RANGE, "changes": [{"at": "1.30.9", "status": "unaffected"}]}], {}, None),
        ([{**RANGE, "lessThan": "1.31.*"}], {}, None),
        ([{**RANGE, "lessThan": "4f2a91c", "versionType": "git"}], {}, None),
        ([{"version": "0", "lessThanOrEqual": "1.31.2", "status": "affected"}], {}, None),
        ([{"version": "before 1.31.2", "status": "affected"}], {}, None),
    ],
)
def test_a_fixed_version_is_derived_only_from_one_stated_range(versions, product, fixed):
    affected = [{"product": "nginx", "versions": versions, **product}]
    evidence = core.cve_org_evidence({"containers": {"cna": {"affected": affected}}})
    assert evidence.get("fixed") == fixed
    entry = new_message({CVE: core.CveFacts(9.8, None, None, None, True, evidence=evidence)})
    assert entry["lines"][2].endswith(f"Fixed version: {fixed or 'unknown'}")


def test_a_distribution_or_several_fixes_send_the_reader_to_the_link():
    """A distribution fixes a flaw under its own version, and the fix of one CVE leaves the other one open."""
    found = facts(affected="curl 8.4.0 before 8.4.0", fixed="8.4.0")
    title = "DSA-9999-1 curl - security update"
    entry = new_message({CVE: found}, title=title, policy=Policy(("curl",), (), ()))
    assert entry["lines"][2] == "Fixed version: see the link"
    assert escalation("critical", found, "kev", title=title)["lines"][2] == "Fixed version: see the link"
    assert new_message({CVE: found}, title="curl 8")["lines"][2] == "Affected: curl before 8.4.0. Fixed version: 8.4.0"
    both = {CVE: facts(fixed="6.5.4"), OTHER: facts(8.5, fixed="7.2.2")}
    assert new_message(both)["lines"][2].endswith("Fixed version: see the link")
    assert new_message({**both, OTHER: facts(8.5, fixed="6.5.4")})["lines"][2].endswith("Fixed version: 6.5.4")


def test_an_attacker_with_a_login_did_not_bypass_it():
    account = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    entry = new_message({CVE: facts(9.9, account, cwe=["CWE-287"])}, rule=LOGIN)
    assert impact(entry) == "remote takeover risk, needs an account"


def test_a_long_version_list_is_cut_between_two_ranges():
    line = new_message({CVE: WIDE}, title="widget", policy=ANY)["lines"][2]
    assert line.startswith("Affected: 1.0.0 before 1.31.1; 2.0.0 before 2.31.2; ") and "; …. Fixed version:" in line
    # Cut when it was stored: the last range can end inside a version, so it is not shown.
    text = core._evidence_text("; ".join(f"widget {n}.0.0 before {n}.31.{n}" for n in range(1, 40)))
    shown = core._affected(facts(affected=text), "widget", 400, "en")
    assert text.endswith("…") and shown.endswith("; …")
    assert all(part.count(" before ") == 1 for part in shown.split("; ")[:-1])
    assert core._affected(facts(affected="widget " + "1" * 292 + "…"), "widget", 400, "en") == "unknown"


@pytest.mark.parametrize(
    ("title", "link", "page", "english", "polish"),
    [
        (
            "PHP 8.4.26 released!",
            "https://www.php.net/releases/8.4.26.php",
            {"php": core.PhpRelease((CVE,), (), ("8.4.26", "8.3.30"))},
            "Fixed version: 8.4.26, 8.3.30",
            "Poprawka: 8.4.26, 8.3.30",
        ),
        (
            "October Security Releases",
            "https://nodejs.org/en/blog/vulnerability/october-2099",
            {"node": core.NodejsRelease((CVE,), ("26.x", "24.x"))},
            "Fixed: new releases of 26.x, 24.x",
            "Poprawka: nowe wydania 26.x, 24.x",
        ),
        (
            "October Security Releases",
            "https://nodejs.org/en/blog/vulnerability/october-2099",
            {"node": core.NodejsRelease((CVE,), ())},
            "Fixed version: unknown",
            "Poprawka: brak danych",
        ),
    ],
    ids=["php", "nodejs", "nodejs-no-lines"],
)
def test_a_release_shows_what_it_fixes(title, link, page, english, polish):
    for language, words in (("en", english), ("pl", polish)):
        entry = new_message({CVE: facts()}, title=title, link=link, policy=ANY, language=language, **page)
        assert entry["lines"][2].endswith(words)


# --- the rest of the product -------------------------------------------------------------------


def test_a_digest_of_the_new_messages_is_readable():
    entries = [new_message({CVE: facts(cwe=["CWE-78"])}), escalation("critical", facts(7.8, LOCAL), "kev")]
    assert delivery.digest_message(entries)["body"].splitlines()[1:] == [
        f"- **CRITICAL: nginx - {RUNS_CODE}** ({CVE})",
        f"- **NOW EXPLOITED: nginx advisory - local access only** ({CVE})",
    ]


def test_a_message_that_an_earlier_release_queued_is_delivered_unchanged():
    old = {
        "kind": "new",
        "tag": "critical",
        "title": "CRITICAL: Example advisory",
        "body": "\n- **Severity:** CVSS 9.8 · EPSS none · SSVC none\n\n> Excerpt\n\n**Action:** check.",
        "ids": [CVE],
        "cves": [CVE],
        "levels": {CVE: "critical"},
        "source": "Example advisory",
        "link": LINK,
    }
    state = json.loads(json.dumps({**core.new_state(), "pending": [old]}))
    sent = []

    class Channel:
        id = "chat"

        def send(self, entry, http):
            sent.append((entry["title"], entry["body"]))
            return 200

    core.deliver(state, [Channel()], None, NOW)
    assert sent == [(old["title"], old["body"])] and state["pending"] == []


def test_a_late_kev_addition_uses_the_evidence_that_is_still_on_record():
    state = core.new_state()
    state["seen"][CVE] = {"at": NOW - DAY, "outcome": "panel"}
    core.sweep_kev(state, {CVE: NOW // DAY}, NOW, thresholds=TAKEOVER)
    assert impact(checked(state["pending"].pop())) == "impact not known yet"
    state["cache"][CVE] = {"at": NOW - DAY, "evidence": facts(cwe=["CWE-78"]).evidence}
    core.sweep_kev(state, {CVE: NOW // DAY}, NOW, thresholds=TAKEOVER)
    assert impact(checked(state["pending"].pop())) == RUNS_CODE
