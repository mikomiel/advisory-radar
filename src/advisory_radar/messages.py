"""The words a notification is written in: one catalogue per language, and nothing else.

``language`` in ``config.yml`` picks the language of every human-readable string the product writes into a
notification: the first word of a title, what the vulnerability allows, whether it is exploited, the versions, what
the reader was told before, the digest wording, the Adobe bulletin messages, the words the service itself writes for a
changed web page and the ``test-notify`` message. Text that came from a feed or a vendor page is never translated: it
is not in the catalogue and passes through unchanged. The web UI is English whatever the setting.

The routing tag a notifier receives (``critical`` or ``warning``) is not text. ``routing`` matches on it, so it
stays English in every language and only the ``level.*`` words a reader sees are translated.

The catalogue is flat on purpose: a key names one string, a placeholder is a ``str.format`` field, and a
template holds no literal brace. ``tests/test_messages.py`` pins that both languages carry exactly the same
keys and the same placeholders, so a string added to one language and forgotten in the other fails a test
instead of failing a notification. English is the default. ``core._fit`` keeps a message within its limits, and
``tests/test_short_message.py`` checks every text here in the tightest one, so keep a new text short.

This module imports nothing from the package: ``config`` validates the option with it, ``delivery`` stays free
of ``core``, and ``core`` renders with it.
"""

from __future__ import annotations

#: The language a configuration that states none gets.
DEFAULT_LANGUAGE = "en"

_EN = {
    # The first word of a title, in capitals. "exploited" is no level: it replaces the word of a critical message.
    "level.critical": "CRITICAL",
    "level.warning": "WARNING",
    "level.exploited": "EXPLOITED",
    # The first word of an escalation.
    "level.now": "now {word}",
    # The CVE that decided, and how many others the message is about.
    "ids.more": "{ids} (+{count} more)",
    "ids.more_unmeasured": "{ids} (+{count} more, {unmeasured} not measured)",
    # What the CVE that decided allows, or why it is no more than a warning. ``core.level_detail`` shows some of the
    # English ones on the pages and stores them, so a change there changes the pages too.
    "impact.code": "remote code execution",
    "impact.bypass": "login bypass",
    "impact.takeover": "remote takeover risk",
    "impact.no_login": "no login needed",
    "impact.account": "needs an account",
    # A forecast, not an observation.
    "impact.epss": "high attack forecast (EPSS)",
    "impact.label": "rated critical (GHSA)",
    "impact.unknown": "impact not known yet",
    "impact.unscored": "not scored yet, details may change",
    "impact.still_unscored": "still without a confirmed score",
    "impact.incomplete": "not fully measured",
    "impact.remote": "remote attack, no login needed",
    "impact.score": "score below {bar}",
    "impact.remote_score": "remote attack scored below {bar}",
    "impact.login": "needs a login",
    "impact.interaction": "needs user interaction",
    "impact.login_interaction": "needs a login and user action",
    "impact.adjacent": "adjacent network only",
    "impact.local_only": "local access only",
    "impact.total": "total impact (CISA)",
    "impact.kev_unread": "KEV catalogue not read",
    "impact.denial": "denial of service only",
    "impact.low": "low impact",
    "impact.no_vector": "no readable CVSS vector",
    "exploitation.kev": "exploited (CISA KEV)",
    "exploitation.ssvc": "exploited (CISA SSVC)",
    "exploitation.none": "not in CISA KEV",
    "exploitation.unknown": "exploitation status unknown",
    "versions.affected": "Affected: {versions}.",
    "versions.fixed": "Fixed version: {versions}",
    "versions.fixed_lines": "Fixed: new releases of {versions}",
    "versions.fixed_elsewhere": "Fixed version: see the link",
    "versions.unknown": "unknown",
    "versions.see_link": "see the link",
    # The words between two versions of a range.
    "versions.before": "before",
    "versions.up_to": "up to",
    # The severity line. CVSS, EPSS, SSVC and KEV are names and are written as they are.
    "metrics.none": "none",
    "metrics.cvss_approximate": "{score} (OSV label, approximate)",
    "metrics.cvss_label": "CVSS {score} (approximate)",
    "judge.unknown": "unknown (no CVE id and no OSV score)",
    "judge.ghsa_severity": "OSV GHSA severity {score} (approximate); {line}",
    "judge.more_cves": "{cve}: {line} (+{count} more CVEs)",
    "judge.unscored": "{line} (+{count} CVEs unscored)",
    # Why a warning is one, for the pages.
    "note.incomplete": "Incomplete severity data; treated as unknown.",
    "note.ghsa_decides": "An advisory in this item without a CVE id decides the severity.",
    "note.enrich_failed": "The CVE list could not be read from the source.",
    # The one message about a warning that stayed in the panel and whose CVEs got no score while they were watched.
    "note.unmeasured": "Not measured again; only an addition to CISA KEV is still reported.",
    # What a decision model made of the description of a CVE without a score (``decide``).
    "estimate.line": "Model estimate, not a measured score: {facts}",
    "estimate.model": "Model: {model}",
    "estimate.attack_vector.network": "reachable over the network",
    "estimate.attack_vector.adjacent": "reachable from the local network",
    "estimate.attack_vector.local": "needs local access",
    "estimate.impact.code_execution": "code execution",
    "estimate.impact.auth_bypass": "login bypass",
    "estimate.impact.privilege_escalation": "higher privileges",
    "estimate.impact.data_access": "access to data",
    "estimate.impact.denial_of_service": "denial of service",
    "estimate.needs_login.yes": "needs a login",
    "estimate.needs_login.no": "no login",
    "estimate.needs_user_action.yes": "needs user action",
    "estimate.needs_user_action.no": "no user action",
    # An escalation: what the reader was told before.
    "escalation.previously": "Previously {before} ({day})",
    "escalation.before.suppressed": "recorded as LOW and not sent",
    "escalation.before.low_impact": "recorded and not sent",
    "escalation.before.sent": "sent as a warning",
    "escalation.before.sent_critical": "sent as critical",
    "escalation.before.panel": "recorded in the panel and not sent",
    "escalation.before.backlog": "recorded as older news and not sent",
    "escalation.before.recorded": "recorded",
    # The words the service writes for a changed web page, when the page has no text of its own to show: the
    # summary of a changedetection.io watch, and the title and summary of a webhook payload that names no watch
    # or carries no diff. An item stores the key and its fields, so the language is chosen when the message is
    # written, not when the source is read.
    "item.summary.page_changed": "Page changed (last_changed={changed}).",
    "item.summary.no_diff": "page changed",
    # The summary of a CSAF advisory. The words around the statements are the service's and the statements are the
    # vendor's; every language says they are not a check of the versions the reader runs.
    "item.summary.csaf": "Vendor statements, revision {version} of {id}; not a check of your installed versions. "
    "{statements}",
    "item.title.change": "change",
    # A digest. The title is ``<LEVEL>: <this>``; the count picks the singular or the plural form.
    "digest.title.one": "digest of {count} advisory",
    "digest.title.other": "digest of {count} advisories",
    "digest.untitled": "(untitled advisory)",
    "digest.omitted": "(+{count} more not listed)",
    # An Adobe Commerce bulletin.
    "adobe.decision": "To decide: must customers be told?",
    "adobe.exploited": "exploited: {answer}",
    "adobe.cvss": "highest CVSS {score}",
    "adobe.login": "login needed: {answer}",
    "adobe.unknown": "unknown",
    "adobe.auth.none_critical": "not applicable",
    "adobe.auth.yes": "yes",
    "adobe.auth.no": "no",
    "adobe.exploited.yes": "yes",
    "adobe.exploited.unknown": "unknown",
    "adobe.exploited.kev": "yes (CISA KEV)",
    # ``advisory-radar test-notify``. The title is ``<LEVEL>: <this>``.
    "test.title": "advisory-radar test notification",
    "test.body": "- **Severity:** test\n- **Note:** if you read this, delivery works.",
}

_PL = {
    "level.critical": "krytyczne",
    "level.warning": "ostrzeżenie",
    "level.exploited": "atakowane",
    "level.now": "teraz {word}",
    "ids.more": "{ids} (+{count} więcej)",
    "ids.more_unmeasured": "{ids} (+{count} więcej, w tym {unmeasured} bez pomiaru)",
    "impact.code": "zdalne wykonanie kodu",
    "impact.bypass": "obejście logowania",
    "impact.takeover": "ryzyko zdalnego przejęcia",
    "impact.no_login": "bez logowania",
    "impact.account": "wymaga konta",
    "impact.epss": "wysoka prognoza ataków (EPSS)",
    "impact.label": "ocenione jako krytyczne (GHSA)",
    "impact.unknown": "skutki jeszcze nieznane",
    "impact.unscored": "jeszcze bez oceny, szczegóły mogą się zmienić",
    "impact.still_unscored": "nadal bez potwierdzonej oceny",
    "impact.incomplete": "niepełne dane",
    "impact.remote": "atak zdalny bez logowania",
    "impact.score": "ocena poniżej {bar}",
    "impact.remote_score": "atak zdalny z oceną poniżej {bar}",
    "impact.login": "wymaga logowania",
    "impact.interaction": "wymaga działania użytkownika",
    "impact.login_interaction": "wymaga konta i akcji użytkownika",
    "impact.adjacent": "tylko z sieci lokalnej",
    "impact.local_only": "tylko z dostępem lokalnym",
    "impact.total": "pełny skutek (CISA)",
    "impact.kev_unread": "nie odczytano katalogu KEV",
    "impact.denial": "tylko odmowa usługi",
    "impact.low": "niewielki skutek",
    "impact.no_vector": "brak czytelnego wektora CVSS",
    "exploitation.kev": "wykorzystywane (CISA KEV)",
    "exploitation.ssvc": "wykorzystywane (CISA SSVC)",
    "exploitation.none": "brak w CISA KEV",
    "exploitation.unknown": "nie wiadomo, czy są ataki",
    "versions.affected": "Podatne: {versions}.",
    "versions.fixed": "Poprawka: {versions}",
    "versions.fixed_lines": "Poprawka: nowe wydania {versions}",
    "versions.fixed_elsewhere": "Poprawka: patrz link",
    "versions.unknown": "brak danych",
    "versions.see_link": "patrz link",
    "versions.before": "przed",
    "versions.up_to": "do",
    "metrics.none": "brak",
    "metrics.cvss_approximate": "{score} (etykieta OSV, ocena przybliżona)",
    "metrics.cvss_label": "CVSS {score} (przybliżone)",
    "judge.unknown": "nieznana (brak identyfikatora CVE i brak oceny w OSV)",
    "judge.ghsa_severity": "ważność GHSA wg OSV {score} (przybliżona); {line}",
    "judge.more_cves": "{cve}: {line} (+{count} CVE więcej)",
    "judge.unscored": "{line} (+{count} CVE bez oceny)",
    "note.incomplete": "Niepełne dane o ważności; traktowane jako nieznane.",
    "note.ghsa_decides": "O ważności decyduje biuletyn w tej pozycji, który nie ma identyfikatora CVE.",
    "note.enrich_failed": "Nie udało się odczytać listy CVE ze źródła.",
    "note.unmeasured": "Nie będzie już mierzone; zgłoszone zostanie tylko dodanie do CISA KEV.",
    "estimate.line": "Szacunek modelu, nie zmierzona ocena: {facts}",
    "estimate.model": "Model: {model}",
    "estimate.attack_vector.network": "atak przez sieć",
    "estimate.attack_vector.adjacent": "atak z sieci lokalnej",
    "estimate.attack_vector.local": "wymaga dostępu lokalnego",
    "estimate.impact.code_execution": "wykonanie kodu",
    "estimate.impact.auth_bypass": "obejście logowania",
    "estimate.impact.privilege_escalation": "wyższe uprawnienia",
    "estimate.impact.data_access": "dostęp do danych",
    "estimate.impact.denial_of_service": "odmowa usługi",
    "estimate.needs_login.yes": "wymaga logowania",
    "estimate.needs_login.no": "bez logowania",
    "estimate.needs_user_action.yes": "wymaga działania użytkownika",
    "estimate.needs_user_action.no": "bez działania użytkownika",
    "escalation.previously": "Wcześniej {before} ({day})",
    "escalation.before.suppressed": "ocenione nisko i niewysłane",
    "escalation.before.low_impact": "zapisane i niewysłane",
    "escalation.before.sent": "wysłane jako ostrzeżenie",
    "escalation.before.sent_critical": "wysłane jako krytyczne",
    "escalation.before.panel": "zapisane w panelu i niewysłane",
    "escalation.before.backlog": "zapisane jako starsze i niewysłane",
    "escalation.before.recorded": "zapisane",
    "item.summary.page_changed": "Strona uległa zmianie (last_changed={changed}).",
    "item.summary.no_diff": "strona uległa zmianie",
    "item.summary.csaf": "Oświadczenia dostawcy, rewizja {version} dokumentu {id}; to nie jest sprawdzenie Twoich "
    "zainstalowanych wersji. {statements}",
    "item.title.change": "zmiana",
    # "zestawienie" takes the genitive: one form for a single advisory, one for every other count.
    "digest.title.one": "zestawienie {count} biuletynu",
    "digest.title.other": "zestawienie {count} biuletynów",
    "digest.untitled": "(biuletyn bez tytułu)",
    "digest.omitted": "(+{count} więcej poza listą)",
    "adobe.decision": "Do decyzji: czy powiadomić klientów?",
    "adobe.exploited": "ataki: {answer}",
    "adobe.cvss": "maks. CVSS: {score}",
    "adobe.login": "wymaga konta: {answer}",
    "adobe.unknown": "brak danych",
    "adobe.auth.none_critical": "nie dotyczy",
    "adobe.auth.yes": "tak",
    "adobe.auth.no": "nie",
    "adobe.exploited.yes": "tak",
    "adobe.exploited.unknown": "brak danych",
    "adobe.exploited.kev": "tak (CISA KEV)",
    "test.title": "powiadomienie testowe advisory-radar",
    "test.body": "- **Ważność:** test\n- **Uwaga:** jeśli to czytasz, dostarczanie działa.",
}

#: Language code -> its catalogue. The order is the order the configuration error names the codes in.
CATALOGUE: dict[str, dict[str, str]] = {"en": _EN, "pl": _PL}
LANGUAGES = tuple(CATALOGUE)


def text(language: str, key: str, **fields: object) -> str:
    """The catalogue string ``key`` in ``language``, with ``fields`` filled into its placeholders.

    An unknown language or key is a programming error and raises ``KeyError``: the configuration validates the
    language, and the catalogue test pins the keys, so a lookup that fails here means the code asked for
    something the catalogue does not hold.
    """
    return CATALOGUE[language][key].format(**fields)


def level_title(language: str, tag: str, subject: str, *, escalated: bool = False) -> str:
    """``CRITICAL: <subject>``: the title every message starts with. ``tag`` names a ``level.*`` word."""
    word = text(language, f"level.{tag}")
    return f"{(text(language, 'level.now', word=word) if escalated else word).upper()}: {subject}"
