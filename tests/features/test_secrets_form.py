"""The credential fields of the notifier form on /config, driven through the real web app (#276).

The rules every test here serves: a typed value reaches ``secrets.json`` and the notifier, and nothing else; it is
accepted only where the browser's connection does not send it in clear text; and a stored value never follows a
notifier to a destination it was not entered for.
"""

from __future__ import annotations

import json
import logging
import re
import threading

import pytest
from fastapi.testclient import TestClient
from test_secrets_store import EMPTY_YAML, NEW, OLD, STORED, spellings
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from advisory_radar import web
from advisory_radar.catalogue import NOTIFIER_SPECS
from advisory_radar.config import STORED_SECRET_MARKER as MARKER
from advisory_radar.config import forwarded_allow_ips
from advisory_radar.http import RECENT_SAVES, RedactFilter
from advisory_radar.secrets_store import DESTINATION_KEYS, read_records
from advisory_radar.settings import SETTINGS_LOCK, save_settings
from advisory_radar.web import FORM_BODY_LIMIT, create_app
from test_config_forms import NEW_FIELDS, NOW, Page, block, confirm, notifier_rows

LOG = logging.getLogger("advisory_radar")
SECURE, PLAIN = "https://radar.example.com", "http://radar.example.com"
YAML = EMPTY_YAML + "overlay_references: [ELSEWHERE, TOKEN]\n"
VARIABLES = {"ELSEWHERE": "https://elsewhere.example.com/placeholder", "TOKEN": "placeholder-token-variable"}


@pytest.fixture(autouse=True)
def _detach_log_redaction():
    yield
    for installed in list(LOG.filters):
        if isinstance(installed, RedactFilter):
            LOG.removeFilter(installed)


@pytest.fixture
def secure(tmp_path) -> Page:
    return browser(tmp_path)


def browser(tmp_path, origin: str = SECURE, body: str = YAML, env: dict | None = None, **options) -> Page:
    page = Page(tmp_path, body=body, extra_env={**VARIABLES, **(env or {})}, **options)
    page.client.base_url = origin
    return page


def session(page: Page) -> dict[str, str]:
    """The cookie of the signed-in client, for a second client on another address."""
    name = "advisory_radar_session"
    return {name: page.client.cookies.get(name, domain="")}


def files(page: Page) -> tuple[bytes | None, ...]:
    paths = (page.tmp_path / "secrets.json", page.overlay_file)
    return tuple(path.read_bytes() if path.exists() else None for path in paths)


def records(page: Page) -> dict:
    return read_records(page.tmp_path / "secrets.json")[0]


def new_fields(kind: str, identifier: str = "n", values: dict | None = None) -> dict[str, str]:
    """What the add form posts for a type whose credentials are all typed."""
    plain, stored = STORED[kind]
    first = NOTIFIER_SPECS[kind].secret_keys[0]
    fields = {"new:id": identifier, "new:type": kind}
    fields |= {f"new:{key}": str(value) for key, value in plain.items() if value != MARKER}
    typed = {**stored, **(values or {})}
    return fields | {("new:reference" if key == first else f"new:{key}"): value for key, value in typed.items()}


def row_fields(kind: str, identifier: str = "n", **changes: str) -> dict[str, str]:
    """What the row of that notifier posts when nothing in it is touched."""
    plain = {key: str(value) for key, value in STORED[kind][0].items() if value != MARKER}
    fields = {f"field:{identifier}:{key}": value for key, value in {**plain, **changes}.items()}
    return {f"enabled:{identifier}": "1", **fields}


def save(page: Page, **fields: str):
    return page.post("/config/notifiers", **fields)


def added(page: Page, kind: str) -> Page:
    response = save(page, **new_fields(kind))
    assert response.status_code == 303, response.text
    return page


# --- every type ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", STORED)
def test_every_type_can_be_added_kept_and_rotated(secure, kind):
    fields, values = STORED[kind]
    added(secure, kind)
    [saved] = secure.overlay()["notifiers"]
    assert {key for key, value in saved.items() if value == MARKER} == set(values)
    assert records(secure)["n"]["values"] == values and records(secure)["n"]["set_at"] == NOW
    assert secure.runtime.cfg.missing_secrets == {}
    if kind != "smtp":
        assert confirm(secure, "n").status_code == 200 and len(secure.sent) == 1

    row = notifier_rows(secure.get().text)["n"]
    for key in values:
        assert re.search(
            rf"\(stored on \d{{4}}-\d\d-\d\d\)</span><input type='password' name='field:n:{key}' value='' "
            "autocomplete='new-password'",
            row,
        ), key
    assert not any(value in row for value in values.values())

    # An untouched row, empty credential fields included, keeps every value.
    empty = {f"field:n:{key}": "" for key in values}
    assert save(secure, **row_fields(kind), **empty).status_code == 303
    assert records(secure)["n"]["values"] == values

    # A new value for a credential that is not part of the destination replaces that one alone.
    rotatable = [key for key in values if key not in DESTINATION_KEYS[kind]]
    entered = {rotatable[0]: NEW} if rotatable else {"url": "https://moved.example.com/placeholder"}
    response = save(secure, **row_fields(kind), **{f"field:n:{key}": value for key, value in entered.items()})
    assert response.status_code == 303, response.text
    assert records(secure)["n"]["values"] == {**values, **entered}
    live = secure.runtime.cfg.notifiers[0]
    assert {key: live[key] for key in values} == {**values, **entered}


CHANGED = {"port": "2525", "use_tls": "false", "implicit_tls": "true", "room": "!other:example.org"}


#: Without the types whose url is their only credential: entering a new one is entering all of them.
MOVABLE = [(kind, key) for kind in STORED for key in DESTINATION_KEYS[kind] if set(STORED[kind][1]) != {key}]


@pytest.mark.parametrize(("kind", "key"), MOVABLE)
def test_a_changed_destination_is_refused_until_every_credential_is_typed_again(secure, kind, key):
    values = STORED[kind][1]
    added(secure, kind)
    before = files(secure)
    moved = CHANGED.get(key, "https://moved.example.com/x" if key in values else "moved.example.com")
    change = row_fields(kind, **{key: moved})
    others = [name for name in values if name != key]
    refused = save(secure, **change)
    assert refused.status_code == 400 and "Not saved" in refused.text
    assert "enter" in refused.text and files(secure) == before
    assert not any(spelling in refused.text for spelling in spellings(*values.values()))
    assert confirm(secure, "n").status_code == 200 if kind != "smtp" else True, "what runs is unchanged"
    if key == "use_tls":
        change["field:n:implicit_tls"] = "true"  # a stored smtp password needs one of the two
    assert save(secure, **change, **{f"field:n:{name}": values[name] for name in others}).status_code == 303
    assert secure.runtime.cfg.missing_secrets == {}


def test_a_stored_url_replaced_by_a_reference_does_not_take_the_token_along(secure):
    added(secure, "gotify")
    before = files(secure)
    change = {**row_fields("gotify"), "field:n:url": "${ELSEWHERE}"}
    refused = save(secure, **change)
    assert refused.status_code == 400 and "the destination changed, so enter token again" in refused.text
    assert files(secure) == before
    assert save(secure, **change, **{"field:n:token": NEW}).status_code == 303
    assert confirm(secure, "n").status_code == 200
    assert secure.sent[0]["url"].startswith(VARIABLES["ELSEWHERE"])


def test_going_back_to_the_destination_a_value_was_entered_for_needs_no_entry(secure):
    added(secure, "smtp")
    moved = secure.overlay()
    moved["notifiers"][0]["host"] = "moved.example.com"
    save_settings(secure.overlay_file, moved, now=NOW)
    # An unrelated edit of a row that is already broken stays possible; so does repairing it.
    assert save(secure, **row_fields("smtp", host="moved.example.com", to="new@example.com")).status_code == 303
    assert "destination changed" in secure.runtime.cfg.missing_secrets["n"]
    assert save(secure, **row_fields("smtp", host="third.example.com")).status_code == 400
    assert save(secure, **row_fields("smtp")).status_code == 303
    assert secure.runtime.cfg.missing_secrets == {}


def test_a_whole_reference_keeps_its_meaning_and_replaces_a_stored_value(secure):
    fields = {**new_fields("pushover"), "new:key": "${TOKEN}"}
    assert save(secure, **fields).status_code == 303
    assert secure.overlay()["notifiers"][0]["key"] == "${TOKEN}" and records(secure)["n"]["values"] == {"token": OLD}
    assert "(${TOKEN})" in notifier_rows(secure.get().text)["n"]
    assert save(secure, **{"enabled:n": "1", "field:n:token": "${TOKEN}"}).status_code == 303
    assert records(secure) == {} and OLD not in (secure.tmp_path / "secrets.json").read_text()


def test_a_reference_inside_a_longer_value_is_stored_and_sent_literally(secure):
    value = "${ELSEWHERE}-placeholder"
    assert save(secure, **new_fields("gotify", values={"token": value})).status_code == 303
    assert records(secure)["n"]["values"]["token"] == value == secure.runtime.notifiers[0].token


@pytest.mark.parametrize(
    ("kind", "values", "reason"),
    [
        ("gotify", {"token": "short"}, "must have 8 to 4096 characters"),
        ("gotify", {"token": MARKER}, "not the marker"),
        ("gotify", {"token": "placeholder\x07bell"}, "control character"),
        ("gotify", {"url": "http://gotify.example.com"}, "must be an https URL"),
        ("gotify", {"url": "https://127.0.0.1/x"}, "private or local address"),
    ],
)
def test_an_unusable_value_is_refused_in_words_and_never_given_back(secure, kind, values, reason):
    refused = save(secure, **new_fields(kind, values=values))
    assert refused.status_code == 400 and reason in refused.text
    assert "A credential field that is empty again has to be filled in again." in refused.text
    form = block(refused.text, "id='new-notifier'", "id='routes'")
    assert "name='new:id' value='n'" in form
    assert re.findall(r"type='password' name='([^']+)' value='([^']*)'", form) == [
        ("new:reference", ""),
        ("new:token", ""),
    ]
    assert files(secure) == (None, None)


def test_a_typed_url_is_resolved_before_it_is_stored(tmp_path):
    page = browser(tmp_path)
    asked = []

    def resolve(host):
        asked.append(host)
        return ["127.0.0.1"]

    app = create_app(page.runtime, page.env, clock=lambda: float(NOW), http=page.http, resolve=resolve)
    page.client = TestClient(app, base_url=SECURE, cookies=session(page))
    refused = save(page, **new_fields("gotify"))
    assert refused.status_code == 400 and "leads to a private or local address" in refused.text
    assert asked == ["gotify.example.com"] and files(page) == (None, None)
    # The documented way for a server at home: its url as a reference, its token typed.
    assert save(page, **{**new_fields("gotify"), "new:reference": "${ELSEWHERE}"}).status_code == 303


def test_a_stored_smtp_password_needs_tls(secure):
    refused = save(secure, **{**new_fields("smtp"), "new:use_tls": "false"})
    assert refused.status_code == 400 and "needs use_tls or implicit_tls" in refused.text
    assert files(secure) == (None, None)


# --- removing --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", STORED)
def test_every_stored_credential_has_its_own_remove_control(secure, kind):
    added(secure, kind)
    row = notifier_rows(secure.get().text)["n"]
    values = STORED[kind][1]
    assert set(re.findall(r"name='remove-secret:n:([a-z]+)'", row)) == set(values)
    key = list(values)[-1]
    before = files(secure)
    box = {f"remove-secret:n:{key}": "1"}
    if key in NOTIFIER_SPECS[kind].required:
        refused = save(secure, **row_fields(kind), **box)
        assert refused.status_code == 400 and f"needs {key}" in refused.text and files(secure) == before
        return
    clear = {"username": ""} if kind == "ntfy" else {}  # the user name and the password go together
    response = save(secure, **row_fields(kind, **clear), **box)
    if kind == "ntfy":  # the user name is part of the destination of its stored url
        assert response.status_code == 400 and "enter url again" in response.text and files(secure) == before
        response = save(secure, **row_fields(kind, **clear), **box, **{"field:n:url": values["url"]})
    assert response.status_code == 303, response.text
    assert key not in secure.overlay()["notifiers"][0] and key not in records(secure).get("n", {"values": {}})["values"]


def test_enter_in_a_field_saves_and_does_not_open_the_test_page(secure):
    page = added(secure, "gotify").get("/config").text
    form = page.split('action="/config/notifiers"', 1)[1].split("</form>", 1)[0]
    assert "formaction='/config/notifiers/test'" in form
    assert "formaction" not in form[form.index("<button") :].split(">", 1)[0], "a browser presses the first button"


def test_a_value_and_its_removal_in_one_save_are_refused(secure):
    added(secure, "webhook")
    before = files(secure)
    refused = save(secure, **row_fields("webhook"), **{"remove-secret:n:secret": "1", "field:n:secret": NEW})
    assert refused.status_code == 400 and "either enter secret or remove it" in refused.text
    assert NEW not in refused.text and files(secure) == before


def test_a_notifier_added_here_can_be_removed_with_its_credentials(secure):
    added(secure, "gotify")
    assert "name='remove:n'" in notifier_rows(secure.get().text)["n"]
    assert save(secure, **row_fields("gotify"), **{"remove:n": "1"}).status_code == 303
    assert secure.overlay()["notifiers"] == [] and records(secure) == {}
    assert secure.runtime.notifiers == []


def test_a_notifier_in_use_is_not_removed_and_the_page_says_where_it_is_used(secure):
    added(secure, "gotify")
    routes = {"route:1:tag": "critical", "route:1:notifiers": "n", "default": "n"}
    assert secure.post("/config/routes", **routes).status_code == 303
    before = files(secure)
    refused = save(secure, **row_fields("gotify"), **{"remove:n": "1"})
    assert refused.status_code == 400 and files(secure) == before
    assert "n is used by routing rule 1 and the default notifiers; change the routes first" in refused.text
    assert secure.post("/config/routes").status_code == 303
    assert save(secure, **row_fields("gotify"), **{"remove:n": "1"}).status_code == 303


ONE_YAML = "sources: []\nnotifiers:\n  - {id: hook, type: webhook, url: '${ELSEWHERE}', secret: '${TOKEN}'}\n"


def test_a_notifier_the_yaml_defines_gets_no_credential_field_and_no_removal(tmp_path):
    page = browser(tmp_path, body=ONE_YAML)
    row = notifier_rows(page.get().text)["hook"]
    assert "type='password'" not in row and "remove" not in row
    assert "name='field:hook:secret' value='${TOKEN}'" in row
    for fields, reason in (
        ({"field:hook:secret": NEW}, "a literal secret is never stored"),
        ({"remove:hook": "1"}, "defined in the YAML file"),
        (new_fields("gotify", "hook"), "is defined in the YAML config"),
    ):
        refused = save(page, **{"enabled:hook": "1", **fields})
        assert refused.status_code == 400 and reason in refused.text
        assert NEW not in refused.text and OLD not in refused.text
        assert files(page) == (None, None)


def test_a_refused_save_gives_the_reference_of_a_yaml_notifier_back(tmp_path):
    page = browser(tmp_path, body=ONE_YAML)
    broken = {"new:id": "n", "new:type": "gotify"}
    for posted, shown in (("${ELSEWHERE}", "${ELSEWHERE}"), (NEW, ""), ("", "")):
        refused = save(page, **{"enabled:hook": "1", "field:hook:secret": posted, **broken})
        assert refused.status_code == 400 and NEW not in refused.text
        assert f"name='field:hook:secret' value='{shown}'" in notifier_rows(refused.text)["hook"]
        assert ("has to be filled in again" in refused.text) == bool(posted)


# --- where a value may be typed --------------------------------------------------------------------------------


def through_proxy(page: Page, origin: str, peer: str, trusted: str, **headers: str) -> None:
    """Put the proxy handling of ``run`` in front of the app and send every request from ``peer``."""
    allowed = forwarded_allow_ips({"ADVISORY_RADAR_FORWARDED_ALLOW_IPS": trusted})
    app = ProxyHeadersMiddleware(page.app, trusted_hosts=allowed)
    cookies = session(page)
    page.client = TestClient(app, base_url=origin, client=(peer, 40000), cookies=cookies, headers=headers)


def assert_typing(page: Page, allowed: bool, reason: str = "only over HTTPS or on localhost") -> None:
    form = page.get("/config?add_notifier=gotify").text
    assert ("type='password'" in form) is allowed
    names = set(re.findall(r"name='(new:[^']+)'", block(form, "id='new-notifier'", "id='routes'")))
    assert names == {"new:type", "new:id", *NEW_FIELDS["gotify"]}
    if not allowed:
        section = block(form, "id='notifiers'", "id='routes'")
        assert section.count(reason) == 1 and "Use a ${NAME} or ${NAME_FILE} reference instead." in section
    response = save(page, **new_fields("gotify"))
    if allowed:
        assert response.status_code == 303, response.text
        return
    assert response.status_code == 400 and reason in response.text
    assert files(page) == (None, None)
    assert not any(spelling in response.text for spelling in spellings(*STORED["gotify"][1].values()))


@pytest.mark.parametrize(
    ("origin", "allowed"),
    [
        (SECURE, True),
        (PLAIN, False),
        ("http://198.18.0.5:8080", False),
        ("http://localhost:8080", True),
        ("http://127.0.0.1:8080", True),
        ("http://[::1]:8080", True),
        ("http://localhost.example.com", False),
        ("http://127.0.0.1.example.com", False),
    ],
)
def test_typing_needs_https_or_localhost(tmp_path, origin, allowed):
    assert_typing(browser(tmp_path, origin), allowed)


@pytest.mark.parametrize(
    ("trusted", "headers", "allowed"),
    [
        ("198.18.0.9", {"X-Forwarded-Proto": "https"}, True),
        ("198.18.0.9", {"X-Forwarded-Proto": "http"}, False),
        ("198.18.0.1", {"X-Forwarded-Proto": "https"}, False),  # the peer is not the listed proxy
    ],
)
def test_a_forwarded_scheme_counts_only_from_a_trusted_proxy(tmp_path, trusted, headers, allowed):
    page = browser(tmp_path)
    through_proxy(page, PLAIN, "198.18.0.9", trusted, **headers)
    assert_typing(page, allowed)


@pytest.mark.parametrize(
    "header", ["X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-IP", "Forwarded", "Via"]
)
def test_a_loopback_host_name_from_a_proxy_proves_nothing(tmp_path, header):
    """nginx sends its upstream's name as Host unless told otherwise, whatever the browser connected to."""
    page = browser(tmp_path)
    through_proxy(page, "http://127.0.0.1:8080", "198.18.0.9", "198.18.0.1", **{header: "https"})
    assert_typing(page, False)


def test_localhost_works_through_the_published_port_of_a_container(tmp_path):
    """The peer is then the bridge of the container network, never a loopback address."""
    page = browser(tmp_path)
    through_proxy(page, "http://localhost:8080", "198.18.0.1", "127.0.0.1")
    assert_typing(page, True)


@pytest.mark.parametrize(("insecure", "allowed"), [("", True), ("1", False)])
def test_the_operators_public_https_counts_with_a_secure_cookie_only(tmp_path, insecure, allowed):
    env = {"ADVISORY_RADAR_PUBLIC_HTTPS": "1", "ADVISORY_RADAR_INSECURE_COOKIES": insecure}
    assert_typing(browser(tmp_path, PLAIN, env=env), allowed)


def test_the_switch_removes_the_fields_and_refuses_a_posted_value(tmp_path):
    page = browser(tmp_path, env={"ADVISORY_RADAR_WEB_SECRETS": "0"})
    assert_typing(page, False, "switched off by ADVISORY_RADAR_WEB_SECRETS")


@pytest.mark.parametrize(
    "options", [{"origin": PLAIN}, {"env": {"ADVISORY_RADAR_WEB_SECRETS": "0"}}], ids=["http", "switched off"]
)
def test_without_typing_a_stored_value_is_kept_bound_and_can_be_removed(tmp_path, options):
    fields, values = STORED["webhook"]
    entry = {"id": "n", "type": "webhook", **fields}
    save_settings(tmp_path / "settings.json", {"notifiers": [entry]}, now=NOW, secrets={"n": values})
    page = browser(tmp_path, **options)
    row = notifier_rows(page.get().text)["n"]
    assert "type='password'" not in row and "field:n:secret" not in row and MARKER not in row
    assert save(page, **{"enabled:n": "1"}).status_code == 303
    assert records(page)["n"]["values"] == values
    before = files(page)
    refused = save(page, **{"enabled:n": "1", "field:n:url": "${ELSEWHERE}"})
    assert refused.status_code == 400 and "enter secret again" in refused.text and files(page) == before
    assert save(page, **{"enabled:n": "1", "remove-secret:n:secret": "1"}).status_code == 303
    assert records(page)["n"]["values"] == {"url": values["url"]}


def test_an_old_page_does_not_clear_a_reference_after_typing_was_switched_off(tmp_path):
    page = browser(tmp_path)
    assert save(page, **{**new_fields("webhook"), "new:secret": "${TOKEN}"}).status_code == 303
    row = notifier_rows(page.get().text)["n"]
    hidden = re.findall(r"<input type='hidden' name='([^']+)' value='1'>", row)
    old_page = {"enabled:n": "1", "field:n:url": "", "field:n:secret": "", **dict.fromkeys(hidden, "1")}
    later = browser(tmp_path, env={"ADVISORY_RADAR_WEB_SECRETS": "0"})
    assert "name='field:n:secret'" in notifier_rows(later.get().text)["n"]
    assert save(later, **old_page).status_code == 303
    assert later.overlay()["notifiers"][0]["secret"] == "${TOKEN}"
    assert save(later, **{"enabled:n": "1", "field:n:secret": ""}).status_code == 303
    assert "secret" not in later.overlay()["notifiers"][0], "the field of the present page clears it"


# --- CSRF, sign-in and stale saves ------------------------------------------------------------------------------

ACTIONS = {
    "save": {"field:n:token": NEW},
    "remove a value": {"remove-secret:n:token": "1"},
    "remove the notifier": {"remove:n": "1"},
}


@pytest.mark.parametrize("action", ACTIONS.values(), ids=ACTIONS)
def test_every_change_needs_the_form_token_a_session_and_a_current_page(secure, action):
    # Disabled, so a required credential may be removed: what refuses below is never the action itself.
    added(secure, "gotify")
    fields = {key: value for key, value in {**row_fields("gotify"), **action}.items() if key != "enabled:n"}
    state, before = secure.state(), files(secure)

    def post(client=secure.client, **changes):
        data = {key: value for key, value in {**state, **fields, **changes}.items() if value is not None}
        return client.post("/config/notifiers", data=data, follow_redirects=False)

    assert post(csrf=None).status_code == post(csrf="0" * 64).status_code == 403
    signed_out = post(TestClient(secure.app, base_url=SECURE))
    assert signed_out.status_code == 303 and signed_out.headers["location"] == "/login"
    stale = post(revision="0")
    assert stale.status_code == 409 and NEW not in stale.text
    assert post(fingerprint="0" * 64).status_code == 409
    assert files(secure) == before
    assert post().status_code == 303
    assert files(secure) != before


def test_two_tabs_that_replace_a_value_cannot_both_win(secure):
    """A rotation leaves the marker, so only the revision tells the second tab that the page is old."""
    added(secure, "gotify")
    assert save(secure, **row_fields("gotify")).status_code == 303  # from here on a rotation changes no other key
    state = secure.state()
    fields = {**row_fields("gotify"), "field:n:token": NEW}
    data = {**state, **fields}
    assert secure.client.post("/config/notifiers", data=data, follow_redirects=False).status_code == 303
    before = files(secure)
    second = secure.client.post("/config/notifiers", data={**data, "field:n:token": OLD})
    assert second.status_code == 409 and OLD not in second.text
    without = {key: value for key, value in data.items() if key != "revision"}
    refused = secure.client.post("/config/notifiers", data=without)
    assert refused.status_code == 400 and "no overlay revision" in refused.text
    assert files(secure) == before


# --- the damaged file, the page text and the limits --------------------------------------------------------------


def test_a_damaged_file_is_announced_and_no_save_replaces_it(secure):
    added(secure, "gotify")
    assert save(secure, **row_fields("gotify"), **new_fields("pushover", "other")).status_code == 303
    (secure.tmp_path / "secrets.json").write_text("{")
    text = secure.get().text
    assert "no credential can be stored" in text and "Move that file away" in text
    rows = {**row_fields("gotify"), "enabled:other": "1"}
    assert save(secure, **rows).status_code == 303
    assert (secure.tmp_path / "secrets.json").read_text() == "{", "a save that enters nothing keeps the evidence"
    values = {f"field:n:{key}": value for key, value in STORED["gotify"][1].items()}
    refused = save(secure, **rows, **values)
    assert refused.status_code == 400 and "move that file away" in refused.text
    assert (secure.tmp_path / "secrets.json").read_text() == "{"
    (secure.tmp_path / "secrets.json").unlink()
    assert save(secure, **rows, **values).status_code == 303
    assert set(records(secure)) == {"n"} and set(secure.runtime.cfg.missing_secrets) == {"other"}


def test_a_composed_id_takes_references_only(tmp_path):
    env = {"TENANT": "north"}
    page = browser(tmp_path, body=YAML.replace("overlay_references: [", "overlay_references: [TENANT, "), env=env)
    before = files(page)
    refused = save(page, **new_fields("gotify", "tenant-${TENANT}"))
    assert refused.status_code == 400 and "use a plain id to type a credential" in refused.text
    assert files(page) == before
    fields = {**new_fields("gotify", "tenant-${TENANT}"), "new:reference": "${ELSEWHERE}", "new:token": "${TOKEN}"}
    assert save(page, **fields).status_code == 303
    text = page.get().text
    assert "tenant-${TENANT}" in text and "field:tenant-${TENANT}:token" not in text, "a field that would be refused"


def test_the_reference_of_a_composed_id_can_be_cleared_over_https(tmp_path):
    env = {"TENANT": "north"}
    page = browser(tmp_path, body=YAML.replace("overlay_references: [", "overlay_references: [TENANT, "), env=env)
    name = "tenant-${TENANT}"
    assert save(page, **{"new:id": name, "new:type": "webhook", "new:reference": "${ELSEWHERE}"}).status_code == 303
    row = {f"enabled:{name}": "1", f"field:{name}:secret": "${TOKEN}"}
    assert save(page, **row).status_code == 303
    assert page.overlay()["notifiers"][0]["secret"] == "${TOKEN}"
    assert save(page, **{**row, f"field:{name}:secret": ""}).status_code == 303
    entry = page.overlay()["notifiers"][0]
    assert "secret" not in entry and entry["url"] == "${ELSEWHERE}"


@pytest.mark.parametrize("answer", [OSError("no answer"), ()], ids=["failure", "no address"])
def test_a_typed_url_whose_host_cannot_be_looked_up_is_not_stored(tmp_path, answer):
    def resolve(host):
        if isinstance(answer, OSError):
            raise answer
        return answer

    page = browser(tmp_path)
    app = create_app(page.runtime, page.env, clock=lambda: float(NOW), http=page.http, resolve=resolve)
    page.client = TestClient(app, base_url=SECURE, cookies=session(page))
    refused = save(page, **new_fields("gotify"))
    assert refused.status_code == 400 and "has no address now" in refused.text
    assert files(page) == (None, None)


def test_only_the_url_fields_of_the_page_are_looked_up(tmp_path):
    asked = []

    def resolve(host):
        asked.append(host)
        return ("93.184.216.34",)

    page = added(browser(tmp_path), "webhook")
    app = create_app(page.runtime, page.env, clock=lambda: float(NOW), http=page.http, resolve=resolve)
    page.client = TestClient(app, base_url=SECURE, cookies=session(page))
    unknown = {f"field:other{n}:url": f"https://host{n}.example.com/placeholder" for n in range(50)}
    values = {"field:n:url": "https://new.example.com/placeholder", "field:n:secret": NEW}
    assert save(page, **{"enabled:n": "1", **values, **unknown}).status_code == 303
    assert set(asked) == {"new.example.com"}


def test_a_lookup_that_does_not_end_holds_no_request(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "TYPED_URL_LOOKUP_SECONDS", 0.05)
    release, asked = threading.Event(), []

    def resolve(host):
        asked.append(host)
        release.wait(30)
        return ("93.184.216.34",)

    page = browser(tmp_path)
    app = create_app(page.runtime, page.env, clock=lambda: float(NOW), http=page.http, resolve=resolve)
    page.client = TestClient(app, base_url=SECURE, cookies=session(page))
    try:
        for _ in range(web.TYPED_URL_LOOKUPS + 3):
            refused = save(page, **new_fields("gotify"))
            assert refused.status_code == 400 and "did not finish" in refused.text
        assert len(asked) == web.TYPED_URL_LOOKUPS and files(page) == (None, None)
    finally:
        release.set()


def test_a_lookup_that_could_not_start_keeps_no_place(secure, monkeypatch):
    def refuse(thread):
        raise RuntimeError("can't start new thread")

    real = threading.Thread.start
    with monkeypatch.context() as patch:
        patch.setattr(threading.Thread, "start", lambda t: refuse(t) if t.name.endswith("(look_up)") else real(t))
        for _ in range(web.TYPED_URL_LOOKUPS):
            assert save(secure, **new_fields("gotify")).status_code == 500
    assert save(secure, **new_fields("gotify")).status_code == 303


def test_a_url_field_that_the_page_does_not_draw_is_not_looked_up(tmp_path):
    asked = []

    def resolve(host):
        asked.append(host)
        return ("93.184.216.34",)

    page = added(browser(tmp_path), "smtp")
    app = create_app(page.runtime, page.env, clock=lambda: float(NOW), http=page.http, resolve=resolve)
    page.client = TestClient(app, base_url=SECURE, cookies=session(page))
    save(page, **{"enabled:n": "1", "field:n:url": "https://new.example.com/placeholder"})
    assert save(page, **{**new_fields("gotify"), "new:id": "a${TOKEN}"}).status_code == 400
    assert asked == []


def test_refused_values_do_not_pile_up_in_the_log_filter(secure):
    redactor = secure.runtime._redactor
    before = len(redactor.raw)
    for n in range(3 * RECENT_SAVES):
        value = f"refused-placeholder-{n}\x07"
        assert save(secure, **new_fields("gotify", values={"token": value})).status_code == 400
        assert value.strip() in redactor.raw, "it can still be logged"
    assert len(redactor.raw) <= before + 2 * RECENT_SAVES
    added(secure, "gotify")
    for n in range(2 * RECENT_SAVES):
        save(secure, **new_fields("gotify", values={"token": f"refused-placeholder-{n}\x07"}))
    assert set(STORED["gotify"][1].values()) <= set(redactor.raw), "a stored value stays known"


def test_no_name_is_looked_up_while_the_settings_are_locked(tmp_path):
    held = []

    def resolve(host):
        held.append(SETTINGS_LOCK._is_owned())
        return ("93.184.216.34",)

    page = browser(tmp_path)
    app = create_app(page.runtime, page.env, clock=lambda: float(NOW), http=page.http, resolve=resolve)
    client = TestClient(app, base_url=SECURE, cookies=session(page))
    page.client = client
    assert save(page, **new_fields("gotify")).status_code == 303
    assert held == [False]


def test_the_page_says_how_the_values_are_kept_and_no_response_is_cached(secure):
    response = secure.get("/config?add_notifier=ntfy")
    for words in ("not encrypted", "backups of the data volume contain it", "${NAME_FILE} is stronger"):
        assert words in response.text
    assert "<script" not in response.text
    assert response.headers["cache-control"] == "no-store"
    assert save(secure, **{"new:id": "n", "new:type": "ntfy"}).headers["cache-control"] == "no-store"
    assert save(secure, **new_fields("gotify")).headers["cache-control"] == "no-store"


def test_the_body_limit_holds(secure):
    response = save(secure, **new_fields("gotify", values={"token": "x" * FORM_BODY_LIMIT}))
    assert response.status_code == 413 and files(secure) == (None, None)


# --- no echo ----------------------------------------------------------------------------------------------------


def test_a_typed_value_appears_nowhere_after_any_failure(tmp_path, monkeypatch):
    """A sentinel scan over all loggers, pages, headers and stored documents, after each way a save can fail."""
    url, token = "https://sentinel.example.com/placeholder?a=b+c", "placeholder/sentinel+token"
    logged: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record):
            logged.append(self.format(record))

    def explode(method, target, headers, body):
        raise RuntimeError(f"failed for {target} with {headers}")

    root, handler = logging.getLogger(), Collect(level=logging.DEBUG)
    levels = root.level, LOG.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    LOG.setLevel(logging.DEBUG)
    seen: dict[str, str] = {}
    try:
        page = browser(tmp_path, http=explode)
        page.client = TestClient(page.app, base_url=SECURE, cookies=session(page), raise_server_exceptions=False)
        fields = new_fields("gotify", values={"url": url, "token": token})

        def attempt(name: str, status: int, client=page.client, **changes) -> None:
            response = client.post(
                "/config/notifiers", data={**page.state(), **fields, **changes}, follow_redirects=False
            )
            assert response.status_code == status, name
            seen[name] = f"{response.headers}\n{response.text}"

        attempt("validation", 400, **{"new:id": "not a valid id"})
        attempt("missing key", 400, **{"new:type": "matrix", "new:token": token})
        attempt("build", 400, **{"new:priority": "high"})
        attempt("stale", 409, revision="7")
        attempt("another document", 409, fingerprint="0" * 64)
        attempt("form token", 403, csrf="0" * 64)
        attempt("too large", 413, padding="x" * FORM_BODY_LIMIT)
        plain = TestClient(page.app, base_url=PLAIN, cookies=session(page))
        attempt("plain http", 400, plain)
        for target in ("save_settings", "form_draft"):

            def crash(*args, **kwargs):
                raise RuntimeError(f"crashed with {token} and {url} in {args} {kwargs}")

            with monkeypatch.context() as patched:
                patched.setattr(f"advisory_radar.web.{target}", crash)
                attempt(f"crash in {target}", 500, **({"new:priority": "high"} if target == "form_draft" else {}))
        assert files(page) == (None, None)
        LOG.error("a later line quotes %s and %s", token, url)

        attempt("saved", 303)
        seen["failed send"] = confirm(page, "n").text
        unsaved = {**page.state(), "id": "n", "field:n:token": f"{token}-unsaved", "field:n:url": url}
        seen["test button"] = page.client.post("/config/notifiers/test", data=unsaved).text
        for path in ("/", "/config", "/config?add_notifier=gotify", "/runs", "/sources", "/metrics", "/api/state"):
            response = page.get(path)
            seen[path] = f"{response.headers}\n{response.text}"
    finally:
        root.removeHandler(handler)
        root.setLevel(levels[0])
        LOG.setLevel(levels[1])
    for name in ("settings.json", "state.json"):
        seen[name] = (tmp_path / name).read_text()
    seen["log"] = "\n".join(logged)
    assert "a later line quotes [redacted] and [redacted]" in seen["log"]
    assert "saving notifiers failed: RuntimeError in crash" in seen["log"]
    for name, text in seen.items():
        for spelling in spellings(url, token):
            assert spelling not in text, name


def test_the_test_button_never_uses_an_unsaved_field(secure):
    added(secure, "gotify")
    form = {**row_fields("gotify"), "field:n:url": "https://unsaved.example.com", "field:n:token": NEW}
    ask = secure.post("/config/notifiers/test", id="n", **form)
    assert ask.status_code == 200 and "unsaved.example.com" not in ask.text and NEW not in ask.text
    assert confirm(secure, "n").status_code == 200
    assert [json.dumps(item["url"]) for item in secure.sent] == ['"https://gotify.example.com/message"']
