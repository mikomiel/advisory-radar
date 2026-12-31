"""The inventory import: three input formats, hard limits, a stored document that is checked when it is read."""

from __future__ import annotations

import ast
import copy
import json
import logging
import os
import stat
from pathlib import Path

import pytest

from advisory_radar import applicability, core, inventory
from advisory_radar.config import ConfigError, load_config
from advisory_radar.inventory import Inventory, InventoryError, parse
from inventory_fixtures import (
    AFFECTED_NPM,
    PACKAGE,
    cyclonedx,
    osv_facts,
    osv_scanner,
    sbom_component,
    scan_finding,
    scan_with_ranges,
    spdx,
)

NOW = 1_790_000_000
DAY = 86400
GHSA = "GHSA-AAAA-BBBB-CCCC"


def document_of(data: bytes, name: str = "sbom.json") -> dict:
    return parse(data, name=name, now=NOW, origin="upload")


def components_of(data: bytes) -> list[tuple[str, str, str]]:
    return [(item["ecosystem"], item["name"], item["version"]) for item in document_of(data)["components"]]


# --- nothing is executed ------------------------------------------------------------------------------


def test_the_modules_that_read_an_imported_file_can_start_no_process_and_open_no_socket():
    """A tripwire for the rule that no scanner runs here: the readers import no way to start a process, open a
    socket (which a container runtime's socket would need) or run text as code."""
    root = Path(inventory.__file__).parent
    modules = {"subprocess", "socket", "pty", "ctypes", "multiprocessing", "pickle", "marshal", "runpy"}
    calls = {"system", "popen", "eval", "exec", "execv", "execve", "spawnl", "spawnv", "fork", "__import__"}
    for name in ("inventory.py", "versions.py", "applicability.py"):
        tree = ast.parse((root / name).read_text())
        imported = {
            alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names
        } | {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
        called = {
            node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        }
        assert not imported & modules, (name, imported & modules)
        assert not called & calls, (name, called & calls)


# --- identifiers and names ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "identifier",
    [
        "GHSA-AAAA-BBBB-CCCC",
        "ghsa-aaaa-bbbb-cccc",
        "GhSa-AaAa-bBbB-cCcC",
        "cve-2026-0001",
        "CVE-2026-0001",
        "pysec-2026-1",
    ],
)
def test_identifiers_are_normalised_exactly_as_the_pass_normalises_them(identifier):
    assert inventory.normalise_id(identifier) == core._normalise_id(identifier)


def test_package_names_are_normalised_the_way_each_ecosystem_compares_them():
    assert inventory.normalise_name("PyPI", "Foo_Bar.baz") == "foo-bar-baz"
    assert inventory.normalise_name("npm", "@Scope/Name") == "@scope/name"
    assert inventory.normalise_name("crates.io", "Serde_Json") == "serde-json"
    assert inventory.normalise_name("Go", "github.com/Example/Mod") == "github.com/Example/Mod"
    assert inventory.normalise_name("Packagist", "Vendor/Package-Name") == "vendor/package-name"


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        ("pkg:npm/left-pad@1.3.0", ("npm", "left-pad", "1.3.0")),
        ("pkg:npm/%40scope/name@1.0.0", ("npm", "@scope/name", "1.0.0")),
        ("pkg:npm/@scope/name@1.0.0", ("npm", "@scope/name", "1.0.0")),
        ("pkg:npm/@scope/name", ("npm", "@scope/name", "")),
        ("pkg:pypi/Django@4.2.1", ("PyPI", "Django", "4.2.1")),
        ("pkg:golang/example.org/mod/v2@v2.1.0", ("Go", "example.org/mod/v2", "v2.1.0")),
        ("pkg:cargo/serde@1.0.0", ("crates.io", "serde", "1.0.0")),
        ("pkg:maven/org.example/lib@1.0", ("Maven", "org.example:lib", "1.0")),
        ("pkg:npm/left-pad@1.3.0?arch=x86#sub/path", ("npm", "left-pad", "1.3.0")),
        ("PKG:NPM/Left-Pad@1.0.0", ("npm", "Left-Pad", "1.0.0")),
        ("pkg:deb/debian/openssl@3.0", None),
        ("pkg:oci/image@sha256%3Aabc", None),
        ("pkg:npm", None),
        ("pkg:npm/", None),
        ("pkg:npm/@1.0.0", None),
        ("left-pad@1.3.0", None),
        ("", None),
        ("pkg:npm/" + "n" * inventory.MAX_PURL_CHARS, None),
        ("pkg:npm/" + "n" * (inventory.MAX_NAME_CHARS + 1) + "@1", None),
    ],
)
def test_a_package_url_names_an_ecosystem_a_package_and_a_version_or_nothing(purl, expected):
    assert inventory.parse_purl(purl) == expected


def test_a_file_name_is_shown_as_its_last_printable_segment():
    assert inventory.display_name("../../etc/passwd") == "passwd"
    assert inventory.display_name("C:\\scans\\sbom.json") == "sbom.json"
    assert inventory.display_name("a\x00b\x1b[31m\u202e.json") == "ab[31m.json"
    assert inventory.display_name("") == inventory.display_name("dir/") == "unnamed"
    assert len(inventory.display_name("n" * 500)) == inventory.MAX_FILENAME_CHARS


# --- SBOMs --------------------------------------------------------------------------------------------


def test_a_cyclonedx_sbom_lists_its_components_including_nested_ones():
    parent = sbom_component("parent-lib", "1.0.0")
    parent["components"] = [sbom_component("child-lib", "2.0.0")]
    document = document_of(cyclonedx(parent, sbom_component("Other_Lib", "3.0.0", "pypi")))
    assert document["format"] == "cyclonedx" and document["complete"] is True
    assert document["created"] == "2026-10-20T10:00:00Z"
    assert components_of(cyclonedx(parent, sbom_component("Other_Lib", "3.0.0", "pypi"))) == [
        ("npm", "parent-lib", "1.0.0"),
        ("npm", "child-lib", "2.0.0"),
        ("PyPI", "Other_Lib", "3.0.0"),
    ]


def test_an_spdx_sbom_reads_the_package_url_of_each_package():
    data = spdx(sbom_component(PACKAGE, "2.3.0"), sbom_component("serde", "1.0.0", "cargo"))
    document = document_of(data)
    assert document["format"] == "spdx" and document["complete"] is True
    assert document["created"] == "2026-10-20T10:00:00Z"
    assert components_of(data) == [("npm", PACKAGE, "2.3.0"), ("crates.io", "serde", "1.0.0")]


def test_components_without_a_readable_package_url_are_counted_not_guessed():
    deb = {"type": "library", "name": "openssl", "purl": "pkg:deb/debian/openssl@3.0", "version": "3.0"}
    bare = {"type": "library", "name": "left-pad", "version": "1.3.0"}
    document = document_of(cyclonedx(sbom_component(PACKAGE, "2.3.0"), deb, bare))
    assert [item["name"] for item in document["components"]] == [PACKAGE]
    assert document["skipped"] == 2


@pytest.mark.parametrize(
    ("purl", "version", "expected"),
    [
        ("pkg:npm/lib@1.0.0", "1.0.0", "1.0.0"),
        ("pkg:npm/lib@1.0.0", None, "1.0.0"),
        ("pkg:npm/lib", "2.0.0", "2.0.0"),
        ("pkg:npm/lib", None, ""),
        ("pkg:npm/lib@1.0.0", "1.0.1", ""),  # the document disagrees with itself: nothing is confirmed
    ],
)
def test_the_version_comes_from_the_document_and_a_contradiction_leaves_it_unknown(purl, version, expected):
    entry = {"type": "library", "name": "lib", "purl": purl}
    if version:
        entry["version"] = version
    assert components_of(cyclonedx(entry)) == [("npm", "lib", expected)]


def test_an_sbom_with_no_usable_component_is_refused_not_stored_as_empty():
    for data in (cyclonedx(), cyclonedx({"name": "x", "purl": "pkg:deb/debian/x@1"}), spdx()):
        with pytest.raises(InventoryError, match="no component with a package URL"):
            document_of(data)


# --- the subject of a CycloneDX SBOM ------------------------------------------------------------------


def subject_of(name: str, version: str, *children: dict) -> dict:
    """A CycloneDX subject (``metadata.component``): the software the document describes, with components of its own."""
    return {**sbom_component(name, version), "type": "application", "components": list(children)}


def test_a_cyclonedx_sbom_that_lists_only_its_subject_imports_it():
    data = cyclonedx(subject=sbom_component("subject-lib", "1.0.0"))
    assert components_of(data) == [("npm", "subject-lib", "1.0.0")]
    document = document_of(data)
    assert (document["complete"], document["skipped"]) == (True, 0)


def test_the_subject_and_the_components_nested_in_it_come_before_the_listed_components():
    subject = subject_of("subject-lib", "1.0.0", sbom_component("bundled-lib", "2.0.0"))
    listed = {**sbom_component("parent-lib", "3.0.0"), "components": [sbom_component("child-lib", "4.0.0")]}
    assert components_of(cyclonedx(listed, subject=subject)) == [
        ("npm", "subject-lib", "1.0.0"),
        ("npm", "bundled-lib", "2.0.0"),
        ("npm", "parent-lib", "3.0.0"),
        ("npm", "child-lib", "4.0.0"),
    ]


@pytest.mark.parametrize(
    "subject",
    [
        pytest.param({"type": "application", "name": "my-service", "version": "1.0.0"}, id="no package URL"),
        pytest.param({"type": "container", "name": "base", "purl": "pkg:oci/base@sha256%3Aabc"}, id="a type not read"),
        pytest.param({}, id="an empty object"),
    ],
)
def test_a_subject_that_names_no_readable_package_is_counted_as_skipped(subject):
    """Like any component the reader cannot place: it may be a copy of a package an advisory names, so an SBOM that
    holds one cannot say that a package it does not list is absent."""
    document = document_of(cyclonedx(sbom_component(PACKAGE, "2.3.0"), subject=subject))
    assert ([item["name"] for item in document["components"]], document["skipped"]) == ([PACKAGE], 1)


def test_a_subject_that_names_no_readable_package_does_not_make_an_otherwise_empty_sbom_importable():
    with pytest.raises(InventoryError, match="no component with a package URL"):
        document_of(cyclonedx(subject={"type": "application", "name": "my-service", "version": "1.0.0"}))


def test_a_null_subject_is_no_subject():
    document = json.loads(cyclonedx(sbom_component(PACKAGE, "2.3.0")))
    document["metadata"]["component"] = None
    assert document_of(json.dumps(document).encode())["skipped"] == 0


def test_the_subject_counts_towards_the_component_bound(monkeypatch):
    monkeypatch.setattr(inventory, "MAX_ENTRIES", 3)
    listed = [sbom_component(f"lib-{number}", "1.0.0") for number in range(3)]
    with pytest.raises(InventoryError, match="more than 3 components"):
        document_of(cyclonedx(*listed, subject=sbom_component("subject-lib", "1.0.0")))
    assert len(document_of(cyclonedx(*listed[:2], subject=sbom_component("subject-lib", "1.0.0")))["components"]) == 3


def test_components_nested_under_the_subject_are_followed_to_the_same_depth_and_no_deeper():
    def chain(levels: int) -> bytes:
        node = sbom_component("leaf", "1.0.0")
        for number in range(levels - 1):
            node = {**sbom_component(f"level-{number}", "1.0.0"), "components": [node]}
        return cyclonedx(sbom_component("listed-lib", "1.0.0"), subject=node)

    assert len(document_of(chain(inventory.MAX_DEPTH))["components"]) == inventory.MAX_DEPTH + 1
    with pytest.raises(InventoryError, match="nested deeper than 12 levels"):
        document_of(chain(inventory.MAX_DEPTH + 1))


@pytest.mark.parametrize(
    ("subject", "message"),
    [
        pytest.param("text", r"^metadata\.component must be an object$", id="a string"),
        pytest.param([], r"^metadata\.component must be an object$", id="a list"),
        pytest.param(False, r"^metadata\.component must be an object$", id="false"),
        pytest.param({"purl": 5}, r"^metadata\.component\.purl must be a string$", id="purl"),
        pytest.param(
            {"purl": "pkg:npm/x", "version": "1" * 500},
            r"^metadata\.component\.version is longer than 128 characters$",
            id="version",
        ),
        pytest.param(
            {"purl": "pkg:npm/x", "components": {}}, r"^metadata\.component\.components must be a list$", id="children"
        ),
        pytest.param(
            {"purl": "pkg:npm/x", "components": [5]}, r"^components\[\] must be an object$", id="a nested component"
        ),
    ],
)
def test_the_subject_is_checked_field_by_field_like_a_component(subject, message):
    with pytest.raises(InventoryError, match=message) as refused:
        document_of(cyclonedx(sbom_component(PACKAGE, "2.3.0"), subject=subject))
    assert refused.value.__cause__ is None, "refused by the check of the reader itself, not by the safety net"


# --- scan results -------------------------------------------------------------------------------------


def test_a_scan_captured_from_osv_scanner_v281_imports_with_the_pinned_fields():
    """OSV-Scanner v2.8.1 output for a purpose-built package-lock.json; only source.path is normalized."""
    fixture = Path(__file__).with_name("fixtures") / "osv-scanner-v2.8.1-npm-ini.json"
    document = document_of(fixture.read_bytes(), "scan.json")
    assert document["format"] == "osv-scanner"
    assert document["complete"] is False
    assert document["components"] == [{"ecosystem": "npm", "name": "ini", "version": "1.3.5"}]
    assert document["findings"] == [
        {
            "ids": ["GHSA-qqgx-2p2h-9c37", "CVE-2020-7788", "SNYK-JS-INI-1048974"],
            "ecosystem": "npm",
            "name": "ini",
            "version": "1.3.5",
            "fixed": "1.3.6",
            "called": None,
        }
    ]


def test_an_osv_scanner_result_becomes_components_and_findings_with_normalised_ids():
    data = osv_scanner(
        scan_finding("npm", PACKAGE, "2.3.0", GHSA, aliases=("cve-2026-0001",), fixed="2.3.1", called=True),
        scan_finding("PyPI", "other-lib", "1.0", "PYSEC-2026-9"),
        scan_finding("Maven", "org.example:lib", "1.0", "GHSA-DDDD-EEEE-FFFF", fixed="1.0.1"),
    )
    document = document_of(data, "scan.json")
    assert document["format"] == "osv-scanner"
    assert document["complete"] is False, "a scan lists the packages it found something in, not every package"
    assert document["findings"] == [
        {
            "ids": ["GHSA-aaaa-bbbb-cccc", "CVE-2026-0001"],
            "ecosystem": "npm",
            "name": PACKAGE,
            "version": "2.3.0",
            "fixed": "2.3.1",
            "called": True,
        },
        {
            "ids": ["PYSEC-2026-9"],
            "ecosystem": "PyPI",
            "name": "other-lib",
            "version": "1.0",
            "fixed": "",
            "called": None,
        },
        {
            "ids": ["GHSA-dddd-eeee-ffff"],
            "ecosystem": "Maven",
            "name": "org.example:lib",
            "version": "1.0",
            "fixed": "1.0.1",
            "called": None,
        },
    ]
    assert [(item["ecosystem"], item["name"]) for item in document["components"]] == [
        ("npm", PACKAGE),
        ("PyPI", "other-lib"),
        ("Maven", "org.example:lib"),
    ]


@pytest.mark.parametrize(
    ("verdicts", "merged"),
    [
        ((False, False), False),
        ((False, True), True),
        ((True, False), True),
        ((None, True), True),
        ((False, None), None),
        ((None, False), None),
        ((None, None), None),
    ],
)
def test_one_finding_seen_twice_in_a_scan_keeps_reachability_honest(verdicts, merged):
    data = osv_scanner(*(scan_finding("npm", PACKAGE, "2.3.0", GHSA, called=called) for called in verdicts))
    document = document_of(data)
    assert len(document["findings"]) == 1 and len(document["components"]) == 1
    assert document["findings"][0]["called"] is merged


@pytest.mark.parametrize("key", ["experimentalAnalysis", "experimental_analysis"])
@pytest.mark.parametrize("called", [True, False])
def test_call_analysis_is_read_under_either_spelling_of_its_member(key, called):
    data = osv_scanner(scan_finding("npm", PACKAGE, "2.3.0", GHSA, called=called, analysis_key=key))
    assert document_of(data)["findings"][0]["called"] is called


def test_a_group_carrying_both_spellings_is_read_as_one_analysis():
    entry = scan_finding("npm", PACKAGE, "2.3.0", GHSA, called=False)
    entry["groups"][0]["experimental_analysis"] = {GHSA: {"called": True}}
    assert document_of(osv_scanner(entry))["findings"][0]["called"] is True


def test_call_analysis_that_names_another_vulnerability_says_nothing_about_this_finding():
    entry = scan_finding("npm", PACKAGE, "2.3.0", GHSA)
    entry["groups"][0]["experimentalAnalysis"] = {"GHSA-DDDD-EEEE-FFFF": {"called": True}}
    assert document_of(osv_scanner(entry))["findings"][0]["called"] is None


@pytest.mark.parametrize("key", ["experimentalAnalysis", "experimental_analysis"])
def test_a_call_analysis_member_that_is_not_an_object_refuses_the_import(key):
    entry = scan_finding("npm", PACKAGE, "2.3.0", GHSA)
    entry["groups"][0][key] = ["called"]
    with pytest.raises(InventoryError, match=rf"groups\[\]\.{key} must be an object"):
        document_of(osv_scanner(entry))


@pytest.mark.parametrize(
    "detail", [None, True, 1, "called", [], {}, {"called": None}, {"called": "yes"}, {"called": 1}]
)
def test_a_call_analysis_entry_that_does_not_say_true_or_false_reads_as_no_analysis(detail):
    """Documented in ``docs/inventory.md``: an entry that is not a verdict decorates nothing and refuses nothing."""
    entry = scan_finding("npm", PACKAGE, "2.3.0", GHSA)
    entry["groups"][0]["experimentalAnalysis"] = {GHSA: detail}
    assert document_of(osv_scanner(entry))["findings"][0]["called"] is None


def test_a_scan_with_no_findings_is_a_valid_import_that_confirms_nothing():
    document = document_of(json.dumps({"results": []}).encode())
    assert (document["format"], document["components"], document["findings"], document["complete"]) == (
        "osv-scanner",
        [],
        [],
        False,
    )


# --- limits and refusals ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "the file is empty"),
        (b"{not json", "not UTF-8 JSON"),
        (b"\xff\xfe\x00", "not UTF-8 JSON"),
        (b"[]", "top level"),
        (b'"text"', "top level"),
        (b"{" * 20000, "not UTF-8 JSON"),  # nesting deep enough to exhaust the parser's recursion limit
        (json.dumps({"hello": "world"}).encode(), "not an OSV-Scanner result"),
        (json.dumps({"spdxVersion": "SPDX-3.0", "packages": []}).encode(), "only SPDX 2.x"),
        (json.dumps({"bomFormat": "CycloneDX", "components": []}).encode(), "specVersion must be a string"),
        (
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": {}}).encode(),
            "components must be a list",
        ),
        (
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": ["x"]}).encode(),
            "must be an object",
        ),
        (
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"purl": 5}]}).encode(),
            "purl must be",
        ),
        (json.dumps({"results": {}}).encode(), "results must be a list"),
        (json.dumps({"results": [{"packages": [{"package": {"name": "x"}}]}]}).encode(), "ecosystem must be a string"),
    ],
)
def test_a_document_that_is_not_one_of_the_supported_formats_is_refused_whole(data, message):
    with pytest.raises(InventoryError, match=message):
        document_of(data)


def test_a_file_over_the_size_limit_is_refused_before_it_is_parsed():
    with pytest.raises(InventoryError, match="larger than 8 MiB"):
        document_of(b" " * (inventory.MAX_INVENTORY_BYTES + 1))


def test_an_unknown_origin_is_a_programming_error_not_a_refusal():
    with pytest.raises(ValueError, match="origin"):
        parse(cyclonedx(sbom_component(PACKAGE, "1.0.0")), name="x.json", now=NOW, origin="email")


def test_the_component_count_is_bounded_in_every_format_and_nothing_is_truncated(monkeypatch):
    monkeypatch.setattr(inventory, "MAX_ENTRIES", 3)
    many = [sbom_component(f"lib-{number}", "1.0.0") for number in range(4)]
    for data in (cyclonedx(*many), spdx(*many)):
        with pytest.raises(InventoryError, match="more than 3"):
            document_of(data)
    scan = osv_scanner(
        *(scan_finding("npm", f"lib-{number}", "1.0.0", f"GHSA-AAAA-BBBB-{number:04d}") for number in range(4))
    )
    with pytest.raises(InventoryError, match="more than 3"):
        document_of(scan)
    assert len(document_of(cyclonedx(*many[:3]))["components"]) == 3


def test_components_that_are_skipped_still_count_towards_the_bound(monkeypatch):
    monkeypatch.setattr(inventory, "MAX_ENTRIES", 3)
    skipped = [{"name": f"os-{number}", "purl": f"pkg:deb/debian/os-{number}@1"} for number in range(4)]
    with pytest.raises(InventoryError, match="more than 3 components"):
        document_of(cyclonedx(*skipped))


def test_nested_components_are_followed_to_a_fixed_depth_and_no_deeper():
    def chain(levels: int) -> bytes:
        node = sbom_component("leaf", "1.0.0")
        for number in range(levels - 1):
            node = {**sbom_component(f"level-{number}", "1.0.0"), "components": [node]}
        return cyclonedx(node)

    assert len(document_of(chain(inventory.MAX_DEPTH))["components"]) == inventory.MAX_DEPTH
    with pytest.raises(InventoryError, match="nested deeper than 12 levels"):
        document_of(chain(inventory.MAX_DEPTH + 1))


def test_an_alias_list_and_a_field_over_its_limit_are_refused():
    finding = scan_finding("npm", PACKAGE, "2.3.0", GHSA, aliases=tuple(f"CVE-2026-{n:04d}" for n in range(40)))
    with pytest.raises(InventoryError, match="more than 32 identifiers"):
        document_of(osv_scanner(finding))
    long_version = {"type": "library", "name": "x", "purl": "pkg:npm/x", "version": "1" * 500}
    with pytest.raises(InventoryError, match="version is longer than 128"):
        document_of(cyclonedx(long_version))


def test_a_refusal_names_the_limit_or_field_and_never_echoes_the_offending_value():
    secret = "hunter2-<b>value</b>"
    hostile = [
        json.dumps({"bomFormat": "CycloneDX", "specVersion": secret, "components": []}),
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": secret}),
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"purl": [secret]}]}),
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [secret]}),
        json.dumps({"spdxVersion": secret, "packages": []}),
        json.dumps({"results": [{"packages": [{"package": {"ecosystem": secret * 20, "name": "x"}}]}]}),
        json.dumps({"results": secret}),
        json.dumps({secret: secret}),
    ]
    for text in hostile:
        with pytest.raises(InventoryError) as raised:
            document_of(text.encode())
        assert secret not in str(raised.value), text


# --- the work a scan costs is bounded by what it lists, not by the product of two of its lists -----------


class Work:
    """What reading a scan did: ``groups`` entries read, ``records`` vulnerability records decorated with a fix.

    ``budget`` is the most group reads the test allows; a read past it fails the test at once, so a regression
    that costs billions of visits fails in milliseconds instead of hanging the run. ``None`` allows any number.
    """

    def __init__(self) -> None:
        self.groups = 0
        self.records = 0
        self.budget: int | None = None


@pytest.fixture
def work(monkeypatch) -> Work:
    """Counts the reads of ``groups[]`` and the records processed by the scan reader, and changes neither."""
    done = Work()
    read, decorate = inventory._object, inventory._fixed

    def visit(value, where):
        if where == "groups[]":
            done.groups += 1
            if done.budget is not None and done.groups > done.budget:
                pytest.fail(f"the scan reader read a group {done.groups} times; the test allows {done.budget}")
        return read(value, where)

    def process(*args):
        done.records += 1
        return decorate(*args)

    monkeypatch.setattr(inventory, "_object", visit)
    monkeypatch.setattr(inventory, "_fixed", process)
    return done


def raw_scan(*sources: list[dict]) -> bytes:
    """A scan result with one ``results[]`` entry per list of package entries (one lockfile each)."""
    return json.dumps({"results": [{"packages": packages} for packages in sources]}).encode()


def crowded(*, vulnerabilities: int = 1, groups: int = 0, distinct: bool = False) -> dict:
    """A scan package with that many vulnerability records and that many empty groups.

    The records all carry one id unless ``distinct``: a scan that lists the same finding again (another lockfile of
    the same project) is what deduplication would hide from a count taken afterwards.
    """
    records = [{"id": f"GHSA-aaaa-bbbb-{number if distinct else 0:04d}"} for number in range(vulnerabilities)]
    return {
        "package": {"name": PACKAGE, "version": "2.3.0", "ecosystem": "npm"},
        "vulnerabilities": records,
        "groups": [{} for _ in range(groups)],
    }


def test_a_packages_call_analysis_is_read_once_however_many_vulnerabilities_it_lists(work):
    """Every group is validated and indexed once per package. Rescanning all of them for each vulnerability made a
    package of V records and G groups cost V x G visits, so a file well under 8 MiB could hold a pass for minutes."""
    total = 40
    ids = [f"GHSA-aaaa-bbbb-{number:04d}" for number in range(total)]
    records = [{"id": identifier, "aliases": [f"CVE-2026-{number:04d}"]} for number, identifier in enumerate(ids)]
    groups = []
    for number, identifier in enumerate(ids):
        group: dict = {"ids": [identifier]}
        if number % 3 == 0:
            group["experimentalAnalysis"] = {identifier: {"called": True}}
        elif number % 3 == 1:
            group["experimental_analysis"] = {f"cve-2026-{number:04d}": {"called": False}}  # the alias, in lower case
        groups.append(group)
    package = crowded(vulnerabilities=0)
    package.update(vulnerabilities=records, groups=groups)
    document = document_of(raw_scan([package]))
    expected = [(True, False, None)[number % 3] for number in range(total)]
    assert [item["called"] for item in document["findings"]] == expected
    assert work.groups == total, "one read per group, not one per group per vulnerability"


def test_the_most_a_package_may_list_still_reads_each_group_once(work):
    """20,000 vulnerability records and 20,000 groups is the largest package the bounds admit. It costs one read per
    group; rescanning for each record made it 400 million."""
    count = inventory.MAX_ENTRIES
    work.budget = count
    document = document_of(raw_scan([crowded(vulnerabilities=count, groups=count, distinct=True)]))
    assert len(document["findings"]) == count and work.groups == count


@pytest.mark.parametrize(
    ("data", "limit"),
    [
        pytest.param(raw_scan([crowded()] * 4), "packages", id="packages: one repeated in a lockfile"),
        pytest.param(raw_scan([crowded(vulnerabilities=4)]), "findings", id="findings: a record repeated in a package"),
        pytest.param(raw_scan([crowded(groups=4)]), "call-analysis groups", id="groups: four in one package"),
    ],
)
def test_a_list_over_the_bound_is_refused_by_what_it_lists_and_before_any_of_it_is_read(monkeypatch, work, data, limit):
    """The bound counts the entries the file lists, repeats included: counting what survives deduplication let one
    record repeated a million times past it. The refusal comes before the first group is read or record decorated."""
    monkeypatch.setattr(inventory, "MAX_ENTRIES", 3)
    work.budget = 0
    with pytest.raises(InventoryError, match=rf"^the document has more than 3 {limit}$") as refused:
        document_of(data)
    assert refused.value.__cause__ is None, "refused by the check of the reader itself, not by the safety net"
    assert (work.groups, work.records) == (0, 0)


@pytest.mark.parametrize(
    ("data", "limit"),
    [
        pytest.param(raw_scan([crowded()] * 2, [crowded()] * 2), "packages", id="packages: across lockfiles"),
        pytest.param(raw_scan([crowded(vulnerabilities=2)] * 2), "findings", id="findings: across packages"),
        pytest.param(raw_scan([crowded(groups=2)] * 2), "call-analysis groups", id="groups: across packages"),
    ],
)
def test_the_bound_is_one_total_for_the_whole_file_and_the_work_before_a_refusal_stays_within_it(
    monkeypatch, work, data, limit
):
    monkeypatch.setattr(inventory, "MAX_ENTRIES", 3)
    with pytest.raises(InventoryError, match=rf"^the document has more than 3 {limit}$"):
        document_of(data)
    assert work.groups <= 3 and work.records <= 3


def test_the_scan_that_held_a_pass_for_billions_of_visits_is_refused_up_front(work):
    """The reported file at its size: one package with 20,000 vulnerability records and 100,000 empty groups. It fits
    under the 8 MiB bound and cost 2 billion group visits, all while the pass held the state lock."""
    data = raw_scan([crowded(vulnerabilities=inventory.MAX_ENTRIES, groups=5 * inventory.MAX_ENTRIES)])
    assert len(data) < inventory.MAX_INVENTORY_BYTES, "the size bound alone does not keep this file out"
    work.budget = 0
    with pytest.raises(InventoryError, match=r"^the document has more than 20000 call-analysis groups$"):
        document_of(data)
    assert (work.groups, work.records) == (0, 0)


def test_a_packages_groups_are_checked_even_when_it_lists_no_vulnerability():
    """The call analysis is validated with the package, once, not lazily for each record: a malformed group refuses
    the scan whether or not a record would have looked at it."""
    package = crowded(vulnerabilities=0)
    package["groups"] = ["not an object"]
    with pytest.raises(InventoryError, match=r"^groups\[\] must be an object$"):
        document_of(raw_scan([package]))


# --- no member of a file can fail an import any way but a refusal --------------------------------------

#: Stands in for a member that is removed rather than replaced.
MISSING = object()
#: Values of the wrong type or size for almost any member of a document.
JUNK = [None, True, False, 0, 1, -1, 1.5, 2**70, "", "text", [], {}, [1], {"key": 1}, ["text"], [[]], [{}]]
#: The same without ``null`` and the lists: a list-typed member reads ``null`` as "none" and a list as its items.
NOT_A_LIST = [True, False, 0, 1, -1, 1.5, 2**70, "", "text", {}, {"key": 1}]
AT_PACKAGE = ("results", 0, "packages", 0)
AT_RECORD = (*AT_PACKAGE, "vulnerabilities", 0)


def full_documents() -> dict[str, bytes]:
    """One valid document per format that carries every member a reader looks at, so each can be damaged in turn."""
    parent = sbom_component("parent-lib", "1.0.0")
    parent["components"] = [sbom_component("child-lib", "2.0.0")]
    return {
        "cyclonedx": cyclonedx(parent, sbom_component("Other_Lib", "3.0.0", "pypi")),
        "spdx": spdx(sbom_component(PACKAGE, "2.3.0"), sbom_component("serde", "1.0.0", "cargo")),
        "osv-scanner": osv_scanner(
            scan_finding("npm", PACKAGE, "2.3.0", GHSA, aliases=("CVE-2026-0001",), fixed="2.3.1", called=True),
            scan_finding(
                "PyPI",
                "other-lib",
                "1.0",
                "PYSEC-2026-9",
                fixed="1.1",
                called=False,
                analysis_key="experimental_analysis",
            ),
        ),
    }


def positions(node, path=()):
    """Every position in a JSON tree, as the keys and indexes that lead to it; the root comes first."""
    yield path
    if isinstance(node, dict):
        children = node.items()
    elif isinstance(node, list):
        children = enumerate(node)
    else:
        return
    for step, child in children:
        yield from positions(child, (*path, step))


def with_value(tree, path, value):
    """A copy of ``tree`` with the position ``path`` set to ``value``, or removed when ``value`` is ``MISSING``."""
    if not path:
        return value
    clone = copy.deepcopy(tree)
    holder = clone
    for step in path[:-1]:
        holder = holder[step]
    if value is MISSING:
        del holder[path[-1]]
    else:
        holder[path[-1]] = value
    return clone


def mutants(tree):
    """``(path, value, mutant)`` for every single-member change of ``tree``: each position takes each junk value."""
    for path in positions(tree):
        for value in (*JUNK, MISSING):
            if path or value is not MISSING:
                yield path, "<removed>" if value is MISSING else value, with_value(tree, path, value)


def escape_of(data: bytes) -> str | None:
    """How the importer failed to handle ``data`` by itself, or ``None`` when it did.

    By itself means: the file was imported, or refused by a check of its own, an ``InventoryError`` with no cause.
    One that carries a cause was raised by the safety net around the readers, so a reader let something through
    that it should have checked. An import the loader would then refuse is a failure too.
    """
    try:
        document = parse(data, name="mutant.json", now=NOW, origin="upload")
    except InventoryError as refused:
        return None if refused.__cause__ is None else f"the safety net caught a {type(refused.__cause__).__name__}"
    except Exception as escaped:
        return f"{type(escaped).__name__} escaped"
    try:
        Inventory(document)
    except Exception as unreadable:
        return f"imported a document that its own loader refuses ({type(unreadable).__name__})"
    return None


@pytest.mark.parametrize("fmt", ["cyclonedx", "spdx", "osv-scanner"])
def test_no_single_member_of_any_format_can_get_past_the_checks_of_its_reader(fmt):
    data = full_documents()[fmt]
    assert document_of(data)["format"] == fmt, "the sweep starts from a valid document"
    checked, failures = 0, []
    for path, value, mutant in mutants(json.loads(data)):
        checked += 1
        found = escape_of(json.dumps(mutant).encode())
        if found:
            failures.append((path, value, found))
    assert checked > 300, "the sweep must reach the members of the document"
    assert not failures, failures


def test_no_single_member_of_a_cyclonedx_subject_can_get_past_the_checks_of_its_reader():
    """The sweep above starts from a document with no subject, so it never damages one. This one does, member by
    member, on a subject with a nested component of its own."""
    subject = subject_of("subject-lib", "1.0.0", sbom_component("bundled-lib", "2.0.0"))
    data = cyclonedx(sbom_component("listed-lib", "3.0.0"), subject=subject)
    assert [item["name"] for item in document_of(data)["components"]] == ["subject-lib", "bundled-lib", "listed-lib"], (
        "the sweep starts from a valid document whose subject is read"
    )
    checked, failures = 0, []
    for path, value, mutant in mutants(json.loads(data)):
        if path[:2] != ("metadata", "component"):
            continue
        checked += 1
        found = escape_of(json.dumps(mutant).encode())
        if found:
            failures.append((path, value, found))
    assert checked > 100, "the sweep must reach the members of the subject"
    assert not failures, failures


_RANGE = (*AT_RECORD, "affected", 0, "ranges", 0)
SCAN_LISTS = [
    pytest.param(("results",), r"^results must be a list", id="results"),
    pytest.param(("results", 0, "packages"), r"^results\[\]\.packages must be a list", id="packages"),
    pytest.param((*AT_PACKAGE, "groups"), r"^results\[\]\.packages\[\]\.groups must be a list", id="groups"),
    pytest.param((*AT_PACKAGE, "vulnerabilities"), r"vulnerabilities must be a list", id="vulnerabilities"),
    pytest.param((*AT_RECORD, "aliases"), r"vulnerabilities\[\]\.aliases must be a list", id="aliases"),
    # The embedded OSV record only decorates a finding with the version that fixes it. A part of it that cannot be
    # read leaves the finding without a fix; it never refuses a scan whose packages and identifiers are sound.
    pytest.param((*AT_RECORD, "affected"), None, id="affected"),
    pytest.param((*AT_RECORD, "affected", 0, "ranges"), None, id="ranges"),
    pytest.param((*_RANGE, "events"), None, id="events"),
]


@pytest.mark.parametrize("junk", NOT_A_LIST, ids=repr)
@pytest.mark.parametrize(("path", "message"), SCAN_LISTS)
def test_a_list_member_of_a_scan_that_is_not_a_list_is_refused_by_name_or_read_as_absent_by_design(path, message, junk):
    data = json.dumps(with_value(json.loads(full_documents()["osv-scanner"]), path, junk)).encode()
    if message is None:
        assert document_of(data)["format"] == "osv-scanner"
        return
    with pytest.raises(InventoryError, match=message) as refused:
        document_of(data)
    assert refused.value.__cause__ is None, "refused by the check of the reader itself, not by the safety net"


@pytest.mark.parametrize("junk", [*JUNK, *({"type": "SEMVER"}, [{"type": "SEMVER"}, 5])], ids=repr)
def test_a_record_in_a_scan_whose_ranges_cannot_be_read_imports_and_names_no_fix(junk):
    """Reproduces the reported fault: ``ranges`` of ``true``, ``1`` or ``1.5`` raised a TypeError out of the import."""
    document = document_of(scan_with_ranges(junk))
    assert [(item["ids"], item["version"], item["fixed"]) for item in document["findings"]] == [
        (["GHSA-aaaa-bbbb-cccc"], "2.3.0", "")
    ]
    assert document["findings"][0]["called"] is None and len(document["components"]) == 1


def test_readable_ranges_still_name_the_fix():
    """The counterpart of the test above: reading ranges only when they are a list must not stop reading them."""
    assert (
        document_of(scan_with_ranges([{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.3.1"}]}]))[
            "findings"
        ][0]["fixed"]
        == "2.3.1"
    )


@pytest.mark.parametrize(
    ("reader", "data"),
    [
        pytest.param("_cyclonedx", cyclonedx(sbom_component(PACKAGE, "1.0.0")), id="cyclonedx"),
        pytest.param("_spdx", spdx(sbom_component(PACKAGE, "1.0.0")), id="spdx"),
        pytest.param("_osv_scanner", osv_scanner(scan_finding("npm", PACKAGE, "1.0.0", GHSA)), id="osv-scanner"),
    ],
)
def test_a_fault_no_check_foresaw_refuses_the_file_and_names_only_the_kind_of_error(monkeypatch, reader, data):
    """The import is optional evidence: whatever a reader does wrong, it refuses one file and nothing else."""

    def broken(document):
        raise RuntimeError("secret-<b>value</b>")

    monkeypatch.setattr(inventory, reader, broken)
    with pytest.raises(InventoryError, match=r"^the file could not be processed: unexpected RuntimeError$") as refused:
        document_of(data)
    assert "secret" not in str(refused.value)
    assert isinstance(refused.value.__cause__, RuntimeError), "the original fault stays attached for a developer"


def test_a_request_to_stop_is_not_taken_for_a_fault_in_a_reader(monkeypatch):
    def interrupted(document):
        raise KeyboardInterrupt

    monkeypatch.setattr(inventory, "_cyclonedx", interrupted)
    with pytest.raises(KeyboardInterrupt):
        document_of(cyclonedx(sbom_component(PACKAGE, "1.0.0")))


# --- the stored document ------------------------------------------------------------------------------


def stored_document() -> dict:
    return document_of(
        cyclonedx(sbom_component(PACKAGE, "2.3.0"), sbom_component("Foo_Bar", "1.0.0", "pypi")), "a.json"
    )


def test_a_stored_inventory_round_trips_and_is_private(tmp_path):
    path = tmp_path / inventory.INVENTORY_NAME
    assert inventory.load(path) is None
    document = stored_document()
    inventory.save(path, document)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    loaded = inventory.load(path)
    assert loaded is not None
    assert (loaded.format, loaded.name, loaded.sha256, loaded.origin) == (
        "cyclonedx",
        "a.json",
        document["sha256"],
        "upload",
    )
    assert (loaded.imported_at, loaded.size, loaded.skipped, loaded.complete) == (NOW, document["size"], 0, True)
    assert loaded.components == document["components"]
    assert inventory.inventory_path(tmp_path / "state.json") == tmp_path / inventory.INVENTORY_NAME


def damaged(**changes: object) -> bytes:
    return json.dumps({**stored_document(), **changes}).encode()


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"{", "not valid JSON"),
        (b"[]", "not a document this version wrote"),
        (b'{"schema": "advisory-radar-inventory.v0"}', "not a document this version wrote"),
        (b"\xff\xfe", "cannot be read"),
        (damaged(format="docx"), "unknown format or origin"),
        (damaged(origin="email"), "unknown format or origin"),
        (damaged(imported_at="yesterday"), "malformed number"),
        (damaged(size=True), "malformed number"),
        (damaged(skipped=-1), "malformed number"),
        (damaged(complete="yes"), "malformed flag"),
        (damaged(components={}), "components must be a list"),
        (damaged(components=[{"ecosystem": "npm"}]), "name must be a string"),
        (damaged(components=["x"]), "must be an object"),
        (
            damaged(findings=[{"ecosystem": "npm", "name": "x", "version": "1", "fixed": "", "ids": "GHSA-x"}]),
            "ids must be",
        ),
        (
            damaged(
                findings=[{"ecosystem": "npm", "name": "x", "version": "1", "fixed": "", "ids": [], "called": "yes"}]
            ),
            "called",
        ),
    ],
)
def test_a_damaged_stored_inventory_is_an_error_never_an_empty_inventory(tmp_path, content, message):
    path = tmp_path / inventory.INVENTORY_NAME
    path.write_bytes(content)
    with pytest.raises(InventoryError, match=message):
        inventory.load(path)


def test_an_inventory_path_that_is_not_a_file_is_unreadable_not_absent(tmp_path):
    (tmp_path / inventory.INVENTORY_NAME).mkdir()
    with pytest.raises(InventoryError, match="cannot be read"):
        inventory.load(tmp_path / inventory.INVENTORY_NAME)


def exercised(stored: Inventory) -> None:
    """Everything the judge and the pages ask of a stored inventory, for everything it lists."""
    state = core.new_state()
    applicability.record_facts(state, {GHSA: osv_facts(AFFECTED_NPM, "CVE-2026-0001")}, NOW)
    ids = [identifier for finding in stored.findings for identifier in finding["ids"]]
    for component in stored.components:
        stored.versions_of(component["ecosystem"], component["name"])
    stored.findings_for(ids)
    applicability.evidence_for(state, stored, [GHSA, "CVE-2026-0001", *ids], NOW, 30)


@pytest.mark.parametrize("fmt", ["cyclonedx", "osv-scanner"])
def test_no_single_member_of_a_stored_inventory_can_get_past_the_checks_of_the_loader(fmt):
    """A stored document that loads must also be one the judge and the pages can use: they index its members."""
    base = document_of(full_documents()[fmt])
    exercised(Inventory(base))  # the sweep starts from a document that works
    checked, failures = 0, []
    for path, value, mutant in mutants(base):
        checked += 1
        try:
            exercised(Inventory(mutant))
        except InventoryError:
            continue  # a damaged document refused by the loader's own check is the intended outcome
        except Exception as escaped:
            failures.append((path, value, type(escaped).__name__))
    assert checked > 100, "the sweep must reach the members of the document"
    assert not failures, failures


def test_a_stored_inventory_that_fails_unexpectedly_is_damaged_never_a_crash(tmp_path, monkeypatch, caplog):
    state_path = tmp_path / "state.json"
    path = inventory.inventory_path(state_path)
    inventory.save(path, stored_document())

    def broken(document):
        raise RuntimeError("secret-<b>value</b>")

    monkeypatch.setattr(inventory, "Inventory", broken)
    with pytest.raises(InventoryError, match=r"^the stored inventory is damaged: unexpected RuntimeError$") as damaged:
        inventory.load(path)
    assert "secret" not in str(damaged.value) and isinstance(damaged.value.__cause__, RuntimeError)
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        assert inventory.refresh(state_path, None, {}, NOW) is None
    assert "unexpected RuntimeError" in caplog.text and "secret" not in caplog.text


def test_lookups_use_each_ecosystems_own_name_rules_and_one_finding_is_returned_once():
    data = osv_scanner(scan_finding("PyPI", "Foo_Bar", "1.0", GHSA, aliases=("CVE-2026-0001",)))
    stored = Inventory(document_of(data))
    assert stored.versions_of("PyPI", "foo.bar") == ["1.0"]
    assert stored.versions_of("PyPI", "other") == []
    assert stored.versions_of("npm", "foo-bar") == []
    packagist_stored = Inventory(document_of(cyclonedx(sbom_component("Vendor/Widget", "2.4.7-p1", "composer"))))
    assert packagist_stored.versions_of("Packagist", "vendor/widget") == ["2.4.7-p1"]
    assert len(stored.findings_for(["ghsa-AAAA-bbbb-CCCC", "cve-2026-0001"])) == 1
    assert stored.findings_for(["CVE-2099-0000"]) == []


def test_every_installed_version_of_a_package_is_listed_once():
    stored = Inventory(
        document_of(
            cyclonedx(
                sbom_component(PACKAGE, "1.0.0"), sbom_component(PACKAGE, "2.0.0"), sbom_component(PACKAGE, "1.0.0")
            )
        )
    )
    assert stored.versions_of("npm", PACKAGE) == ["1.0.0", "2.0.0"]


# --- the drop directory -------------------------------------------------------------------------------


def drop(directory, name: str, data: bytes, *, at: int | None = None) -> None:
    path = directory / name
    path.write_bytes(data)
    if at is not None:
        os.utime(path, (at, at))


def test_the_newest_drop_file_is_imported_and_remembered_by_its_own_digest(tmp_path):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    drop(directory, "old.json", cyclonedx(sbom_component("old-lib", "1.0.0")), at=1_000)
    drop(directory, "new.json", cyclonedx(sbom_component("new-lib", "1.0.0")), at=2_000)
    inventory.pick_up(directory, state, path, NOW)
    assert state["inventory_drop"]["outcome"] == "imported" and state["inventory_drop"]["name"] == "new.json"
    loaded = inventory.load(path)
    assert loaded is not None and (loaded.name, loaded.origin, loaded.imported_at) == ("new.json", "drop", NOW)
    inventory.pick_up(directory, state, path, NOW + 100)  # the same file again: nothing to do
    assert state["inventory_drop"]["at"] == NOW
    assert inventory.load(path).imported_at == NOW


def test_a_drop_file_that_parses_but_cannot_be_stored_is_tried_again_on_the_next_pass(tmp_path, monkeypatch):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    drop(directory, "sbom.json", cyclonedx(sbom_component(PACKAGE, "1.0.0")))
    real_save = inventory.save

    def full_disk(target, document):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(inventory, "save", full_disk)
    inventory.pick_up(directory, state, path, NOW)
    assert "inventory_drop" not in state and not path.exists()
    monkeypatch.setattr(inventory, "save", real_save)
    inventory.pick_up(directory, state, path, NOW + 60)
    assert state["inventory_drop"]["outcome"] == "imported"
    assert inventory.load(path).imported_at == NOW + 60


def test_a_refused_drop_file_is_logged_once_keeps_the_stored_inventory_and_is_retried_when_it_changes(tmp_path, caplog):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    inventory.save(path, stored_document())
    drop(directory, "bad.json", b'{"hello": "world"}')
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        inventory.pick_up(directory, state, path, NOW)
        inventory.pick_up(directory, state, path, NOW + 60)
    refusals = [record for record in caplog.records if "was refused" in record.getMessage()]
    assert len(refusals) == 1 and "bad.json" in refusals[0].getMessage()
    assert (
        state["inventory_drop"]["outcome"] == "refused"
        and "not an OSV-Scanner result" in state["inventory_drop"]["error"]
    )
    assert inventory.load(path).name == "a.json"
    drop(directory, "bad.json", cyclonedx(sbom_component(PACKAGE, "1.0.0")))
    inventory.pick_up(directory, state, path, NOW + 120)
    assert state["inventory_drop"]["outcome"] == "imported" and inventory.load(path).name == "bad.json"


def test_a_drop_file_that_trips_a_reader_is_refused_once_and_the_stored_inventory_stays(tmp_path, monkeypatch, caplog):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    inventory.save(path, stored_document())
    kept = path.read_bytes()
    drop(directory, "scan.json", osv_scanner(scan_finding("npm", PACKAGE, "2.3.0", GHSA)))

    def broken(document):
        raise RuntimeError("secret-<b>value</b>")

    monkeypatch.setattr(inventory, "_osv_scanner", broken)
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        inventory.pick_up(directory, state, path, NOW)
        inventory.pick_up(directory, state, path, NOW + 60)  # the same file: remembered by its digest, said once
    assert path.read_bytes() == kept
    look = state["inventory_drop"]
    assert (look["outcome"], look["error"]) == ("refused", "the file could not be processed: unexpected RuntimeError")
    refusals = [record for record in caplog.records if "was refused" in record.getMessage()]
    assert len(refusals) == 1 and "scan.json" in refusals[0].getMessage() and "secret" not in caplog.text


def test_a_link_swapped_in_after_the_directory_was_listed_is_not_followed(tmp_path, monkeypatch):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_bytes(cyclonedx(sbom_component(PACKAGE, "1.0.0")))
    link = directory / "late.json"
    link.symlink_to(outside)
    monkeypatch.setattr(inventory, "_newest_file", lambda listed: ("late.json", os.lstat(link)))
    inventory.pick_up(directory, state, path, NOW)
    assert state["inventory_drop"]["outcome"] == "refused" and not path.exists()


def test_a_missing_or_empty_drop_directory_changes_nothing(tmp_path):
    path, state = tmp_path / inventory.INVENTORY_NAME, {}
    inventory.pick_up(tmp_path / "absent", state, path, NOW)
    (tmp_path / "empty").mkdir()
    inventory.pick_up(tmp_path / "empty", state, path, NOW)
    assert state == {} and not path.exists()


def test_refresh_returns_the_stored_inventory_and_says_nothing_of_a_damaged_one(tmp_path, caplog):
    state_path = tmp_path / "state.json"
    path = inventory.inventory_path(state_path)
    assert inventory.refresh(state_path, None, {}, NOW) is None
    inventory.save(path, stored_document())
    assert inventory.refresh(state_path, None, {}, NOW).name == "a.json"
    path.write_bytes(b"{")
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        assert inventory.refresh(state_path, None, {}, NOW) is None
    assert "no applicability evidence is recorded" in caplog.text


# --- merge mode and inventory.mode config -------------------------------------------------------------


def _write_inventory_config(tmp_path: Path, extra: str) -> Path:
    cfg_path = tmp_path / "config.yml"
    cfg_path.write_text(
        "sources: []\nnotifiers: []\n" + f"state_path: {tmp_path / 'state.json'}\n" + extra,
        encoding="utf-8",
    )
    return cfg_path


def test_inventory_mode_defaults_to_latest_and_accepts_merge(tmp_path):
    default_cfg = load_config(_write_inventory_config(tmp_path, "inventory:\n  dir: drop\n"), {})
    assert default_cfg.inventory_mode == "latest"
    merge_cfg = load_config(_write_inventory_config(tmp_path, "inventory:\n  dir: drop\n  mode: merge\n"), {})
    assert merge_cfg.inventory_mode == "merge"


@pytest.mark.parametrize("bad_mode", ["all", "union", "true", "123", "''"])
def test_inventory_mode_rejects_invalid_values_without_echoing_them(tmp_path, bad_mode):
    cfg_path = _write_inventory_config(tmp_path, f"inventory:\n  dir: drop\n  mode: {bad_mode}\n")
    with pytest.raises(ConfigError, match="inventory.mode must be one of latest, merge") as exc_info:
        load_config(cfg_path, {})
    assert "all" not in str(exc_info.value) and "union" not in str(exc_info.value)


def test_refresh_defaults_to_latest_and_rejects_unknown_mode(tmp_path):
    state_path = tmp_path / "state.json"
    directory = tmp_path / "drop"
    directory.mkdir()
    drop(directory, "old.json", cyclonedx(sbom_component("old-lib", "1.0.0")), at=1_000)
    drop(directory, "new.json", cyclonedx(sbom_component("new-lib", "1.0.0")), at=2_000)
    loaded = inventory.refresh(state_path, directory, {}, NOW)
    assert loaded is not None and loaded.name == "new.json"
    assert loaded.versions_of("npm", "old-lib") == []
    with pytest.raises(ValueError, match="unknown inventory mode"):
        inventory.pick_up(directory, {}, tmp_path / inventory.INVENTORY_NAME, NOW, mode="bogus")
    with pytest.raises(ValueError, match="unknown inventory mode"):
        inventory.refresh(state_path, None, {}, NOW, mode="bogus")


def test_merge_combines_multiple_sboms_and_preserves_complete_and_skipped(tmp_path):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    drop(
        directory,
        "a-service.json",
        cyclonedx(
            sbom_component("Vendor/Widget", "2.4.7-p1", "composer"),
            sbom_component("shared-lib", "1.0.0"),
        ),
    )
    drop(
        directory,
        "b-service.json",
        spdx(
            sbom_component("vendor/widget", "2.4.7-p1", "composer"),
            sbom_component("other-lib", "2.0.0"),
            {"name": "untracked", "version": "1.0.0", "purl": "pkg:deb/debian/untracked@1.0.0"},
        ),
    )
    inventory.pick_up(directory, state, path, NOW, mode="merge")
    loaded = inventory.load(path)
    assert loaded is not None
    assert (loaded.format, loaded.name, loaded.origin, loaded.complete, loaded.skipped) == (
        "merged",
        "merged (2 files)",
        "drop",
        True,
        1,
    )
    assert loaded.versions_of("Packagist", "vendor/widget") == ["2.4.7-p1"]
    assert loaded.versions_of("npm", "shared-lib") == ["1.0.0"]
    assert loaded.versions_of("npm", "other-lib") == ["2.0.0"]
    assert len(loaded.components) == 3
    inventory.pick_up(directory, state, path, NOW + 100, mode="merge")
    assert inventory.load(path).imported_at == NOW
    drop(directory, "c-service.json", cyclonedx(sbom_component("third-lib", "3.0.0")))
    inventory.pick_up(directory, state, path, NOW + 200, mode="merge")
    reloaded = inventory.load(path)
    assert reloaded is not None and reloaded.imported_at == NOW + 200
    assert reloaded.name == "merged (3 files)" and reloaded.versions_of("npm", "third-lib") == ["3.0.0"]


def _timed_merge(tmp_path):
    """A drop directory with one SBOM of each of two hosts, and a ``merge(day)`` that runs one pass."""
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1")))
    drop(directory, "host-b.json", cyclonedx(sbom_component("b-lib", "1.0.0")))

    def merge(day: int) -> Inventory:
        inventory.pick_up(directory, state, path, NOW + day * DAY, mode="merge")
        loaded = inventory.load(path)
        assert loaded is not None
        return loaded

    return directory, path, state, merge


def _verdict(stored: Inventory, day: int) -> tuple[str, str]:
    entries, complete = applicability.trim_affected(AFFECTED_NPM)
    found = applicability.judge(stored, [GHSA], entries, complete, NOW + day * DAY, 30)
    return found.status, found.reason


def _rebuilt(version: str) -> bytes:
    return cyclonedx(sbom_component("b-lib", version))


@pytest.mark.parametrize(
    ("a_writes", "expected", "since_day"),
    [
        pytest.param(False, ("unknown", "stale"), 0, id="host-a-stopped"),
        pytest.param(True, ("not_affected", "fixed"), 200, id="control-both-write"),
    ],
)
def test_a_merge_is_as_old_as_its_least_recently_changed_file(tmp_path, a_writes, expected, since_day):
    directory, _, _, merge = _timed_merge(tmp_path)
    assert _verdict(merge(0), 0) == ("not_affected", "fixed")
    if a_writes:
        drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1"), sbom_component("new", "1.0.0")))
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    stored = merge(200)
    assert (stored.imported_at, stored.data_at) == (NOW + 200 * DAY, NOW + since_day * DAY)
    assert _verdict(stored, 200) == expected
    if not a_writes:
        assert stored.oldest_file == "host-a.json"
        drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.0")))
        assert _verdict(merge(201), 201) == ("applies", "affected")


def test_an_identical_rewrite_or_a_rename_does_not_refresh_a_file(tmp_path):
    directory, path, state, merge = _timed_merge(tmp_path)
    merge(0)
    written = path.read_bytes()
    drop(directory, "host-a.json", (directory / "host-a.json").read_bytes(), at=NOW + 100 * DAY)
    merge(100)
    assert path.read_bytes() == written, "nothing changed, so nothing is rewritten"
    (directory / "host-a.json").rename(directory / "renamed.json")
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    stored = merge(200)
    assert (stored.data_at, stored.oldest_file) == (NOW, "renamed.json")
    assert len(state["inventory_drop"]["files"]) == 2, "only the files present are remembered"


def test_a_removed_file_no_longer_makes_the_merge_old(tmp_path):
    directory, _, state, merge = _timed_merge(tmp_path)
    merge(0)
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    merge(200)
    (directory / "host-a.json").unlink()
    stored = merge(201)
    assert (stored.data_at, stored.oldest_file) == (NOW + 200 * DAY, "host-b.json")
    assert len(state["inventory_drop"]["files"]) == 1


def test_a_refused_file_does_not_delay_the_time_of_a_good_one(tmp_path):
    directory, _, _, merge = _timed_merge(tmp_path)
    merge(0)
    drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1"), sbom_component("new", "1.0.0")))
    drop(directory, "host-b.json", b"{not-json")
    merge(10)
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    assert merge(200).data_at == NOW + 10 * DAY


def test_a_file_caught_half_written_does_not_look_new_once_it_is_whole(tmp_path):
    directory, path, state, merge = _timed_merge(tmp_path)
    merge(0)
    whole = (directory / "host-a.json").read_bytes()
    drop(directory, "host-a.json", whole[: len(whole) // 2])
    merge(198)
    assert state["inventory_drop"]["outcome"] == "refused"
    (directory / "link.json").symlink_to(directory / "host-b.json")
    merge(199)
    assert "symlink" in state["inventory_drop"]["error"]
    (directory / "link.json").unlink()
    drop(directory, "host-a.json", whole)
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    stored = merge(200)
    assert (stored.data_at, stored.oldest_file) == (NOW, "host-a.json")
    assert _verdict(stored, 200) == ("unknown", "stale")
    assert len(state["inventory_drop"]["files"]) == 2


def test_times_that_missed_an_import_are_not_used(tmp_path):
    """An older release, or ``latest`` mode, imported in between: each replaces the whole outcome."""
    directory, path, state, merge = _timed_merge(tmp_path)
    merge(0)
    drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1"), sbom_component("new", "1.0.0")))
    merge(20)
    state["inventory_drop"] = {key: value for key, value in state["inventory_drop"].items() if key != "files"}
    merge(200)
    drop(directory, "host-b.json", _rebuilt("3.0.0"))
    stored = merge(201)
    assert stored.data_at == NOW + 20 * DAY and _verdict(stored, 201) == ("unknown", "stale")


def test_the_times_stay_bounded_while_the_directory_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(inventory, "MAX_DROP_ENTRIES", 3)
    directory, _, state, merge = _timed_merge(tmp_path)
    merge(0)
    first = set(state["inventory_drop"]["files"])
    for day in range(1, 12):
        drop(directory, "host-b.json", b"{" + b"x" * day)
        merge(day)
    times = state["inventory_drop"]["files"]
    assert len(times) <= 2 + 3 and first <= set(times), "the oldest are the ones that count"


def _as_written_before_file_times(path: Path, state: dict) -> None:
    document = json.loads(path.read_text())
    del document["data_at"], document["oldest_file"], state["inventory_drop"]["files"]
    inventory.save(path, document)


@pytest.mark.parametrize("changed_before_first_pass", [False, True])
def test_after_an_upgrade_unrecorded_data_counts_from_the_last_merge(tmp_path, changed_before_first_pass):
    directory, path, state, merge = _timed_merge(tmp_path)
    merge(0)
    _as_written_before_file_times(path, state)
    assert inventory.load(path).data_at == NOW, "an old document still loads, as old as its import"
    if not changed_before_first_pass:
        merge(100)
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    stored = merge(200)
    assert stored.data_at == NOW
    assert _verdict(stored, 200) == ("unknown", "stale")


def test_an_upload_between_merges_and_a_lost_state_do_not_refresh_a_file(tmp_path):
    directory, path, state, merge = _timed_merge(tmp_path)
    merge(0)
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    merge(100)
    upload = cyclonedx(sbom_component("up-lib", "1.0.0"))
    inventory.save(path, inventory.parse(upload, name="up.json", now=NOW + 150 * DAY, origin="upload"))
    drop(directory, "host-b.json", _rebuilt("3.0.0"))
    assert merge(200).data_at == NOW
    state.clear()
    assert merge(201).data_at == NOW


def _one_file_without_times(tmp_path, *, lost_by: str):
    """One drop file imported on day 0 with no per-file times on record, and a ``look(day)`` that runs one pass."""
    directory, state_path, state = tmp_path / "drop", tmp_path / "state.json", {}
    path = inventory.inventory_path(state_path)
    directory.mkdir()
    drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1")))

    def look(day: int, mode: str = "merge") -> Inventory:
        loaded = inventory.refresh(state_path, directory, state, NOW + day * DAY, mode=mode)
        assert loaded is not None
        return loaded

    look(0, "latest" if lost_by == "latest" else "merge")
    if lost_by == "upgrade":
        _as_written_before_file_times(path, state)
    assert "files" not in state["inventory_drop"]
    return directory, path, state, look


@pytest.mark.parametrize("uploaded", [False, True])
@pytest.mark.parametrize("refused_by", ["half-written", "symlink", "half-written-latest"])
@pytest.mark.parametrize("lost_by", ["upgrade", "latest"])
def test_a_refusal_without_file_times_does_not_make_restored_content_new(tmp_path, lost_by, refused_by, uploaded):
    directory, path, state, look = _one_file_without_times(tmp_path, lost_by=lost_by)
    whole = (directory / "host-a.json").read_bytes()
    if uploaded:
        upload = cyclonedx(sbom_component("up-lib", "1.0.0"))
        inventory.save(path, inventory.parse(upload, name="up.json", now=NOW + 150 * DAY, origin="upload"))
    for day in (197, 198):
        drop(directory, "host-a.json", whole[: len(whole) // 2 - day % 2])
        if refused_by == "symlink":
            (directory / "host-a.json").unlink()
            (directory / "host-a.json").symlink_to(tmp_path / f"elsewhere-{day}")
        look(day, "latest" if refused_by == "half-written-latest" else "merge")
        assert state["inventory_drop"]["outcome"] == "refused"
    (directory / "host-a.json").unlink()
    drop(directory, "host-a.json", whole)
    stored = look(200)
    assert state["inventory_drop"]["outcome"] == "imported"
    assert stored.data_at == NOW and _verdict(stored, 200) == ("unknown", "stale")
    drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1"), sbom_component("new", "1.0.0")))
    assert look(201).data_at == NOW + 201 * DAY, "once a merge has recorded the times, a change is new again"


@pytest.mark.parametrize("retry", ["re-read-fails", "changed-content", "new-file"])
@pytest.mark.parametrize("times_recorded", [False, True])
def test_a_retry_mid_merge_leaves_the_recorded_outcome_unchanged(tmp_path, monkeypatch, times_recorded, retry):
    directory, path, state, look = _one_file_without_times(tmp_path, lost_by="upgrade")
    if times_recorded:
        look(1)
        assert state["inventory_drop"]["files"]
    before, kept = json.dumps(state), path.read_bytes()
    drop(directory, "host-a.json", _rebuilt("2.0.0"))
    real_read, reads = inventory._read, []

    def racing_read(target: Path) -> bytes:
        reads.append(target.name)
        if len(reads) == 2:
            if retry == "re-read-fails":
                raise FileNotFoundError("gone")
            drop(directory, "host-a.json" if retry == "changed-content" else "host-c.json", _rebuilt("3.0.0"))
        return real_read(target)

    monkeypatch.setattr(inventory, "_read", racing_read)
    look(100)
    assert len(reads) == 2 and path.read_bytes() == kept
    assert json.dumps(state) == before


def test_a_merge_that_cannot_be_stored_keeps_the_time_its_content_was_first_read(tmp_path, monkeypatch):
    directory, _, _, look = _one_file_without_times(tmp_path, lost_by="upgrade")
    look(1)
    drop(directory, "host-a.json", _rebuilt("2.0.0"))

    def full_disk(target, document):
        raise OSError("no space left on device")

    with monkeypatch.context() as patched:
        patched.setattr(inventory, "save", full_disk)
        look(10)
    assert look(200).data_at == NOW + 10 * DAY


@pytest.mark.parametrize("stored_as", ["upload", "damaged"])
@pytest.mark.parametrize("refused_first", [False, True])
@pytest.mark.parametrize("lost_by", ["old-release-refusal", "lost-state"])
def test_content_of_unknown_age_is_stale_until_it_changes(tmp_path, lost_by, refused_first, stored_as):
    directory, path, state, look = _one_file_without_times(tmp_path, lost_by="upgrade")
    whole = (directory / "host-a.json").read_bytes()
    upload = cyclonedx(sbom_component("up-lib", "1.0.0"))
    inventory.save(path, inventory.parse(upload, name="up.json", now=NOW + 150 * DAY, origin="upload"))
    if stored_as == "damaged":
        path.write_text("{")
    if lost_by == "lost-state":
        state.clear()
    else:
        refused = {"seen": "merge:old", "name": "a.json", "at": NOW + 160 * DAY, "outcome": "refused", "error": "x"}
        state["inventory_drop"] = refused
    if refused_first:
        drop(directory, "host-a.json", whole[: len(whole) // 2])
        inventory.pick_up(directory, state, path, NOW + 198 * DAY, mode="merge")
        assert state["inventory_drop"]["outcome"] == "refused"
        drop(directory, "host-a.json", whole)
    stored = look(200)
    assert state["inventory_drop"]["outcome"] == "imported"
    assert _verdict(stored, 200) == ("unknown", "stale")
    drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1"), sbom_component("new", "1.0.0")))
    stored = look(201)
    assert stored.data_at == NOW + 201 * DAY and _verdict(stored, 201) == ("not_affected", "fixed")


@pytest.mark.parametrize("refused_by", ["", "half-written", "symlink"])
def test_a_first_use_with_no_inventory_counts_from_the_first_read(tmp_path, refused_by):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    if refused_by == "half-written":
        drop(directory, "host-a.json", b"{")
    elif refused_by == "symlink":
        (directory / "host-a.json").symlink_to(tmp_path / "elsewhere")
    inventory.pick_up(directory, state, path, NOW, mode="merge")
    (directory / "host-a.json").unlink(missing_ok=True)
    drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1")))
    inventory.pick_up(directory, state, path, NOW + 40 * DAY, mode="merge")
    stored = inventory.load(path)
    assert stored.data_at == NOW + 40 * DAY and _verdict(stored, 40) == ("not_affected", "fixed")


def test_a_first_merge_that_cannot_be_stored_keeps_the_time_its_content_was_first_read(tmp_path, monkeypatch):
    directory, path, state, merge = _timed_merge(tmp_path)

    def full_disk(target, document):
        raise OSError("no space left on device")

    with monkeypatch.context() as patched:
        patched.setattr(inventory, "save", full_disk)
        inventory.pick_up(directory, state, path, NOW, mode="merge")
    assert merge(200).data_at == NOW


def test_content_whose_time_was_dropped_by_the_bound_does_not_look_new(tmp_path, monkeypatch):
    monkeypatch.setattr(inventory, "MAX_DROP_ENTRIES", 3)
    directory, _, _, merge = _timed_merge(tmp_path)
    merge(0)
    drop(directory, "bad.json", b"{")
    for day in range(1, 7):
        drop(directory, "host-b.json", _rebuilt(f"{day}.0.0"))
        merge(day)
    (directory / "bad.json").unlink()
    (directory / "host-a.json").unlink()
    drop(directory, "host-b.json", _rebuilt("4.0.0"))
    assert merge(200).data_at <= NOW + 4 * DAY


def _latest_pass(directory, path, state, day: int) -> None:
    os.utime(directory / "host-b.json", (NOW + day * DAY, NOW + day * DAY))
    os.utime(directory / "host-a.json", (NOW, NOW))
    inventory.pick_up(directory, state, path, NOW + day * DAY)


@pytest.mark.parametrize("history", ["kept", "older-release", "older-release-then-refused", "state-lost"])
def test_an_import_in_latest_mode_dates_only_its_own_content(tmp_path, history):
    directory, path, state, merge = _timed_merge(tmp_path)
    merge(0)
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    _latest_pass(directory, path, state, 35)
    assert state["inventory_drop"]["outcome"] == "imported"
    if history != "kept":
        fields = ("seen", "name", "at", "outcome", "error")
        state["inventory_drop"] = {field: state["inventory_drop"][field] for field in fields}
    if history == "older-release-then-refused":
        state["inventory_drop"] |= {"seen": "0" * 64, "at": NOW + 35 * DAY, "outcome": "refused", "error": "x"}
    elif history == "state-lost":
        state.clear()
    stored = merge(36)
    assert stored.oldest_file == "host-a.json" and _verdict(stored, 36) == ("unknown", "stale")
    drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1"), sbom_component("new", "1.0.0")))
    stored = merge(37)
    assert (stored.data_at, stored.oldest_file) == (NOW + 35 * DAY, "host-b.json"), "the import dates its own file"
    assert _verdict(stored, 37) == ("not_affected", "fixed")


def test_a_file_latest_mode_did_not_read_is_of_unknown_age(tmp_path):
    """Whether latest mode imported or only refused: it reads one file, so a change of another passed unseen."""
    directory, path, state, merge = _timed_merge(tmp_path)
    merge(0)
    drop(directory, "host-a.json", cyclonedx(sbom_component(PACKAGE, "2.3.1"), sbom_component("new", "1.0.0")))
    drop(directory, "host-b.json", b"{")
    _latest_pass(directory, path, state, 1)
    assert state["inventory_drop"]["outcome"] == "refused"
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    assert _verdict(merge(100), 100) == ("unknown", "stale")


@pytest.mark.parametrize("before", ["old-merge", "upload", "read-by-merge"])
def test_an_import_in_latest_mode_does_not_make_older_content_new(tmp_path, before):
    directory, path, state, merge = _timed_merge(tmp_path)
    (directory / "host-b.json").unlink()
    merge(0)
    if before == "old-merge":
        _as_written_before_file_times(path, state)
    elif before == "upload":
        state.clear()
        upload = cyclonedx(sbom_component("up-lib", "1.0.0"))
        inventory.save(path, inventory.parse(upload, name="up.json", now=NOW + DAY, origin="upload"))
    inventory.pick_up(directory, state, path, NOW + 35 * DAY)
    assert state["inventory_drop"]["at"] == NOW + 35 * DAY
    assert _verdict(merge(36), 36) == ("unknown", "stale")


def test_latest_mode_keeps_the_time_of_content_it_could_not_store(tmp_path, monkeypatch):
    directory, path, state, merge = _timed_merge(tmp_path)
    (directory / "host-a.json").unlink()
    merge(0)
    drop(directory, "host-b.json", _rebuilt("2.0.0"))

    def full_disk(target, document):
        raise OSError("no space left on device")

    with monkeypatch.context() as patched:
        patched.setattr(inventory, "save", full_disk)
        inventory.pick_up(directory, state, path, NOW + 10 * DAY)
    inventory.pick_up(directory, state, path, NOW + 60 * DAY)
    assert merge(61).data_at == NOW + 10 * DAY


def test_content_that_changed_while_the_directory_was_refused_unread_does_not_look_new(tmp_path):
    directory, _, state, merge = _timed_merge(tmp_path)
    merge(0)
    (directory / "link.json").symlink_to(tmp_path / "elsewhere")
    merge(1)
    assert state["inventory_drop"]["outcome"] == "refused"
    for name in ("host-a.json", "host-b.json"):
        drop(directory, name, cyclonedx(sbom_component(PACKAGE, "2.3.1"), sbom_component(name[:6], "2.0.0")))
    merge(50)
    (directory / "link.json").unlink()
    assert merge(100).data_at == NOW + DAY


@pytest.mark.parametrize("then", ["retried", "refused-first", "lost-twice"])
@pytest.mark.parametrize("mode", ["merge", "latest"])
@pytest.mark.parametrize("before", ["merge", "latest", "nothing"])
def test_an_import_whose_state_was_not_saved_keeps_its_time(tmp_path, before, mode, then):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()

    def look(day: int, *, saved: bool = True) -> Inventory:
        kept = json.dumps(state)
        inventory.pick_up(directory, state, path, NOW + day * DAY, mode=mode)
        if not saved:
            state.clear()
            state.update(json.loads(kept))
        return inventory.load(path)

    if before != "nothing":
        drop(directory, "host-a.json", _rebuilt("1.0.0"))
        inventory.pick_up(directory, state, path, NOW, mode=before)
    whole = cyclonedx(sbom_component(PACKAGE, "2.3.1"))
    drop(directory, "host-a.json", whole)
    assert _verdict(look(10, saved=False), 10)[0] in ("not_affected", "unknown")
    if then == "refused-first":
        drop(directory, "host-a.json", whole[: len(whole) // 2])
        look(99)
        assert state["inventory_drop"]["outcome"] == "refused"
        drop(directory, "host-a.json", whole)
    elif then == "lost-twice":
        look(99, saved=False)
    stored = look(100)
    assert state["inventory_drop"]["outcome"] == "imported"
    assert stored.data_at <= NOW + 10 * DAY and _verdict(stored, 100) == ("unknown", "stale")
    inventory.pick_up(directory, state, path, NOW + 101 * DAY, mode="merge")
    assert _verdict(inventory.load(path), 101) == ("unknown", "stale")


def test_an_unsaved_import_in_the_second_of_the_last_saved_one_keeps_its_time(tmp_path):
    directory, path, state, merge = _timed_merge(tmp_path)
    (directory / "host-a.json").unlink()
    merge(0)
    saved = json.dumps(state)
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    merge(0)
    state.clear()
    state.update(json.loads(saved))
    assert merge(100).data_at == NOW
    drop(directory, "host-b.json", _rebuilt("3.0.0"))
    assert merge(200).data_at == NOW + 200 * DAY, "a saved import bounds nothing"


def test_an_upload_or_a_known_import_does_not_make_new_drop_content_old(tmp_path):
    directory, path, state, merge = _timed_merge(tmp_path)
    (directory / "host-a.json").unlink()
    merge(0)
    drop(directory, "host-b.json", b"{")
    merge(5)
    drop(directory, "host-b.json", _rebuilt("2.0.0"))
    assert merge(50).data_at == NOW + 50 * DAY, "the state knows the stored merge, so it bounds nothing"
    upload = cyclonedx(sbom_component("up-lib", "1.0.0"))
    inventory.save(path, inventory.parse(upload, name="up.json", now=NOW + 60 * DAY, origin="upload"))
    drop(directory, "host-b.json", _rebuilt("3.0.0"))
    assert merge(100).data_at == NOW + 100 * DAY


def test_a_pass_that_finds_nothing_new_does_not_read_the_stored_inventory(tmp_path, monkeypatch):
    directory, path, state, merge = _timed_merge(tmp_path)
    merge(0)
    reads = []
    monkeypatch.setattr(inventory, "load", reads.append)
    inventory.pick_up(directory, state, path, NOW + DAY, mode="merge")
    assert reads == []


def test_latest_mode_does_not_collect_file_times(tmp_path):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    for day in range(20):
        drop(directory, "host-b.json", _rebuilt(f"{day}.0.0"))
        inventory.pick_up(directory, state, path, NOW + day * DAY)
        assert state["inventory_drop"]["at"] == NOW + day * DAY
    assert len(state["inventory_drop"].get("files", {})) <= 2


def test_latest_mode_counts_from_the_import_and_records_no_file_times(tmp_path):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    drop(directory, "sbom.json", cyclonedx(sbom_component(PACKAGE, "2.3.1")))
    inventory.pick_up(directory, state, path, NOW)
    inventory.pick_up(directory, state, path, NOW + 200 * DAY)
    stored = inventory.load(path)
    assert (stored.imported_at, stored.data_at, stored.oldest_file) == (NOW, NOW, "")
    assert "files" not in state["inventory_drop"] and "data_at" not in json.loads(path.read_text())


def test_merge_with_scan_sets_complete_false_and_combines_findings(tmp_path):
    directory, state = tmp_path / "drop", {}
    directory.mkdir()
    drop(directory, "a-sbom.json", cyclonedx(sbom_component("safe-lib", "2.0.0")))
    drop(directory, "b-scan.json", osv_scanner(scan_finding("npm", PACKAGE, "2.3.0", GHSA, called=False)))
    drop(directory, "c-scan.json", osv_scanner(scan_finding("npm", PACKAGE, "2.3.0", GHSA, called=True)))
    loaded = inventory.refresh(tmp_path / "state.json", directory, state, NOW, mode="merge")
    assert loaded is not None
    assert loaded.format == "merged" and loaded.complete is False
    assert loaded.versions_of("npm", "safe-lib") == ["2.0.0"]
    findings = loaded.findings_for([GHSA])
    assert len(findings) == 1 and findings[0]["called"] is True


def test_merge_single_file_keeps_its_format_and_name(tmp_path):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    drop(directory, "only.json", cyclonedx(sbom_component("only-lib", "1.0.0")))
    inventory.pick_up(directory, state, path, NOW, mode="merge")
    loaded = inventory.load(path)
    assert loaded is not None and (loaded.format, loaded.name, loaded.complete) == ("cyclonedx", "only.json", True)


def test_merge_fails_closed_on_corrupt_file_and_logs_once(tmp_path, caplog):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    inventory.save(path, stored_document())
    kept = path.read_bytes()
    drop(directory, "a-good.json", cyclonedx(sbom_component("good-lib", "1.0.0")))
    drop(directory, "b-bad.json", b"{not-json")
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        inventory.pick_up(directory, state, path, NOW, mode="merge")
        inventory.pick_up(directory, state, path, NOW + 60, mode="merge")
    assert path.read_bytes() == kept
    refusals = [record for record in caplog.records if "was refused" in record.getMessage()]
    assert len(refusals) == 1 and "b-bad.json" in refusals[0].getMessage()
    assert state["inventory_drop"]["outcome"] == "refused"
    drop(directory, "b-bad.json", cyclonedx(sbom_component("fixed-lib", "2.0.0")))
    inventory.pick_up(directory, state, path, NOW + 120, mode="merge")
    loaded = inventory.load(path)
    assert loaded is not None and state["inventory_drop"]["outcome"] == "imported"
    assert loaded.versions_of("npm", "good-lib") == ["1.0.0"]
    assert loaded.versions_of("npm", "fixed-lib") == ["2.0.0"]


def test_merge_refuses_symlinks_and_non_regular_files(tmp_path):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_bytes(cyclonedx(sbom_component("outside-lib", "1.0.0")))
    drop(directory, "good.json", cyclonedx(sbom_component("good-lib", "1.0.0")))
    link = directory / "link.json"
    link.symlink_to(outside)
    inventory.pick_up(directory, state, path, NOW, mode="merge")
    assert not path.exists()
    assert state["inventory_drop"]["outcome"] == "refused"
    assert "symlink" in state["inventory_drop"]["error"]

    link.unlink()
    (directory / "subdir.json").mkdir()
    inventory.pick_up(directory, state, path, NOW + 60, mode="merge")
    assert not path.exists()
    assert state["inventory_drop"]["outcome"] == "refused"
    assert "not a regular file" in state["inventory_drop"]["error"]

    (directory / "subdir.json").rmdir()
    link.symlink_to(tmp_path / "missing.json")
    inventory.pick_up(directory, state, path, NOW + 120, mode="merge")
    assert not path.exists()
    assert "symlink" in state["inventory_drop"]["error"]


def test_merge_refuses_drop_directory_overflow_and_raw_counts_stop_before_later_files(tmp_path, monkeypatch):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    # Duplicates and skipped entries still count towards raw MAX_ENTRIES (2 + 2 = 4 > 3), stopping before c.json.
    drop(
        directory,
        "a.json",
        cyclonedx(sbom_component("dup-lib", "1.0.0"), {"name": "skip", "purl": "pkg:deb/debian/skip@1"}),
    )
    drop(
        directory,
        "b.json",
        cyclonedx(sbom_component("dup-lib", "1.0.0"), sbom_component("dup-lib", "1.0.0")),
    )
    drop(directory, "c.json", cyclonedx(sbom_component("never-parsed", "1.0.0")))
    parsed_names: list[str] = []
    real_parse = inventory._parse_with_counts

    def spy_parse(data: bytes, *, name: str, now: int, origin: str):
        parsed_names.append(name)
        return real_parse(data, name=name, now=now, origin=origin)

    monkeypatch.setattr(inventory, "MAX_ENTRIES", 3)
    monkeypatch.setattr(inventory, "_parse_with_counts", spy_parse)
    inventory.pick_up(directory, state, path, NOW, mode="merge")
    assert not path.exists()
    assert parsed_names == ["a.json", "b.json"]
    assert state["inventory_drop"]["outcome"] == "refused"
    assert "more than 3 components" in state["inventory_drop"]["error"]

    monkeypatch.setattr(inventory, "MAX_ENTRIES", 20_000)
    monkeypatch.setattr(inventory, "MAX_DROP_ENTRIES", 2)
    inventory.pick_up(directory, state, path, NOW + 60, mode="merge")
    assert not path.exists()
    assert state["inventory_drop"]["outcome"] == "refused"
    assert "more than 2 entries" in state["inventory_drop"]["error"]


def test_merge_refuses_total_findings_and_call_analysis_groups_incrementally(tmp_path, monkeypatch):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    scan_with = lambda vuln_ids, group_ids=(): json.dumps(  # noqa: E731
        {
            "results": [
                {
                    "packages": [
                        {
                            "package": {"ecosystem": "npm", "name": "pkg-a", "version": "1.0.0"},
                            "groups": [{"ids": [identifier]} for identifier in group_ids],
                            "vulnerabilities": [{"id": identifier} for identifier in vuln_ids],
                        }
                    ]
                }
            ]
        }
    ).encode()
    # One package per file keeps components (2) within MAX_ENTRIES=2 while findings hit 3 before c.json.
    drop(directory, "a.json", scan_with(["GHSA-0000-0000-0001", "GHSA-0000-0000-0002"]))
    drop(directory, "b.json", scan_with(["GHSA-0000-0000-0003"]))
    drop(directory, "c.json", scan_with(["GHSA-0000-0000-0004"]))
    parsed_names: list[str] = []
    real_parse = inventory._parse_with_counts

    def spy_parse(data: bytes, *, name: str, now: int, origin: str):
        parsed_names.append(name)
        return real_parse(data, name=name, now=now, origin=origin)

    monkeypatch.setattr(inventory, "MAX_ENTRIES", 2)
    monkeypatch.setattr(inventory, "_parse_with_counts", spy_parse)
    inventory.pick_up(directory, state, path, NOW, mode="merge")
    assert not path.exists()
    assert parsed_names == ["a.json", "b.json"]
    assert state["inventory_drop"]["outcome"] == "refused"
    assert "more than 2 findings" in state["inventory_drop"]["error"]

    # Call-analysis groups also trip aggregate MAX_ENTRIES incrementally (1 + 2 = 3 > 2, while packages/findings <= 2).
    group_dir = tmp_path / "groups"
    group_dir.mkdir()
    drop(group_dir, "a.json", scan_with([], ["GHSA-0000-0000-0001"]))
    drop(group_dir, "b.json", scan_with([], ["GHSA-0000-0000-0002", "GHSA-0000-0000-0003"]))
    drop(group_dir, "c.json", scan_with([], ["GHSA-0000-0000-0004"]))
    parsed_names.clear()
    group_state: dict = {}
    inventory.pick_up(group_dir, group_state, path, NOW, mode="merge")
    assert not path.exists()
    assert parsed_names == ["a.json", "b.json"]
    assert "more than 2 call-analysis groups" in group_state["inventory_drop"]["error"]


def test_merge_retries_without_saving_when_a_new_file_arrives_mid_merge(tmp_path, monkeypatch, caplog):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    drop(directory, "a.json", cyclonedx(sbom_component("lib-a", "1.0.0")))
    drop(directory, "b.json", cyclonedx(sbom_component("lib-b", "1.0.0")))
    real_parse = inventory._parse_with_counts
    injected = False

    def race_parse(data: bytes, *, name: str, now: int, origin: str):
        nonlocal injected
        result = real_parse(data, name=name, now=now, origin=origin)
        if not injected and name == "a.json":
            injected = True
            drop(directory, "c.json", cyclonedx(sbom_component("lib-c", "1.0.0")))
        return result

    monkeypatch.setattr(inventory, "_parse_with_counts", race_parse)
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        inventory.pick_up(directory, state, path, NOW, mode="merge")
    assert not path.exists()
    assert "inventory_drop" not in state
    assert "changed while being read" in caplog.text

    inventory.pick_up(directory, state, path, NOW + 60, mode="merge")
    loaded = inventory.load(path)
    assert loaded is not None and state["inventory_drop"]["outcome"] == "imported"
    assert loaded.name == "merged (3 files)"
    assert loaded.versions_of("npm", "lib-c") == ["1.0.0"]


@pytest.mark.parametrize("failure", [FileNotFoundError("gone"), inventory.InventoryError("not regular")])
def test_merge_retries_without_recording_seen_when_pass_two_read_fails(tmp_path, monkeypatch, caplog, failure):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    inventory.save(path, stored_document())
    kept = path.read_bytes()
    drop(directory, "a.json", cyclonedx(sbom_component("lib-a", "1.0.0")))
    drop(directory, "b.json", cyclonedx(sbom_component("lib-b", "1.0.0")))
    real_read = inventory._read
    calls = 0

    def flaky_read(target: Path) -> bytes:
        nonlocal calls
        calls += 1
        if target.name == "b.json" and calls == 4:
            raise failure
        return real_read(target)

    monkeypatch.setattr(inventory, "_read", flaky_read)
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        inventory.pick_up(directory, state, path, NOW, mode="merge")
    assert path.read_bytes() == kept
    assert "inventory_drop" not in state
    assert "b.json" in caplog.text and "next pass tries again" in caplog.text

    monkeypatch.setattr(inventory, "_read", real_read)
    inventory.pick_up(directory, state, path, NOW + 60, mode="merge")
    loaded = inventory.load(path)
    assert loaded is not None and state["inventory_drop"]["outcome"] == "imported"
    assert loaded.name == "merged (2 files)"
    assert loaded.versions_of("npm", "lib-a") == ["1.0.0"]
    assert loaded.versions_of("npm", "lib-b") == ["1.0.0"]


def test_merge_refuses_symlink_swapped_in_after_listing(tmp_path, monkeypatch):
    directory, path, state = tmp_path / "drop", tmp_path / inventory.INVENTORY_NAME, {}
    directory.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_bytes(cyclonedx(sbom_component(PACKAGE, "1.0.0")))
    link = directory / "late.json"
    link.symlink_to(outside)
    monkeypatch.setattr(inventory, "_drop_entries", lambda listed: [("late.json", os.stat(outside))])
    inventory.pick_up(directory, state, path, NOW, mode="merge")
    assert state["inventory_drop"]["outcome"] == "refused" and not path.exists()


def test_merge_on_missing_or_empty_drop_directory_changes_nothing(tmp_path):
    path, state = tmp_path / inventory.INVENTORY_NAME, {}
    inventory.pick_up(tmp_path / "absent", state, path, NOW, mode="merge")
    (tmp_path / "empty").mkdir()
    inventory.pick_up(tmp_path / "empty", state, path, NOW, mode="merge")
    assert state == {} and not path.exists()
