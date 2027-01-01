"""A state-only (lenient) load gives a typed option with an unset reference its default."""

import dataclasses

import pytest
import yaml

from advisory_radar import cli
from advisory_radar.config import _KEPT_UNRESOLVED, _TOP_KEYS, ConfigError, load_config

UNSET = "${X_UNSET}"
#: Derived, so that a new top-level option is covered without an edit here.
TYPED_KEYS = sorted(_TOP_KEYS - _KEPT_UNRESOLVED)
SOURCE = {"id": "vendor", "type": "rss", "url": "https://feeds.example.net/feed.xml"}


def write(tmp_path, source=None, **options):
    document = {"sources": [SOURCE | (source or {})], "state_path": str(tmp_path / "state.json")} | options
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(document))
    return path


def options_of(path):
    """What the load decided, without the fields that repeat the file as written."""
    config = load_config(path, {}, lenient=True)
    # An emptied ``thresholds`` block stays in its entry; ``source_thresholds`` is where it is judged.
    sources = tuple(
        {key: value for key, value in e.items() if key not in ("url", "thresholds")} for e in config.sources
    )
    return dataclasses.replace(config, raw={}, secret_names=(), sources=sources)


@pytest.mark.parametrize("key", TYPED_KEYS)
def test_an_unset_top_level_option_is_its_default(tmp_path, key):
    default = options_of(write(tmp_path))
    path = write(tmp_path, **{key: UNSET})
    assert options_of(path) == default
    with pytest.raises(ConfigError, match="X_UNSET"):
        load_config(path, {})


@pytest.mark.parametrize(
    "options",
    [
        {"web": {"port": UNSET}},
        {"thresholds": {"critical_cvss": UNSET}},
        {"inventory": {"max_age_days": UNSET, "mode": UNSET, "dir": UNSET}},
        {"routes": [{"match": {"min_cvss": UNSET}, "notifiers": ["ops"]}]},
        {"source": {"interval": UNSET}},
        {"source": {"thresholds": {"critical_epss": UNSET}}},
        {"source": {"follow_next_url": UNSET}},
    ],
)
def test_an_unset_nested_option_is_its_default(tmp_path, options):
    default = options_of(write(tmp_path))
    path = write(tmp_path, **options)
    loaded = options_of(path)
    # A block that stays, empty, still gives a source its (default) entry in source_thresholds.
    assert dataclasses.replace(loaded, source_thresholds={}) == default
    assert all(value == default.thresholds for value in loaded.source_thresholds.values())
    with pytest.raises(ConfigError, match="X_UNSET"):
        load_config(path, {})


@pytest.mark.parametrize(
    "options",
    [
        {"digest": "maybe"},
        {"poll_interval": "often"},
        {"web": {"port": "none", "host": UNSET}},
        {"source": {"interval": "often"}},
        {"storage": UNSET},
        {"storage": 1},
        {"state_path": 1},
    ],
)
def test_a_wrong_value_or_an_unset_store_still_fails(tmp_path, options):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, **options), {}, lenient=True)


@pytest.mark.parametrize("options", [{"state_path": UNSET}, {"storage": f"sqlite:///{UNSET}/state.db"}])
def test_an_unset_store_location_names_the_variable(tmp_path, options):
    with pytest.raises(ConfigError, match="X_UNSET"):
        load_config(write(tmp_path, **options), {}, lenient=True)


@pytest.mark.parametrize("command", ["release-parked", "drop-parked"])
def test_a_state_command_runs_with_an_unset_option(tmp_path, command):
    (tmp_path / "state.json").write_text('{"schema": "advisory-radar-state.v1", "pending": []}')
    assert cli.main(["--config", str(write(tmp_path, digest=UNSET)), command], env={}) == 0
