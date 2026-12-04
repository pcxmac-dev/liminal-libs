"""The contract of a manual feed (plugin API 2.5): FeedPlugin.manual, its hooks wanted and check_file, the registry's
manual_only and the conformance's rules for the declaration. Read from the plugin alone: nothing is sent."""
from __future__ import annotations

from dataclasses import replace

import pytest

from liminal_libs import internal
from liminal_libs.layout import Database
from liminal_libs.sources import conformance, registry
from liminal_libs.sources.apis import Link
from liminal_libs.sources.conformance import problems, warnings
from liminal_libs.sources.manual import FileKind
from liminal_libs.sources.plugin import FeedPlugin
from liminal_libs.sources.registry import PLUGIN_API, api_refusal

from test_manual import DAILY, MANUAL, PLUGIN, Handmade


def _manual_problems(p) -> list[str]:
    return [x for x in problems(p) if "manual" in x]


def test_the_contract_is_2_5_and_a_2_5_plugin_needs_an_app_offering_it():
    assert PLUGIN_API == "2.5" and api_refusal("2.5") is None and api_refusal("2.4") is None
    assert "needs a newer app" in api_refusal("2.5", "2.4")
    assert "wanted" in FeedPlugin.HOOKS and "check_file" in FeedPlugin.HOOKS and "wanted" in FeedPlugin.READ_HOOKS
    assert "check_file" not in FeedPlugin.READ_HOOKS and internal.KIND_RUN["feed"] == ("check_file",)
    plain = FeedPlugin(name="plain")
    assert plain.manual is None and plain.wanted(None, [], None, None) == []
    with pytest.raises(NotImplementedError, match="no check_file"):
        plain.check_file(None, DAILY, {}, None)
    assert not plain.gives("wanted") and PLUGIN.gives("wanted") and PLUGIN.gives("check_file")


def test_manual_only_names_a_feed_whose_source_forbids_automation(monkeypatch):
    monkeypatch.setattr(registry, "providers", lambda: {"handmade": PLUGIN, "plain": FeedPlugin(name="plain")})
    assert registry.manual_only("handmade") is MANUAL
    assert registry.manual_only("plain") is None and registry.manual_only("nobody") is None


def test_a_sound_manual_plugin_conforms_with_no_warning():
    assert problems(PLUGIN) == [] and warnings(PLUGIN) == []


def test_each_way_a_manual_declaration_falls_short():
    def with_manual(**changes):
        return PLUGIN.with_(manual=replace(MANUAL, **changes))

    assert _manual_problems(PLUGIN.with_(manual="yes")) == ["handmade: manual must be a sources.manual.ManualDownloads"]
    assert any("no kind" in x for x in _manual_problems(with_manual(kinds=())))
    assert any("share a name" in x for x in _manual_problems(with_manual(kinds=(DAILY, DAILY))))
    assert any("does not compile" in x for x in _manual_problems(with_manual(kinds=(replace(DAILY, pattern="(("),))))
    assert any("does not take its own canonical" in x
               for x in _manual_problems(with_manual(kinds=(replace(DAILY, canonical="X{dd}{mm}{yyyy}.ZIP"),))))
    assert any("url is not an https" in x
               for x in _manual_problems(with_manual(kinds=(replace(DAILY, url="http://files.test/{dd}{mm}{yyyy}"),))))
    assert any("not an https address" in x
               for x in _manual_problems(with_manual(page=Link("Files", "http://files.test/", "docs"))))
    assert any("terms" in x for x in _manual_problems(with_manual(terms=())))
    assert any("terms" in x for x in _manual_problems(with_manual(terms=(Link("Docs", "https://files.test/d", "docs"),))))
    assert any("none of its databases" in x for x in _manual_problems(with_manual(where="sources/other/")))
    for folder in ("../up/", "/abs/", "C:\\x\\"):
        assert any("not a plain folder" in x
                   for x in _manual_problems(with_manual(kinds=(replace(DAILY, folder=folder),)))), folder
    assert any("max_unpacked is below" in x
               for x in _manual_problems(with_manual(kinds=(replace(DAILY, max_unpacked=10),))))
    assert any("written for 2.4" in x for x in _manual_problems(PLUGIN.with_(api="2.4")))

    class NoHooks(Handmade):
        wanted = None
        check_file = None

    found = _manual_problems(NoHooks())
    assert "handmade: a manual feed must give wanted()" in found and "handmade: a manual feed must give check_file()" in found
    files = Database("sources/handmade/", "x")  # a SQLite file by its address? no: a folder, engine files by default
    assert files.kind == "files"
    sqlite = PLUGIN.with_(databases=(Database("sources/handmade.db", "x"),))
    assert any("none of its databases" in x for x in _manual_problems(sqlite))
    assert isinstance(DAILY, FileKind) and conformance._manual("t", PLUGIN) == []
