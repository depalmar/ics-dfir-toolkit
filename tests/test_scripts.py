"""Offline tests for the maintenance scripts. No network: fetchers are faked."""
from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "artifacts" / "scripts"


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cq = load("check_quotes")
aw = load("advisory_watch")
mp = load("mappings")


# ---- check_quotes

def test_norm_forgives_only_typography():
    a = cq.norm("The “IP address” – and  program are now   erased ( see SD1790 ).")
    b = cq.norm('the "ip address" - and program are now erased (see SD1790).')
    assert a == b


def test_norm_forgives_table_borders_and_line_end_hyphenation():
    # a table row copied from a rendered page keeps its cell borders; pdftotext prints the cells with spaces
    assert cq.norm("| BMX P34 2020 | 2.60 | X | X | - |") == cq.norm("BMX P34 2020 2.60 X X -")
    # a word hyphenated at a line end is joined without the hyphen by pdftotext
    assert cq.norm("password through Modbus-Umas)") == cq.norm("password through ModbusUmas)")
    assert cq.norm("read only") != cq.norm("read-only")   # dropping a hyphen never forgives a changed word


def test_ellipsis_splices_match_each_fragment_in_the_page_order():
    text = cq.norm("First the gateway is bricked. Later, the sensors are flooded with random data.")
    assert cq.missing_fragment("the gateway is bricked ... flooded with random data.", text) is None
    assert cq.missing_fragment("the gateway is bricked", text) is None                      # no ellipsis: whole quote
    assert cq.missing_fragment("flooded with random data ... the gateway is bricked", text)  # out of order is not a match
    assert cq.missing_fragment("the gateway is bricked ... not on the page", text) == cq.norm("not on the page")


def test_check_matches_reports_missing_and_rendered():
    page = b"<html><body><p>The IP address and <b>program</b> are now erased.</p></body></html>"
    sources = [
        {"file": "f", "record": "r1", "url": "https://example.org/a", "quote": "The IP address and program are now erased", "read": "summariser"},
        {"file": "f", "record": "r2", "url": "https://example.org/a", "quote": "a sentence that is not there", "read": "direct"},
        {"file": "f", "record": "r3", "url": "https://docs.aveva.com/x", "quote": "built in the browser", "read": "direct"},
        {"file": "f", "record": "r4", "url": "https://example.org/gone", "quote": "anything at all", "read": "direct"},
    ]

    def getter(u: str) -> bytes:
        if u.endswith("/gone"):
            raise TimeoutError("slow")
        return page

    res = {r["record"]: r for r in cq.check(sources, getter)}
    assert res["r1"]["status"] == "ok"
    assert res["r2"]["status"] == "missing" and "closest" in res["r2"]
    assert res["r3"]["status"] == "rendered"
    assert res["r4"]["status"].startswith("unfetched")
    text = cq.report(list(res.values()))
    assert "can become `read: direct`" in text


def test_a_script_drawn_page_needs_a_rendered_check_while_its_host_stays_checkable():
    page = b"<html><body><p>Only the shell of the page.</p></body></html>"
    sources = [
        {"file": "f", "record": "yir", "url": "https://www.dragos.com/ot-cybersecurity-year-in-review",
         "quote": "PathWiper linked to ELECTRUM appeared in the wild.", "read": "direct"},
        {"file": "f", "record": "blog", "url": "https://www.dragos.com/blog/some-post", "quote": "not on this page", "read": "direct"},
    ]
    res = {r["record"]: r for r in cq.check(sources, lambda u: page)}
    assert res["yir"]["status"] == "rendered"     # listed page: the text may only exist once a browser runs it
    assert res["blog"]["status"] == "missing"     # same host, plain page: a miss is a miss
    assert cq.rendered_only("https://www.dragos.com/ot-cybersecurity-year-in-review/")  # trailing slash is the same page


def test_report_groups_quotes_by_page_and_caps_each_page():
    rows = [{"file": "f", "record": f"r{i}", "url": "https://example.org/a", "quote": "q", "read": "direct",
             "status": "missing", "closest": 0.1} for i in range(12)]
    rows.append({"file": "g", "record": "x", "url": "https://example.org/b", "quote": "q", "read": "direct",
                 "status": "unfetched: HTTPError: 403"})
    text = cq.report(rows)
    assert text.count("https://example.org/a") == 1          # the page once, its quotes beneath it
    assert "and 4 more from this page" in text                # 12 quotes, 8 shown
    assert "https://example.org/b (1 quote; HTTPError: 403)" in text


def test_collect_finds_every_quoted_source_in_the_repository():
    found = cq.collect(ROOT)
    assert len(found) > 500
    assert all(s["url"].startswith("https://") and s["quote"] for s in found)


def _save(d: Path, url: str, body: str) -> None:
    (d / f"{hashlib.sha1(url.encode()).hexdigest()}.txt").write_text(f"# {url}\n# fetched 2026-11-08T14:00:00Z via firecrawl\n{body}")


def never_fetch(u: str) -> bytes:
    raise AssertionError(f"a page with a saved copy must not be fetched: {u}")


def test_saved_copy_is_checked_instead_of_the_live_page(tmp_path):
    url = "https://example.org/saved"
    # a rendering fetch leaves Markdown links, emphasis and HTML line breaks around the page's words
    _save(tmp_path, url, "The [IP address](https://example.org/ip) and **program** are now<br>erased \\[login required\\].")
    sources = [{"file": "f", "record": "r1", "url": url, "quote": "The IP address and program are now erased [login required].", "read": "summariser"}]
    res = cq.check(sources, never_fetch, saved=tmp_path)
    assert res[0]["status"] == "saved-ok"
    assert res[0]["fetched"] == "fetched 2026-11-08T14:00:00Z via firecrawl"
    text = cq.report(res)
    assert "## Checked against a saved copy (1)" in text and "### Matched (1)" in text
    assert "https://example.org/saved (1 quote; fetched 2026-11-08T14:00:00Z via firecrawl)" in text
    assert "## No longer on the page (0)" in text
    assert "can become `read: direct`" in text                     # a saved match is still a verbatim match


def test_saved_copy_without_the_quote_is_not_reported_as_gone_from_the_live_page(tmp_path):
    url, other = "https://example.org/saved", "https://example.org/live"
    _save(tmp_path, url, "A different sentence altogether.")
    (tmp_path / f"{hashlib.sha1(other.encode()).hexdigest()}.txt").write_text(
        "# https://example.org/misfiled\n# fetched 2026-11-08T14:00:00Z via curl\nfetched live")
    sources = [{"file": "f", "record": "r1", "url": url, "quote": "the sentence that was quoted", "read": "direct"},
               {"file": "f", "record": "r2", "url": other, "quote": "fetched live", "read": "direct"}]
    fetched = []

    def getter(u: str) -> bytes:
        fetched.append(u)
        return b"<p>fetched live</p>"

    res = {r["record"]: r for r in cq.check(sources, getter, saved=tmp_path)}
    assert res["r1"]["status"] == "saved-missing" and "closest" in res["r1"]
    assert fetched == [other] and res["r2"]["status"] == "ok"     # a copy whose first line names another url is ignored
    text = cq.report(list(res.values()))
    assert "### Not matched (1)" in text and "## No longer on the page (0)" in text


# ---- advisory_watch

def test_triage_splits_new_ledger_and_covered():
    watch = {"since": "2023-01-01",
             "platforms": {"ICS-0001": {"vendor": "Rockwell", "product": "Logix"},
                           "ICS-0006": {"vendor": "Unitronics", "product": "Vision"}},
             "triaged": [{"cve": "CVE-2023-6448", "platform": "ICS-0006", "decision": "no-indicators",
                          "date": "2026-11-08", "basis": "primary sources read"}]}
    kev = {"vulnerabilities": [
        {"cveID": "CVE-2021-22681", "vendorProject": "Rockwell Automation", "product": "Logix Controllers", "dateAdded": "2026-03-05"},
        {"cveID": "CVE-2023-6448", "vendorProject": "Unitronics", "product": "Vision PLC and HMI", "dateAdded": "2023-12-11"},
        {"cveID": "CVE-2099-0001", "vendorProject": "Rockwell Automation", "product": "Logix Controllers", "dateAdded": "2026-10-01"},
        {"cveID": "CVE-2020-0001", "vendorProject": "Rockwell Automation", "product": "Logix Controllers", "dateAdded": "2020-01-01"},
        {"cveID": "CVE-2025-0002", "vendorProject": "Other", "product": "Thing", "dateAdded": "2025-01-01"},
    ]}
    res = aw.triage(kev, watch, {"CVE-2021-22681": ["ICS-PACK-0001"]})
    assert [r["cve"] for r in res["covered"]] == ["CVE-2021-22681"]
    assert [r["cve"] for r in res["decided"]] == ["CVE-2023-6448"]
    assert [r["cve"] for r in res["new"]] == ["CVE-2099-0001"]   # before `since` and unwatched vendors drop out


def test_upstream_reports_changed_and_unreachable_files():
    watch = {"upstream": {"ICS-IOC-0001": "0" * 64, "ICS-IOC-0002": "0" * 64}}
    files = {"ICS-IOC-0001": "https://example.org/a.json", "ICS-IOC-0002": "https://example.org/b.json"}

    def getter(u: str) -> bytes:
        if u.endswith("b.json"):
            raise OSError("blocked")
        return b"{}"

    out = {c["id"]: c for c in aw.upstream_changes(watch, files, getter)}
    assert len(out["ICS-IOC-0001"]["now"]) == 64
    assert out["ICS-IOC-0002"]["now"].startswith("unreachable")


def test_unreachable_reason_carries_the_http_status():
    import urllib.error
    err = urllib.error.HTTPError("https://example.org/x", 403, "Forbidden", {}, None)
    assert aw.why(err) == "HTTPError 403"
    assert aw.why(OSError("blocked")) == "OSError"


def test_repository_watch_file_loads_and_every_named_cve_is_well_formed():
    watch = aw.load_watch()
    assert watch["platforms"] and watch["since"]
    assert all(aw.CVE_RE.fullmatch(c) for c in aw.structured_refs())


# ---- mappings

def test_mappings_file_is_current():
    assert (ROOT / "MAPPINGS.md").read_text() == mp.build(), "run python artifacts/scripts/mappings.py"


def test_mappings_classifies_matrices_and_links_subtechniques():
    assert mp.matrix("T0836") == "ICS" and mp.matrix("T1059.004") == "Enterprise"
    assert "techniques/T1059/004/" in mp.link("T1059.004")


# ---- parse_iocs

pi = load("parse_iocs")

_HEAD = " " * 31 + "Indicator".ljust(32) + "Type".ljust(14) + "Fidelity".ljust(16) + "Description"


def _row(ind: str, typ: str, fid: str, desc: str) -> str:
    return " " * 8 + ind.ljust(51) + typ.ljust(16) + fid.ljust(14) + desc


def _pdf_text(ip: str = "192.0.2[.]10", fidelity: str = "Suspected") -> str:
    """pdftotext -layout shape: a hash wrapped into the first column, a description wrapped into the last,
    a page break with banners and a repeated header in the middle of a row's description."""
    return "\n".join([
        "       INDICATORS OF COMPROMISE",
        " " * 46 + "Table 1: CyberAv3nger IOCs",   # the caption the profile looks for
        "",
        _HEAD,
        "",
        _row("DA39A3EE5E6B4B0D3255BFEF95601890AFD", "SHA1", fidelity, "SHA1 hash"),
        " " * 8 + "80709" + " " * 76 + "associated with",
        " " * 89 + "Example",
        "",
        "Page 3 of 8 | Product ID: AA23-335A",
        " " * 100 + "TLP:CLEAR",
        "\fTLP:CLEAR" + " " * 80 + "CISA | FBI",
        "",
        _HEAD,
        " " * 89 + "Tool",
        "",
        _row(ip, "IP address", fidelity, "IP address"),
        " " * 89 + "associated with",
        " " * 89 + "Example Tool",
        "",
        "       MITRE ATT&CK TACTICS AND TECHNIQUES",
        "       See Table 2.",
    ]) + "\n"


_STIX2 = {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000000", "objects": [
    {"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000001", "name": "File Indicator",
     "pattern": "[file:hashes.'SHA-1' = 'DA39A3EE5E6B4B0D3255BFEF95601890AFD80709']",
     "valid_from": "2023-09-13T00:00:00Z", "indicator_types": ["malicious-activity"]},
    {"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000002", "name": "IPv4 Indicator",
     "pattern": "[ipv4-addr:value = '192.0.2.10']", "valid_from": "2018-05-14T00:00:00Z",
     "indicator_types": ["malicious-activity"]},
    {"type": "report", "id": "report--00000000-0000-4000-8000-000000000003", "name": "Example report"},
]}

_STIX1 = """<?xml version="1.0" encoding="utf-8"?>
<stix:STIX_Package xmlns:stix="http://stix.mitre.org/stix-1" xmlns:indicator="http://stix.mitre.org/Indicator-2"
  xmlns:cybox="http://cybox.mitre.org/cybox-2" xmlns:cyboxCommon="http://cybox.mitre.org/common-2"
  xmlns:FileObj="http://cybox.mitre.org/objects#FileObject-2" xmlns:AddressObj="http://cybox.mitre.org/objects#AddressObject-2">
  <stix:STIX_Header><stix:Title>Example package</stix:Title></stix:STIX_Header>
  <stix:Indicators>
    <stix:Indicator id="a">
      <indicator:Title>Malicious File Indicator</indicator:Title>
      <indicator:Type>File Hash Watchlist</indicator:Type>
      <indicator:Observable><cybox:Object><cybox:Properties><FileObj:Hashes><cyboxCommon:Hash>
        <cyboxCommon:Type>SHA1</cyboxCommon:Type>
        <cyboxCommon:Simple_Hash_Value>DA39A3EE5E6B4B0D3255BFEF95601890AFD80709</cyboxCommon:Simple_Hash_Value>
      </cyboxCommon:Hash></FileObj:Hashes></cybox:Properties></cybox:Object></indicator:Observable>
      <indicator:Sightings><indicator:Sighting timestamp="2023-09-13T00:00:00"/></indicator:Sightings>
    </stix:Indicator>
    <stix:Indicator id="b">
      <indicator:Title>Malicious IPv4 Indicator</indicator:Title>
      <indicator:Type>IP Watchlist</indicator:Type>
      <indicator:Observable><cybox:Object><cybox:Properties category="ipv4-addr">
        <AddressObj:Address_Value>192.0.2.10</AddressObj:Address_Value>
      </cybox:Properties></cybox:Object></indicator:Observable>
      <indicator:Sightings><indicator:Sighting timestamp="2018-05-14T00:00:00"/></indicator:Sightings>
    </stix:Indicator>
  </stix:Indicators>
</stix:STIX_Package>
"""


def _aa23_335a_inputs(tmp_path: Path, **pdf_kwargs):
    import json
    import types
    (tmp_path / "b.json").write_text(json.dumps(_STIX2))
    (tmp_path / "b.xml").write_text(_STIX1)
    (tmp_path / "p.txt").write_text(_pdf_text(**pdf_kwargs))
    return types.SimpleNamespace(stix2=str(tmp_path / "b.json"), stix1=str(tmp_path / "b.xml"),
                                 pdf_text=str(tmp_path / "p.txt"))


def test_pdf_layout_table_joins_wrapped_cells_and_drops_page_furniture(tmp_path):
    (tmp_path / "p.txt").write_text(_pdf_text())
    rows = pi.parse_pdf_layout_table(str(tmp_path / "p.txt"), "Table 1: CyberAv3nger IOCs", "MITRE ATT&CK TACTICS")
    assert [r["Indicator"] for r in rows] == ["DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", "192.0.2.10"]
    assert [r["type"] for r in rows] == ["sha1", "ipv4"]
    assert [r["Description"] for r in rows] == ["SHA1 hash associated with Example Tool",
                                                "IP address associated with Example Tool"]
    assert {r["Type"] for r in rows} == {"SHA1", "IP address"} and {r["Fidelity"] for r in rows} == {"Suspected"}


def test_stix1_xml_keeps_value_and_type_and_adds_the_enclosing_indicator(tmp_path):
    (tmp_path / "b.xml").write_text(_STIX1)
    out = pi.parse_stix1_xml(str(tmp_path / "b.xml"))
    assert [(o["value"], o["type"]) for o in out] == [("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", "sha1"),
                                                      ("192.0.2.10", "ipv4")]
    assert out[0]["title"] == "Malicious File Indicator" and out[0]["indicator_type"] == "File Hash Watchlist"
    assert out[1]["sighting"] == "2018-05-14T00:00:00"   # the hash Type element is not mistaken for the indicator's


def test_aa23_335a_profile_cross_checks_three_files_and_keys_role_on_fidelity(tmp_path):
    out = pi.profile_cisa_aa23_335a(_aa23_335a_inputs(tmp_path))
    assert [(o["type"], o["value"], o["role"], o["first_seen"]) for o in out] == [
        ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "suspected", "2023-09-13"),   # bundle order, lower-cased
        ("ipv4", "192.0.2.10", "suspected", "2018-05-14")]
    assert "'IP address associated with Example Tool', Fidelity 'Suspected'" in out[1]["context"]
    assert "'Malicious IPv4 Indicator' (IP Watchlist" in out[1]["context"]


def test_aa23_335a_profile_refuses_a_pdf_that_disagrees_or_an_unknown_fidelity(tmp_path):
    import pytest
    with pytest.raises(SystemExit, match="disagree"):
        pi.profile_cisa_aa23_335a(_aa23_335a_inputs(tmp_path, ip="192.0.2[.]11"))
    with pytest.raises(SystemExit, match="Fidelity"):
        pi.profile_cisa_aa23_335a(_aa23_335a_inputs(tmp_path, fidelity="Confirmed"))
