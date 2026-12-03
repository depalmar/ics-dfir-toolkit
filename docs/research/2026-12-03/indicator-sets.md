# Indicator sets - AA23-335A and AA25-343A STIX bundles - research notes

Date: 2026-12-03. Stream: parse CISA's STIX bundles for AA23-335A (IRGC-affiliated
actors, Unitronics PLCs, 2023) and AA25-343A (pro-Russia hacktivists, VNC to
HMIs, 2025) into `ICS-IOC-` records the way ICS-IOC-0001 was built.

Records built from these notes:

- `artifacts/intel/iocs/ICS-IOC-0004-cisa-aa23-335a-irgc-cyberav3ngers.yml`
  (5 values: 2 IPv4, 1 MD5, 1 SHA-1, 1 SHA-256; every role `suspected`), with
  the publisher's files in `artifacts/intel/iocs/ICS-IOC-0004-cisa-aa23-335a/`.
- `artifacts/scripts/parse_iocs.py`: profile `cisa-aa23-335a`, a
  `pdftotext -layout` table parser, and the enclosing Indicator's title, type
  and sighting on each STIX 1.x value.
- Not built: **ICS-IOC-0005 (AA25-343A)**. CISA publishes no indicator file for
  that advisory (below). The id stays the next free one; nothing was allocated.

Indicator values appear only in the set and in the publisher's files beside it,
never in this note.

## Method

- cisa.gov pages were fetched with Python `urllib` run as `python3 -I` with a
  browser User-Agent (HTTP 200 for every page and file). The fetch and
  download scripts live in the session scratchpad, in a directory separate
  from the downloads; each download went into its own new directory and was
  only ever read by `python3 -I` or `pdftotext`. Firecrawl was not used.
- Each page's text was saved as `saved-pages/<sha1(url)>.txt` with the
  `check_quotes.py` header (first line `# <url>`, second `# fetched <ISO> via
  urllib`) in the scratchpad; those copies are not committed. "Direct" below
  means the quote was copied from that saved page text or from the
  `pdftotext` output.
- The publisher's files behind ICS-IOC-0004 are committed next to the set
  (ICS-IOC-0001's copies were Firecrawl `rawHtml` bodies kept only in the
  research scratchpad, because cisa.gov refused that session's network; this
  session reached cisa.gov directly, so the bytes are the publisher's own and
  are kept for re-parsing).
- Parse command, from the repository root:

  ```bash
  D=artifacts/intel/iocs/ICS-IOC-0004-cisa-aa23-335a
  python3 -I artifacts/scripts/parse_iocs.py cisa-aa23-335a \
      --stix2 "$D/AA23-335A-IRGC-Affiliated-Cyber-Actors-Exploit-PLCs-in-Multiple-Sectors-Including-US-Water-and-Wastewater-Systems-Facilities.stix_.json" \
      --stix1 "$D/AA23-335A.stix__0.xml" \
      --pdf-text "$D/aa23-335a-irgc-affiliated-cyber-actors-exploit-plcs-in-multiple-sectors-1.layout.txt"
  ```

## Sources

| Source | URL | Fetched | Bytes | sha256 |
| --- | --- | --- | --- | --- |
| AA23-335A advisory page (Last Revised December 18, 2024) | https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-335a | 2026-12-03T18:59:39Z, urllib; saved as `7080b2bf23d2d1ffaa844c816366efd28c434ec8.txt` | 104543 | 8c93750405fed7e08713a94a2b6497b5f7bd8059fb104a6aafe6463ed7ea9fba |
| AA23-335A STIX 2.1 JSON "(DEC 2023)" | https://www.cisa.gov/sites/default/files/2023-12/AA23-335A-IRGC-Affiliated-Cyber-Actors-Exploit-PLCs-in-Multiple-Sectors-Including-US-Water-and-Wastewater-Systems-Facilities.stix_.json | 2026-12-03, urllib; HTTP Last-Modified Mon, 04 Dec 2023 21:12:18 GMT | 11099 (CISA: 10.84 KB) | 89bffd92cd0feb379a4a9400110729d8a7812206cb71f98e2ad9297730fcf432 |
| AA23-335A STIX 1.1.1 XML "(DEC 2023)" | https://www.cisa.gov/sites/default/files/2023-12/AA23-335A.stix__0.xml | 2026-12-03, urllib; Last-Modified Mon, 04 Dec 2023 21:08:59 GMT | 15875 (CISA: 15.50 KB) | 62771344679a7da9c09ce54c847bec3cd06855405d376df72700f8a72ebe01bc |
| AA23-335A original-version PDF (Dec. 14, 2023 revision) | https://www.cisa.gov/sites/default/files/2023-12/aa23-335a-irgc-affiliated-cyber-actors-exploit-plcs-in-multiple-sectors-1.pdf | 2026-12-03, urllib; Last-Modified Thu, 14 Dec 2023 16:01:43 GMT; pdfinfo CreationDate Dec 14 2023 15:58:42 UTC | 608288 (CISA: 594.03 KB) | 85dd5fe13b4c6563b0942b3eef2fa3263c3df92b60e6aed0073f1425f7aeeafb |
| The PDF's text, `pdftotext -layout` (poppler 24.02.0) | committed as `aa23-335a-...-1.layout.txt` beside the PDF | made 2026-12-03 | 23967 | e27b464070477e0febb9e2df0f55cd316339e0d307ef3987f4f85c4da05dfc0c |
| AA25-343A advisory page (Last Revised December 18, 2025) | https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-343a | 2026-12-03T19:00:17Z, urllib; saved as `004f7190ea9198cb83935b912e600d7f28eaff9d.txt` | 119369 | bce22fccb8c9a810ebc8c09ece6f0d14ead0b6186dcf7ea6ddbd480abdb69e55 |
| AA25-343A PDF (the page's only file link) | https://www.cisa.gov/sites/default/files/2026-08/aa25-343a-pro-russia-hacktivists-conduct-attacks_0.pdf | 2026-12-03, urllib, scratchpad only; Last-Modified Thu, 06 Aug 2026 15:13:08 GMT; pdfinfo CreationDate Dec 18 2025, ModDate Aug 6 2026 | 1781808 (CISA: 1.70 MB) | d90eb0bd7e4927b4c517581e58b4e3c480ab0b7f7841777aa12aebeed5a6a24b |

## AA23-335A - ICS-IOC-0004

What the page says (direct):

- Above the file links: "For a downloadable copy of the indicators of
  compromise (IOCs), see: AA23-335A STIX XML (DEC 2023) (XML, 15.50 KB)
  AA23-335A STIX JSON (DEC 2023) (JSON, 10.84 KB) Note: These IOCs are from
  the original joint advisory published Dec. 1, 2023, and are not current."
- Indicators of Compromise section: "Update Dec. 18, 2024: The indicators
  provided in this advisory’s initial publication have been removed as they
  are outdated. For historic reference, see AA23-335A IRGC-Affiliated Cyber
  Actors Exploit PLCs in Multiple Sectors, Including U.S. Water and Wastewater
  Systems Facilities (Original Version). (Update End)" - the link is the PDF
  above.
- Version History: "December 2024: Updates noted throughout. Dec. 14, 2023:
  Added CVE, patch information, and IOC descriptions. Dec. 1, 2023: Initial
  version."
- Authoring agencies of the revised advisory: FBI, CISA, NSA, EPA, INCD, CCCS
  and NCSC-UK. The STIX files and the original PDF name FBI, CISA, NSA, EPA
  and INCD; the set's `publisher` follows the files.

What the files hold:

- JSON: STIX 2.1 bundle `bundle--9405aaae-cf00-4030-a326-70b96ea6bbb5`, ten
  objects: one `location` (US-DC), one `marking-definition` (ISA ACS marking,
  classification U, formal determination
  INFORMATION-DIRECTLY-RELATED-TO-CYBERSECURITY-THREAT and PUBREL, access
  permitted for all entities, nationalities and organisations), one
  `attack-pattern` "Credential Access - Brute Force [T1110]", five
  `indicator` objects (patterns `file:hashes.'SHA-256'`, `'SHA-1'`, `MD5` and
  two `ipv4-addr:value`; names "File Indicator" / "IPv4 Indicator";
  `indicator_types` malicious-activity; `valid_from` 2023-09-13 for four and
  2018-05-14 for one), one `relationship` (identity located-at location) and
  one `report` (`published` 2023-12-02T00:00:00Z) whose description repeats
  the advisory's opening. Every object was created and modified
  2023-12-04T20:38:04.000Z. Two referenced ids are not in the bundle: the
  `identity` in `created_by_ref` and `marking-definition--613f2e26-...`, the
  STIX specification's TLP:WHITE id. There are no `indicates` relationships
  and no threat-actor objects.
- XML: STIX 1.1.1 package `NPG-16271068`, timestamp 2023-12-04T20:40:06,
  "Generated by MPE 0.6.1 on 12/04/2023", Package_Intent "Indicators",
  Produced_Time 2023-12-02T00:00:00Z, handling TLP:WHITE plus the DHS
  terms-of-use disclaimer ("This report is provided "as is" for informational
  purposes only"). Five Indicator elements titled "Malicious File Indicator"
  (Type "File Hash Watchlist") or "Malicious IPv4 Indicator" (Type "IP
  Watchlist"), each with one Sighting whose timestamp equals the JSON
  `valid_from`. One TTP (T1110) and two kill-chain definitions.
- PDF Table 1 "CyberAv3nger IOCs" ("Updated December 14, 2023"), columns
  Indicator / Type / Fidelity / Description. Every Fidelity is "Suspected";
  every Description is "<type> associated with Crucio Ransomware". The PDF
  frames the table with "This advisory provides observed IOCs and TTPs the
  authoring agencies assess are likely associated with this IRGC-affiliated
  APT." Crucio appears in its prose only as a claim: "On October 18, 2023,
  the CyberAv3ngers-linked Soldiers of Solomon claimed responsibility for
  compromising over 50 servers, security cameras, and smart city management
  systems in Israel; however, majority of these claims were proven false. The
  group claimed to use a ransomware named “Crucio” against servers where the
  webcams camera software operated on port 7001." Nothing in the PDF, the
  page or the files ties any value to the Unitronics PLC intrusions.

Counts: 5 indicators - ipv4/suspected 2, md5/suspected 1, sha1/suspected 1,
sha256/suspected 1. `first_seen` is the XML Sighting date (2023-09-13 for
four, 2018-05-14 for one); there is no `last_seen`.

Checks the parser enforces: the JSON, the XML and the PDF's Table 1 hold the
same five values (hashes compared lower-cased: the STIX files print them
upper-case, the PDF mixed); each value's XML Sighting equals its JSON
`valid_from`; every Table 1 Fidelity is a word the profile knows
("Suspected"), otherwise the parse fails.

Decisions:

- Role `suspected` is the publisher's own Fidelity word, parsed from the
  PDF's table, not the STIX files, which carry no fidelity (STIX 2.1 has a
  `confidence` property; the bundle does not use it). The PDF is committed
  beside the STIX files so the parse can be repeated.
- `published` is 2023-12-01, the advisory's first publication, which the page
  says the IOCs are from; the files' own dates (2023-12-02 published,
  2023-12-04 created) are in the set's header and staleness.
- `cves` is omitted: the files name no CVE, and the PDF ties CVE-2023-6448
  to the default passwords, not to these values.
- Actor ICS-TA-0009 only (the files name the CyberAv3ngers persona in the
  report title and description); incident ICS-INC-0005; platform ICS-0006.
- The set is kept although withdrawn: a dated, attributed record of what
  CISA published, then removed as outdated, is still evidence. The
  withdrawal is quoted verbatim in `staleness` and in every value's context.
- Linked from ICS-INC-0005 (`iocs`). The pack schema has no `iocs` field, so
  ICS-PACK-0003 is unchanged. The file's hash was added to the `upstream` map
  in `artifacts/watch/kev-watch.yml`, which is what `advisory_watch.py
  --upstream` re-hashes (the script itself lists nothing).

## AA25-343A - no indicator set

- The page (Last Revised December 18, 2025; Version History "December 09,
  2025: Initial version.") has one file link, the advisory PDF uploaded in
  August 2026. Its text contains no "STIX", "indicator" or "IOC" and no
  "downloadable copy" line.
- The PDF (its table of contents runs to an Appendix B on page 18; 785 lines
  of `pdftotext` output) has no indicator table, no hash, no address and no mention of
  STIX. Its appendices are targeting methodologies and the groups' other
  designators.
- So there is nothing to parse: ICS-IOC-0005 was not written, `Next free`
  stays ICS-IOC-0005, and ICS-INC-0007 and ICS-PACK-0002 are unchanged. The
  2026-11-08 notes recorded the same ("no indicators published"). Revisit if
  CISA adds a file to the page.

## Parser changes (`artifacts/scripts/parse_iocs.py`)

- `parse_stix1_xml`: each value now also carries the `title`, `indicator_type`
  and first `sighting` timestamp of the Indicator element enclosing it (via a
  parent map; the list and its order are unchanged, so the AA26-097A profile
  is unaffected).
- `parse_stix2_json`: each indicator also carries `indicator_types`.
- `parse_pdf_layout_table(path, start, stop)`: new. Reads a `pdftotext
  -layout` table between its caption line and a stop line; cells are runs of
  two or more spaces; a line with fewer cells than the header continues the
  previous row (a cell left of the row's second column is appended to the
  first column, one at or after its last column to the last column; anything
  else fails); blank lines, form feeds, "Page N of M", TLP banners and
  repeated header rows are dropped. Needed because pdftotext wraps long
  hashes into the first column and descriptions into the last, across a page
  break.
- Profile `cisa-aa23-335a` (`--stix2`, `--stix1`, `--pdf-text`), described
  above. Output keeps the bundle's order.
- Tests (`tests/test_scripts.py`, four): wrapped-cell joining and furniture
  dropping; STIX 1.x title/type/sighting; the profile's cross-check, role
  keying, lower-casing and `first_seen`; refusal when the PDF disagrees or
  carries an unknown Fidelity. Fixtures are synthetic (a documentation-range
  address and the SHA-1 of the empty string).

## What the parser could not represent

- The bundle's `location`, `attack-pattern`, `report` and `relationship`
  objects, the XML TTP and kill chains, and the two dangling references
  (identity, TLP:WHITE marking) have no place in the ioc schema; they are
  described in the set's header.
- The PDF's Description column post-dates the STIX files (Dec. 14 versus
  Dec. 4, 2023: "Added CVE, patch information, and IOC descriptions"); the
  STIX files have no description at all. The context says where each phrase
  comes from.
- The committed `.layout.txt` depends on the poppler version; a different
  version may produce different whitespace and a different hash, which is
  why the PDF itself is committed too.

## Also seen (not changed here)

- `advisory_watch.py --upstream --draft` exits 10. ICS-IOC-0004's hash
  matched the live file. ICS-IOC-0001's recorded hash (of a Firecrawl copy,
  as its header says) differs from the live July 2026 JSON, which now hashes
  `079eb0f5eaeb...`; that set's maintainer should re-download, re-parse and
  re-record. The other exit-10 cause is the pre-existing list of 13 CVEs not
  yet searched for exploitation dates.
- `kev-watch.yml`'s CVE-2023-6448 entry says "No network indicator set to
  build"; still true for the Unitronics intrusions, since ICS-IOC-0004 holds
  only the withdrawn Crucio-related values. Its `refs` could name
  ICS-IOC-0004; left for the maintainer.
