# ICS-IOC-0001 refresh - the AA26-097A STIX files re-downloaded from cisa.gov

Date: 2026-12-03. Trigger: the weekly advisory watch (issue #4, run of
2026-12-01) reported that the file behind ICS-IOC-0001,
`https://www.cisa.gov/sites/default/files/2026-07/AA26-097A.stix_.json`, no
longer hashed to the value in `artifacts/watch/kev-watch.yml` (recorded
`46561b155501...`, live `079eb0f5eaeb...`).

Outcome in one line: CISA has not changed the file. The recorded digest was of
Firecrawl's copy, whose line endings had been rewritten; the publisher's own
bytes parse to the same 21 indicators, with no role, date or context
different. The set now carries the publisher's files and their digests beside
it, as ICS-IOC-0004 does.

Indicator values appear only in the set and in the publisher's files beside
it, never in this note.

## Method

- Every fetch was Python `urllib` run as `python3 -I` with a browser
  User-Agent, from a script kept in a scratchpad directory separate from the
  downloads; each download went into its own new, empty directory and was read
  only by `python3 -I` (the parser, a digest check, an object count). curl was
  not used (cisa.gov refuses it); Firecrawl was not used for this task.
- HTTP 200 for all five fetches. The response's `Last-Modified` header was
  recorded for each file (the HTML page carries none).
- The parse was then repeated from the committed copies:

  ```bash
  D=artifacts/intel/iocs/ICS-IOC-0001-cisa-aa26-097a
  python3 -I artifacts/scripts/parse_iocs.py cisa-aa26-097a \
      --stix2 "$D/2026-07-AA26-097A.stix_.json" --stix1 "$D/2026-07-AA26-097A.stix_.xml" \
      --page  "$D/aa26-097a.html" \
      --prior-stix2 "$D/2026-04-AA26-097A.stix_.json" --prior-stix1 "$D/2026-04-AA26-097A.stix_.xml"
  ```

  and its `indicators:` list compared field by field with the committed set
  (a small script keyed on `(type, value)`).

## Sources

| File | URL | Fetched (urllib) / Last-Modified | Bytes | sha256 (today) | 2026-11-08 digest |
| --- | --- | --- | --- | --- | --- |
| July 22, 2026 STIX 2.1 JSON (`file_url`) | https://www.cisa.gov/sites/default/files/2026-07/AA26-097A.stix_.json | 2026-12-03; Wed, 22 Jul 2026 17:29:59 GMT | 30600 (CISA: 30 KB) | 079eb0f5eaeb15988f3bedf4c7f57b5f8bacfcef046cd9756b4df13ad3fc7c7b | 46561b15550182c692c55c48565fd6758e9664665ecc6e0f402df713eb46dd6a (29829 bytes) - differs |
| July 22, 2026 STIX 1.x XML | https://www.cisa.gov/sites/default/files/2026-07/AA26-097A.stix_.xml | 2026-12-03; Wed, 22 Jul 2026 17:29:59 GMT | 29583 (CISA: 29 KB) | 3ed5b41f1db41d77f91bb569528725089a514fd1606dd7325aed6da1704e435c | same |
| April 7, 2026 STIX 2.1 JSON | https://www.cisa.gov/sites/default/files/2026-04/AA26-097A.stix_.json | 2026-12-03; Tue, 07 Apr 2026 16:42:35 GMT | 12154 (CISA: 11.87 KB) | 3f23f8c8b917abad5050c4991714434c53cf304842abdf8ffa87de5d4c2a63a8 | same |
| April 7, 2026 STIX 1.x XML | https://www.cisa.gov/sites/default/files/2026-04/AA26-097A.stix_.xml | 2026-12-03; Tue, 07 Apr 2026 16:43:45 GMT | 36834 (CISA: 35.97 KB) | fde78a68516c1ccbef84744f9718870be6c49906dc01f15e016c5cf6512f0f55 | same |
| Advisory page (Last Revised July 22, 2026) | https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a | 2026-12-03; no Last-Modified header | 110951 | 9a00dcf5fff2fd4965de5e38e26868dcf3befb778b7b3eb60604db8cdb85c133 | 2026-11-08 copy was Firecrawl's rendered HTML (172763 bytes, `0170882a...`); not comparable byte for byte |

The five copies are committed in `artifacts/intel/iocs/ICS-IOC-0001-cisa-aa26-097a/`.
CISA serves both bundles under one file name, so each copy is named with the
path segment of its URL (`2026-07-`, `2026-04-`). The page is committed as
`aa26-097a.html` because `first_seen`/`last_seen` come only from its Tables 1
and 2; the STIX files carry no association months.

## What changed in the file: line endings only (measured)

- The live JSON is 771 lines, every one ending `\r\n` (2463 tabs, no
  non-ASCII byte). 30600 - 29829 = 771.
- Replacing every `\r\n` in the live bytes with `\n` gives 29829 bytes whose
  sha256 is exactly `46561b1555...`, the digest recorded on 2026-11-08. So the
  2026-11-08 copy was the same file with its carriage returns removed, which
  is what Firecrawl's `rawHtml` did to it (the 2026-11-08 header already
  warned "Firecrawl can re-serialise a body").
- The other three files matched their 2026-11-08 digests byte for byte. The
  July XML has LF line endings and the April JSON none, so there was nothing
  for Firecrawl to rewrite; the April XML mixes CRLF (208) and LF (359) and
  still matched, so Firecrawl did not touch XML line endings.
- `Last-Modified` for both July files is Wed, 22 Jul 2026 17:29:59 GMT, the
  day of the advisory's update: CISA has not re-uploaded the JSON since.

## Delta in the set: none

Parser output on the committed copies versus the committed set:

- Added: 0. Removed: 0. Changed (any of type, role, first_seen, last_seen,
  context): 0. 21 of 21 records identical.
- Counts: `ipv4/unknown=21` (every role `unknown`, as the advisory gives none).
- The parser's own cross-checks passed: "21 values agree across July JSON,
  July XML and 2 page tables; April bundle 8 values, all in July".

So the `upstream` entry in `kev-watch.yml` now records the publisher's digest
(`079eb0f5eaeb...`) and the set's header keeps both digests with their dates
and the reason they differ. `accessed` is 2026-12-03; `published` stays
2026-07-22.

## The advisory page today

- "Last Revised July 22, 2026"; Version History "April 7, 2026: Initial
  version. July 22, 2026: Update includes new guidance on detecting malicious
  activity, expanded scope of observed targeting, and best practices for
  secure PLCs deployment." Unchanged since the record was built.
- File links: "For a downloadable copy of July 22, 2026 IOCs, see: AA26-097A
  STIX XML (July 2026) (29 KB) AA26-097A STIX JSON (July 2026) (30 KB)" and
  "For a downloadable copy of historical April 7, 2026 IOCs, see: AA26-097A
  STIX XML (36 KB) AA26-097A STIX JSON (12 KB)" (a second listing on the page
  prints 35.97 KB and 11.87 KB).
- Seven `<table>` elements; the parser selects the two whose header row
  contains "Beginning of Actor Association" (Table 1, "New, July 22, 2026",
  13 rows; Table 2, 8 rows).

## What the July bundle holds that the set does not represent

Counted from the publisher's bytes on 2026-12-03 (the 2026-11-08 header
described only the `indicates` links):

- 21 `indicator`, 11 `relationship` (10 `indicates` indicator -> threat-actor:
  eight to "HYDROKITTEN", two of those also to "CYBER AVENG3RS"; 1
  `located-at` from an identity that is not in the bundle to the location).
- 6 `threat-actor`: "Islamic Revolutionary Guard Corps", "HYDROKITTEN", "CYBER
  AVENG3RS", "BAUXITE", "APT Iran", "Iranian-affiliated APT". Four of them are
  tied to nothing by any relationship. As before, no attribution is computed
  from these objects; ICS-IOC-0001 lists ICS-TA-0019 only.
- 5 `attack-pattern` (T1041, T0885, T0883, T1565, T1219), 2 `malware`
  ("Secure Shell (SSH)", "Dropbear"), 1 `report` (created 2026-07-21, title
  the advisory's), 1 `marking-definition`, 1 `location` (District of
  Columbia).
- Every indicator object has `valid_from` (2025-11-13 to 2026-07-20) and no
  `name` or `indicator_types`; the set's dates come from the page tables, not
  from `valid_from`, as on 2026-11-08.

## Files changed

- `artifacts/intel/iocs/ICS-IOC-0001-cisa-aa26-097a-plc-exploitation.yml`:
  header (publisher files, digests with history, the unrepresented objects)
  and `accessed`. The 21 indicators are untouched.
- `artifacts/intel/iocs/ICS-IOC-0001-cisa-aa26-097a/`: new, the five files
  above.
- `artifacts/watch/kev-watch.yml`: `upstream.ICS-IOC-0001`.
- `docs/VERIFICATION.md`: "Round 7 - 2026-12-03 (follow-ups)".
- `artifacts/scripts/parse_iocs.py`: unchanged; the live bundle parsed with
  the existing `cisa-aa26-097a` profile.

## Checks

- `python3 artifacts/scripts/validate.py`: OK, 0 warnings (intel/iocs=4).
- `python3 -m pytest -q tests/test_scripts.py`: 19 passed. No script changed,
  so there was nothing to `py_compile`.
- `python3 artifacts/scripts/advisory_watch.py --upstream --draft`: exit 0;
  "Indicator files changed upstream (0)" - ICS-IOC-0001's recorded digest now
  matches the live file. The same run listed no new KEV entry, nothing
  deferred and no CVE without an exploitation record.
- `check_quotes.py` does not apply to the set: it carries no `sources[].quote`.
