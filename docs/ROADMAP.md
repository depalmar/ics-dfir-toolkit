# Roadmap

Ordered by value. The knowledge base comes first because every later layer
(packs, collectors, analyzer, site) reads it.

## Phase 0 - schema and first research round (this release)

- JSON schemas for every record type, shared vocabulary in
  `common.schema.json`, and `validate.py` as the gate.
- Pre-allocated ids (`docs/ID_REGISTRY.md`) for the platforms, protocols,
  data sources, actors, malware families and incidents that the 2015-2026
  public record covers.
- First-round records from Firecrawl reads of primary sources, with research
  notes in `docs/research/2026-11-08/`.

## Round 1 follow-ups (found during research, 2026-11-08)

- ~~**Pending records**~~ - all six platforms written in round 2 (ICS-0002,
  0008, 0009, 0012, 0014, 0015); the validator reports no pending records.
  Still thin: ICS-0002 (no on-controller log documented), ICS-0012 (AVEVA PI
  only), ICS-0008 (only the first 90 pages of OMRON's troubleshooting manual
  read).
- **Detections, round 2 follow-ups:** a Sigma rule for engineering software
  started by an unusual parent (needs vendor-documented process names);
  removable-media writes, gateway web logins, Windows 4625/4720 (formats not
  yet read); `check` detections in packs are manual until the triage engine
  exists; the break-glass rule ships with placeholder account names.
- ~~**New intel to record:** CISA AA26-231A~~ - recorded in round 2 as
  ICS-INC-0013 (no actor, malware or indicator named by the advisory).
- **SLMP authentication:** Mitsubishi's SLMP manual lists a "Remote Password"
  (Lock/Unlock) section that may contradict ICS-PROTO-0020's
  `authentication: none`; read it and correct the record. Still open after
  round 7 (2026-12-03): the section (Unlock 1630 / Lock 1631 in search
  snippets) exists only inside long Mitsubishi PDFs - the SLMP Reference
  Manual SH-080956ENG (242 pages), the FX5 User's Manual (SLMP) JY997D56001
  and the MC Protocol Reference Manual SH-080008 - whose relevant pages lie
  past the 40-page read cap; no Mitsubishi HTML page states it, and the
  Mitsubishi download hosts are not reachable from the research sandbox.
  Needs a reader with the PDF in hand (or a lifted page cap) to quote the
  section; the record keeps `none` with `unverified: true` until then.
- ~~**AA23-335A indicators**~~ - parsed 2026-12-03 as ICS-IOC-0004 from CISA's
  own STIX files and the original-version PDF (role `suspected`, the PDF's
  Fidelity); CISA's withdrawal of them as outdated is quoted in the set.
- **CISA STIX attribution objects:** AA26-097A's STIX links addresses to
  "HYDROKITTEN" and "CYBER AVENG3RS" while the advisory prose names no group
  (noted on ICS-TA-0019 and ICS-IOC-0001). Revisit if CISA's text changes.
- **Primary documents not yet read:** Dragos 2026 Year in Review (PDF), the full
  Mandiant APT44 report PDF (60+ pp; only its landing page was read, round 7),
  the NRC-hosted TriStation 1131 manual (public; timed out), and SANS Five ICS
  Critical Controls (PDF behind a login form; landing page returned HTTP 500 on
  retry). Read directly in round 7 (2026-12-03,
  `docs/research/2026-12-03/primary-documents.md`): CERT Polska's full Poland 2025
  report, the Dragos CRASHOVERRIDE and TRISIS whitepapers, the E-ISAC/SANS Ukraine
  analysis, the Mandiant APT44 landing page, and DOE CESER's Cybersecurity
  Baselines for Electric Distribution Systems and DER.
- **Behind vendor logins:** Rockwell Knowledgebase (security best practices,
  5590 syslog setup), Siemens support entries, Sierra Wireless bulletins.
  Records resting on CISA republications say so.
- **Open attribution questions:** stage labels for SYLVANITE, AZURITE and
  PYROXENE appear only in trade press; whether OpenPLC ScadaBR and Siemens
  Software Center (KEV 2025) should become watched platforms; who observed
  CVE-2018-4063 (Sierra Wireless) exploitation (searched again 2026-12-03:
  CISA's catalog alert names no observer and no primary report was found; the
  ledger decision is `no-indicators`).
- **Protocol operations tables** (which function codes write, download, stop
  or restart) were deferred in round 1; protocol records carry identity only.

## Phase 1 - make the knowledge base trustworthy

1. **Second-read every `read: summariser` quote** against the rendered page and
   log corrections in `docs/VERIFICATION.md`. A record loses `unverified` only
   after a direct read.
2. ~~**`check_quotes.py`**~~ - done in round 3, with a monthly `quote-check`
   workflow.
3. **KEV triage.** `advisory_watch.py` and the weekly `advisory-watch` workflow
   landed in round 3. The last `deferred` ledger entry (CVE-2018-4063) became
   a decision in round 7 (2026-12-03), and the 13 CVEs the watch listed as not
   searched for exploitation dates now have `exploitation.yml` records (three
   with dated or undated primary reports, ten searched with none). Still to do:
   extend the watch to CISA ICS advisories (ICSA), not only KEV.
4. ~~**`MAPPINGS.md`**~~ - generated in round 3 with an ATT&CK gap list.
   Round 4 closed 24 of its 40 gaps (5 hunts, 2 packs, 11 Sigma rules, one
   Suricata file); the 16 left open are explained in
   `docs/research/2026-11-08/detections-round3.md` - mostly techniques visible
   only in protocol reads (deferred), Stuxnet (no primary source read yet), and
   adversary-side reconnaissance an owner's data never shows.

## Round 5 (2026-11-08)

- **Quote check, run 2** (issue #7): 317 of 764 quotes verified word for
  word from GitHub's runners. The 37 flagged as no longer on the page were
  settled in round 5 (8 were bot-wall shells, now in `RENDERED_HOSTS`; of the
  29 re-read against rendered pages, 13 were verbatim, 11 corrected, 5 made
  `unverified`). The 410 on hosts GitHub's runners cannot fetch (cisa.gov,
  Rockwell, media.defense.gov, cyber.gov.au, Siemens, OMRON and others) or
  that render in a browser (TIA Portal, AVEVA docs) were verified in round 6
  against saved page copies - 430 quotes once re-collected: 424 as written,
  6 corrected, none gone - with `check_quotes.py --saved DIR` (see
  `docs/VERIFICATION.md`, round 6). Left `unverified` then: the Dragos Year in
  Review sentence (ICS-MAL-0015) and four Hitachi Energy quotes whose document
  the publisher withdrew (ICS-0014). Round 7 (2026-12-03) found the Dragos
  sentence verbatim on the live page's timeline (verified) and located the
  Hitachi guideline's current revision (Rev. W, 138 pages): one quote verified
  within the 40-page read cap, three in Section 6 (pages 97-102) still
  `unverified`. The monthly workflow still cannot reach those
  hosts; the repeatable path is a saved-copy directory kept outside the
  repository (third-party pages are never committed).
- **ATT&CK v20 renumbering** (decision pending): T0812 → T1694.001, T0855 →
  T1692.001, T0857 → T1693.001; T0807 and T0853 deprecated. Records keep the
  old ids (they still resolve); migrating needs `mappings.py` to learn the
  cross-domain ids before the ICS/Enterprise split stays correct.

## Round 4 (2026-11-08)

- ~~Static site~~ - `build_site.py` and the Pages workflow. Next: technique
  names in the coverage view, cross-library search, "last changed" dates.
- ~~Logic comparison~~ - `icstriage logic-diff`, the first triage-engine
  component (L5X, PLCopen TC6 XML; Siemens SimaticML added in round 5 from
  the Openness system manual; Rockwell L5K added in round 6 from 1756-RM014's
  L5K chapters, read in full). Still open: a `logic_compare` runner the
  analyzer can call per pack detection. Cross-format comparison (L5K against
  L5X) is refused by design; export both sides the same way.
- **Detection gaps 16 → 3** in round 5 (Stuxnet from Symantec's dossier,
  Havex OPC enumeration, removable media, inbound scanning); the three left
  are adversary-side capability development (T1587.004, T1588.007,
  T1596.005) that an owner's data never shows.
- **Hygiene from the consistency audit:** CVEs named only in prose
  (ICS-0014, ICS-PROTO-0012, ICS-MAL-0001, ICS-HUNT-0013/0017) should move
  to structured `cves` fields so the advisory watch sees them; decide whether
  host-role platforms (ICS-0010/0011/0012) belong in the `platforms` lists of
  the protocol records they cite.
- ~~Windows data source: add System 7045 (service installation) once read from
  Microsoft documentation.~~ - added in round 7 (2026-12-03) from Microsoft
  Learn, with the Security 4697 counterpart and its audit subcategory.
4. **Indicator sets.** Parse CISA's STIX bundles and vendor GitHub IOC files
   into `artifacts/intel/iocs/` in code, keeping each publisher's role per
   value. Done: AA26-097A (ICS-IOC-0001), AA23-335A (ICS-IOC-0004), ESET
   DynoWiper and Industroyer (ICS-IOC-0002/0003). AA25-343A publishes no
   indicators (page and PDF checked 2026-12-03); revisit if CISA adds a file.

## Phase 2 - detections

- Numbered rule directories and the first packs, from the protocol
  `operations` tables and data-source `events`:
  - Suricata over passive capture: program download / upload, CPU stop and
    mode changes, firmware update and restart function codes per protocol;
    engineering-protocol sessions from hosts that are not engineering
    workstations; OT protocols crossing the IT/OT boundary.
  - Sigma over Windows EWS/HMI logs: engineering software launched by an
    unexpected parent, project files written or copied off the host,
    remote-access tools on HMIs.
  - YARA: publishers' rules for TRITON, INCONTROLLER, COSMICENERGY,
    Industroyer2, IOCONTROL and the 2025 wipers, vendored only after licence
    review.
- Hunts (`ICS-HUNT-`): new engineering-protocol talkers, writes outside
  maintenance windows, internet-facing PLC sessions from hosting providers
  (AA26-097A), HMI logins from unexpected geographies (AA25-343A), historian
  gaps that coincide with remote sessions.
- `MAPPINGS.md` generated from the records: ATT&CK for ICS coverage per
  platform, data source and pack.

## Phase 3 - collection, safely

- Declarative collection profiles per platform, in order of volatility, with
  each step's `impact` enforced: `passive` and `read-only` steps run by
  default; `online-vendor-tool` steps print instructions for an engineer to
  perform in the vendor's own software rather than automating them;
  `process-risk` steps are never automated.
- Windows EWS/HMI triage target list (vendor software logs, project files,
  recent-project lists, remote-access tool artifacts).
- Logic comparison: ingest an exported project or upload and diff it against a
  known-good copy (`logic_compare` detections). Start with formats that export
  to text (Rockwell L5X, Siemens TIA Openness/SIMATIC AX exports, PLCopen XML).

## Phase 4 - presentation

- Static site generator (port the edge-dfir-toolkit approach: one
  self-contained page, client-side libraries, never committed).
- Audience variants for briefings: executive (consequence and investment),
  SOC (what to alert on), plant engineering (what to preserve and not touch).
