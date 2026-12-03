# Research round 7, "trust" half - research notes

Date: 2026-12-03. Stream: settle the claims round 6 left `unverified` because
their pages had changed, close the last `deferred` KEV ledger entry, work the
weekly advisory-watch report (issue #4, catalog 2026.11.30), add the Windows
service-installation event, and try again to read Mitsubishi's SLMP Remote
Password section.

Records changed from these notes:

- `artifacts/intel/malware/ICS-MAL-0015-pathwiper.yml` (Dragos sentence verified; `unverified` removed)
- `artifacts/catalog/ICS-0014-substation-rtu-protection-ied.yml` (Hitachi Energy Rev. W located; one of four quotes verified)
- `artifacts/protocols/ICS-PROTO-0020-slmp.yml` (still open; what was tried recorded)
- `artifacts/visibility/ICS-DS-0006-windows-ews-hmi-logs.yml` (System 7045 with Security 4697)
- `artifacts/watch/kev-watch.yml` (CVE-2018-4063 decided; header re-check note)
- `artifacts/intel/exploitation.yml` (13 new records, one rewritten)
- `docs/VERIFICATION.md` (round 7 table), `docs/ROADMAP.md` (bullets resolved or left open)

Fetch methods: `urllib` with a browser User-Agent for www.cisa.gov (the
sandbox refuses curl there); the Microsoft Learn documentation tools for
learn.microsoft.com (curl is refused); Firecrawl for the Dragos landing page
(rendered), the Hitachi Energy publisher (a JavaScript app that serves curl a
1.6 KB shell), fortiguard.com and source.sierrawireless.com. Every PDF was
fetched with the pdf parser capped at 40 pages. Firecrawl spent 56 credits:
2 per search (six searches, 12), 1 per HTML page (four pages, 4; one of
them the Sierra Wireless PDF link, which resolved to a sign-in page), and 40
for pages 1-40 of the 138-page Hitachi guideline. "Direct" below means the
quote was copied from the rendered page or the parsed PDF text. Every page
text relied on is saved as `<sha1(url)>.txt` in the saved-copies directory
outside the repository (92 copies after this round), so `check_quotes.py
--saved` can re-check the quotes without fetching.

## Dragos Year in Review sentence (ICS-MAL-0015)

| Source | URL | Read | Notes |
| --- | --- | --- | --- |
| Dragos - 2026 OT Cybersecurity Year in Review landing page | https://www.dragos.com/ot-cybersecurity-year-in-review | direct (Firecrawl, rendered, cache bypassed) | "NEW - Year In Review Timeline" with 22 dated entries; the PathWiper entry is under March 2025. |
| Same page, plain HTML | as above | curl (171 KB) | Contains none of the timeline text: the page draws it with script. The ELECTRUM threat page and the YIR press release do not mention PathWiper either; Dragos's site search returns no results to a plain fetch. |

Quote the record rests on (verbatim on the rendered page):

- "PathWiper linked to ELECTRUM appeared in the wild." - followed on the page
  by "It overwrites MBR and NTFS metadata across all mounted volumes for
  irreversible data loss."

Decisions: the url and quote stay; `accessed` moves to 2026-12-03; the title
names the timeline entry; `unverified` is removed and `confidence: medium`
kept (the Dragos-to-ELECTRUM link is one reporter's statement). The round-6
"no longer carries it" finding is explained by the script-drawn timeline, not
by a page rewrite; the summary says so. A plain fetch (the monthly
`quote-check` workflow) will keep reporting this quote as not on the page, so
www.dragos.com is a candidate for `RENDERED_HOSTS` in `check_quotes.py` (not
changed in this round: the script is outside this stream's files). The Year in
Review report PDF itself stays behind a download form and was not read.

## Hitachi Energy 670 series 2.2 cybersecurity deployment guideline (ICS-0014)

| Source | URL | Read | Notes |
| --- | --- | --- | --- |
| Firecrawl web search for "1MRK511399" | - | search | The publisher's current link for the document carries DocumentRevisionId=W; the Rev. Y link the record cited is the one the publisher answers with "does not exist anymore". Other hits are 670-series manuals that list 1MRK511399-UEN in their documentation sets, and a Scribd copy of Rev. S (128 pages; not used). |
| 670 series Version 2.2 IEC Cybersecurity deployment guideline, 1MRK511399-UEN Rev. W | https://publisher.hitachienergy.com/download?DocumentID=1MRK511399-UEN&LanguageCode=en&DocumentPartId=&Action=download&DocumentRevisionId=W&parentURL=68747470733a2f2f7075626c69736865722e68697461636869656e657267792e636f6d2f646f63756d656e74733f6369643d39414146343032303838 | direct (Firecrawl pdf parser, pages 1-40 of 138) | Table of contents, Sections 1-4 and the start of Section 5. The publisher's page shell (curl) is 1.6 KB of HTML; the app's bundle shows the download is served through an API the page calls, which this round did not call. |

What the 40 pages settle:

- Section 3.3 "FTP access with TLS, FTPACCS" carries, verbatim: "It is only
  possible to access disturbance records from the IED if FTP without TLS
  encryption is used." The disturbance-records artifact's Hitachi source now
  cites Rev. W and the artifact returns to `high` (its Siemens and RTU500
  quotes were already verified).
- The other three quotes (security-event contents and Syslog; "IED can store
  up to 10240 security events"; events not resent after a server outage)
  belong to Section 6 "User activity logging" - 6.6 "About Security events"
  and 6.7 "Event types" at pages 99-102 - which the cap did not reach. The
  security-events feature and artifact keep their Rev. Y source and stay
  `unverified` at medium. Reading pages 97-102 needs either the PDF in hand or
  a lifted cap (a 102-page Firecrawl read would cost 102 credits).
- Rev. W's revision history shows Rev. T (2021-11, IED 2.2.5.2) "Added two new
  security events. Updated ACTIVLOG settings.", so the event list read from
  Rev. Y may differ from what Section 6 of Rev. W prints; the notes say so.
- Rev. W's port table shows FTP (TCP 21) OFF by default on every access point
  and FTPS ON, and section 4.1 says the Administrator user "has to be used when
  reading out disturbances with third party FTP-client" - consistent with the
  record's collection safety note, not added as new claims.

## SLMP Remote Password (ICS-PROTO-0020)

| Source | URL | Read | Notes |
| --- | --- | --- | --- |
| Firecrawl web searches (two) for the SLMP remote password | - | search snippets only | Hits are all PDFs: SLMP Reference Manual SH-080956ENG ("Remote Password Lock 1631 ... Specifies the remote password to disable the communication with other devices" in the snippet), MELSEC iQ-F FX5 User's Manual (SLMP) JY997D56001 ("Remote Password Unlock or Lock"), MELSEC Communication Protocol Reference Manual SH-080008 ("Unlock (command: 1630)"), MELSEC-L and iQ-R module manuals (error code C201H "The remote password is incorrect"), MX Component for iOS ("When a remote password has been set, unlock the password (open method) before communication"). No Mitsubishi HTML page. A SoftWSP guide (third party) calls 1630/1631 "The only credential exchange SLMP carries". |
| www.mitsubishielectric.com, dl.mitsubishielectric.com | - | not reachable | The sandbox proxy refuses both hosts, so the PDFs could not be downloaded and read with pdftotext; through Firecrawl the relevant pages lie past the 40-page cap in every document (the SLMP manual's section 5.7 is deep in a 242-page PDF). |

Decision: no primary text was read, so `authentication.native` stays `none`
with `unverified: true` and `confidence: low`; the detail and notes record the
attempt, and the ROADMAP bullet stays open with what a future reader needs
(the PDF in hand, or a lifted cap). The snippets suggest the answer will be
"an optional remote password that gates the connection (Unlock 1630 / Lock
1631), checked in clear text", but that is a lead, not a reading, and is not
written into the record.

## Windows System 7045 (ICS-DS-0006)

| Source | URL | Read | Notes |
| --- | --- | --- | --- |
| Troubleshoot unexpected reboots using system event logs (Microsoft Learn) | https://learn.microsoft.com/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs | direct (microsoft_docs_fetch) | Already cited by the record for 1074/41/6008. Its causes-of-reboot table prints 7045 (Service Control Manager, "A service was installed in the system." with Service Name, Service File Name, Service Type, Service Start Type, Service Account) and an example event. |
| Audit Security System Extension (Microsoft Learn) | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-system-extension | direct (microsoft_docs_fetch) | The Security-log counterpart: "A service is installed. An audit log is generated when a service is registered with the Service Control Manager..." and "The main reason why we recommend Success auditing for this subcategory is “4697(S): A service was installed in the system.”" |

Quotes written into the record: the table's introductory sentence ("Event IDs
19, 41, 1001, 1074, and 7045 might indicate reboot causes. ..."), the first
two lines of the example ("A service was installed in the system. Service
Name: Intel(R) Dynamic Application Loader Host Interface Service"), and the
two Audit Security System Extension sentences above. The event entry maps to
T1543.003 (already seen by ICS-PACK-0007's Stuxnet driver-service rule, which
keys on Sysmon registry events rather than 7045). The 4697 event page itself
was not read; a Microsoft search result for the Azure Local "disconnected
operations" page labels 7045 "service start failure", which contradicts the
troubleshooting page and was not used.

## KEV ledger and advisory watch

| Source | URL | Read | Notes |
| --- | --- | --- | --- |
| KEV catalog 2026.11.30 (1,810 entries), cisagov/kev-data copy | https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json | direct (urllib) | Saved as the offline input to `advisory_watch.py`. CISA's own feed at /sites/default/feeds/ now returns the CISA 404 page; the catalog page links /sites/default/files/feeds/known_exploited_vulnerabilities.json. |
| CISA ICSA-19-122-03, Sierra Wireless AirLink ALEOS (Update B) | https://www.cisa.gov/news-events/ics-advisories/icsa-19-122-03 | direct (urllib) | "Exploitable remotely/low skill level to exploit/public exploits are available"; CVE-2018-4061, -4063, -4065, -4069 and others; Snort rules 48600, 48635, 48614-48621, 48747; no exploitation report. |
| Sierra Wireless Technical Bulletin SWI-PSA-2019-003 | https://source.sierrawireless.com/resources/airlink/software_reference_docs/technical-bulletin/sierra-wireless-technical-bulletin---swi-psa-2019-003 | direct (Firecrawl) | Affected products and fixed ALEOS versions (4.4.8 or earlier; prior to 4.9.4; prior to 4.12). The bulletin PDF link resolves to "Sign in required". |
| CISA Adds One Known Exploited Vulnerability to Catalog (December 12, 2025) | https://www.cisa.gov/news-events/alerts/2025/12/12/cisa-adds-one-known-exploited-vulnerability-catalog | direct (urllib) | "based on evidence of active exploitation"; names no observer. |
| Web search for who observed CVE-2018-4063 exploitation | - | search | Only aggregators, CVE/NVD mirrors and press (The Hacker News; Field Effect, whose excerpt cites the KEV addition as its evidence). |
| CISA ICS-ALERT-14-281-01E | https://www.cisa.gov/news-events/ics-alerts/ics-alert-14-281-01e | direct (urllib; same text as the 2026-11-08 copy) | "exploiting a vulnerability in GE’s Cimplicity HMI product since at least January 2012" (CVE-2014-0751); "ICS-CERT has not observed the use of this vulnerability [CVE-2014-4114] to target control system environments". |
| Microsoft Security Bulletin MS14-060 | https://learn.microsoft.com/en-us/security-updates/securitybulletins/2014/ms14-060 | direct (microsoft_docs_fetch) | "had Microsoft received any reports that this vulnerability was being exploited? Yes. We are aware of limited, targeted attacks involving Microsoft PowerPoint 2007 files." No date. |
| Fortinet PSIRT FG-IR-22-398 | https://www.fortiguard.com/psirt/FG-IR-22-398 | direct (Firecrawl) | "Fortinet is aware of an instance where this vulnerability was exploited in the wild"; timeline "2022-12-12: Initial publication". Indicators on the page are not copied into the repository. |
| CISA AA24-038A | https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a | direct (urllib) | "likely obtained initial access by exploiting CVE-2022-42475"; no date. |
| CISA AA22-103A | https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-103a | direct (urllib) | ASRock driver exploit (CVE-2020-15368) described as a tool capability; no observed use, no date. |
| CISA ICSA-23-026-04, ICSA-22-090-07, ICSA-23-193-01, ICSA-23-299-06, ICSA-24-030-06, ICSA-24-046-16 | https://www.cisa.gov/news-events/ics-advisories/... | direct (urllib) | Sierra Wireless 2022 CVEs and the five Rockwell CVEs: each says no known public exploits or exploitation reported to CISA, except ICSA-23-299-06, which makes no statement either way. The three FactoryTalk advisory ids came from the saved copy of Rockwell SD1672. |

Issue #4 (updated 2026-12-01) listed no new untriaged KEV entry, one deferred
entry (CVE-2018-4063), 13 CVEs without exploitation records, and one changed
upstream indicator file (ICS-IOC-0001, AA26-097A STIX: was `46561b155501`,
now `079eb0f5eaeb...`). The indicator file was not re-parsed in this stream
(the iocs directory belongs to another stream) and is left for its owner.

Decisions:

- CVE-2018-4063: `no-indicators`, dated 2026-12-03. The KEV record, ICSA,
  vendor page and CISA alert publish no indicators and no exploitation date;
  the only detection content is the ICSA's Snort rule numbers (pointed to, not
  vendored). Who observed the exploitation stays an open ROADMAP question.
- Dated exploitation report: CVE-2014-0751 only ("since at least January
  2012", `earliest: 2012-01`). CVE-2014-4114 (Microsoft) and CVE-2022-42475
  (Fortinet, CISA) have primary reports that give no date, so the records
  carry the quotes with `stated_on` and no `earliest`. The other ten records
  have `reports: []` and list what was read; a CVE the repository names only
  in a hardening control's `blunts` still gets a record because the watch
  lists every structured mention.
- Not in KEV as of 2026.11.30: CVE-2014-0751, CVE-2018-4061, CVE-2018-4069,
  CVE-2020-15368, CVE-2022-1159, CVE-2022-46649, CVE-2022-46650,
  CVE-2023-3595, CVE-2023-46290, CVE-2024-21915, CVE-2024-21917 - stated in
  each record rather than inferred from the issue.
- The rockwell-logix hardening record attributes an APT exploit-capability
  statement for CVE-2023-3595 to Rockwell; the CISA page does not carry it,
  and Rockwell's own advisory was not read here. Noted for that record's owner.
- The saved copy of Rockwell SD1672 does not print the FactoryTalk CVE ids
  the rockwell-logix record says it lists (it links the ICSA pages by product
  name). Noted for that record's owner; not changed here.

## Open after this round

- ICS-0014: Section 6 of 1MRK511399-UEN Rev. W (pages 97-102) for the three
  security-event quotes.
- ICS-PROTO-0020: the SLMP Remote Password section, from a Mitsubishi document
  read directly.
- Who observed CVE-2018-4063 exploitation.
- ICS-IOC-0001 upstream file changed (issue #4); re-parse belongs to the
  indicator stream.
- `check_quotes.py`: www.dragos.com renders its timeline with script, so the
  monthly live check cannot see the ICS-MAL-0015 quote; the saved copy can.
