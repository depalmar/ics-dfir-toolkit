# Primary documents - round 7 - research notes

Date: 2026-12-03. Stream: read, directly, the primary documents the knowledge
base had been citing second-hand (or not at all), and bring their own words into
the records that rest on them.

Each PDF was fetched with Firecrawl (`firecrawl_scrape`, markdown, `parsers:
["pdf"]`, `pdfOptions.maxPages: 40`) unless a free route (curl + pdftotext,
curl to text) was available; the two Dragos PDFs were reached via a hub.dragos.com
link found on a live Dragos blog post (the old `/wp-content/uploads/` URLs now
404). Every page text relied on is saved under
`scratchpad/saved-pages/<sha1(url)>.txt` with a url + fetch-time header. "Direct"
means the quote was copied from the rendered/parsed page.

## Firecrawl budget

| Fetch | Pages | Credits |
| --- | --- | --- |
| 5 discovery searches (web) | - | 10 |
| CERT Polska Energy Sector Incident Report 2025 (PDF) | 40 of 46 | 40 |
| E-ISAC/SANS Ukraine 2016 analysis (nsarchive PDF) | 30 of 30 | 30 |
| Dragos CRASHOVERRIDE whitepaper (PDF) | 35 of 35 | 35 |
| Dragos TRISIS whitepaper (PDF) | 19 of 19 | 19 |
| DOE CESER / NARUC Cybersecurity Baselines (PDF) | 12 of 12 | 12 |
| nsarchive document landing page (to find the PDF link) | - | 1 |
| SANS Five Controls landing page (3 tries) | - | 3 |
| **Total** | | **~150** |

Mandiant APT44 landing page was fetched free with curl (HTML to text). The Dragos
and CERT Polska PDFs were tried first with curl against www.dragos.com /
cert.pl: www.dragos.com served the whitepapers only via the hub.dragos.com CDN
(curl to that host returned 000 from the sandbox, so Firecrawl was used); cert.pl
is not reachable from the sandbox at all (curl and urllib both 403 at the proxy),
so Firecrawl with the 40-page cap was the only route, as the task stated.

## 1. CERT Polska - Energy Sector Incident Report 2025 (PDF)

- URL: https://cert.pl/uploads/docs/CERT_Polska_Energy_Sector_Incident_Report_2025.pdf
- Read: direct (Firecrawl PDF parse, 40 of 46 pages; the last 6 pages are the
  MITRE ATT&CK Enterprise/ICS appendix tables, not needed for the prose claims).
- Records touched: ICS-INC-0008, ICS-MAL-0013, ICS-MAL-0014, ICS-TA-0001.

What the full PDF adds over the HTML post that was already quoted:

- **Initial access is a FortiGate, not a generic "edge device".** "In each
  affected facility, a FortiGate device was present, serving as both a VPN
  concentrator and a firewall. In every case, the VPN interface was exposed to
  the Internet and allowed authentication to accounts defined in the
  configuration without multi-factor authentication." Added to ICS-INC-0008
  initial-access chain step and as a source.
- **RTU560 firmware corruption mechanism.** The attacker logged into the Hitachi
  RTU560 web interface with the default "Default" account and uploaded corrupted
  ELF firmware; "As a result, the processor executed an invalid instruction,
  which caused a fault and led to a device reboot loop." Added as a source and to
  the inhibit-response-function step. (The firmware identified itself as 13.5.3.0,
  a version not deployed at any site, so the attacker brought it from outside -
  context, not quoted.)
- **CHP: long-term infiltration.** "The destructive attack was preceded by a
  long-term infiltration of the infrastructure and the theft of sensitive
  information related to the organization's operations." March-July 2025 cluster
  (Rubeus Diamond Ticket, ntds.dit theft) and a late-2025 cluster; wiper pushed by
  GPO and blocked by EDR on 100+ machines. Added as a source.
- **CERT Polska's own Sandworm comparison.** The report compares DynoWiper with
  Sandworm / Seashell Blizzard wiper tooling and the PowerShell loader with the
  technique behind ArguePatch and RansomBoggs, but concludes the similarity is
  "too low to attribute DynoWiper to previously used wiper families" and it
  "cannot conclusively determine whether the actor behind the 'Sandworm' activity
  cluster participated in the attack to any extent". This is a **second reporter**
  (after ESET) linking the Poland wiper to Sandworm, both short of attribution -
  recorded in ICS-INC-0008 attribution step and notes, and in the ICS-TA-0001
  notes. No merge; link_confidence unchanged.
- **DynoWiper (ICS-MAL-0013).** Confirmed verbatim: file corruption by Mersenne
  Twister 16-byte overwrites at selected offsets ("The malware corrupts files by
  selecting several offsets within the victim file and overwriting them with
  pseudorandom 16-byte sequences..."); version A calls ExitWindowsEx, version B
  removes the shutdown and adds Sleep(5000); PDB path
  `C:\Users\vagrant\...\Source.pdb`. The GPO distributor backs up "Default Domain
  Policy", renames it "Custom Domain Policy", and defines a self-deleting "Custom
  GPO Task" - added to the GPO capability detail. A `rule DynoWiper` YARA is
  printed in the report; added to `published_rules` as a pointer (licence not
  stated, pending review). Hashes/addresses live in ICS-IOC-0002, not retyped.
- **LazyWiper (ICS-MAL-0014).** Confirmed verbatim: "The script overwrites files
  on the system with pseudorandom 32-byte sequences, written at 16-byte
  intervals. This results in approximately two-thirds of the file being
  overwritten..."; WriteRandomBytes "likely generated using an LLM model" with
  "nonsensical comments"; "pe-dc" hostname check skips the domain controller;
  distributed by GPO like the CHP wiper. Two direct quotes added.

Contradictions / corrections: none - the full PDF confirms and deepens the HTML
post. The record previously said "The CERT Polska PDF (timeline, IOCs, device
vendors) was not read in this pass"; that note is corrected to say it is now read
directly, with the FortiGate initial-access and the CERT-Polska Sandworm
similarity as the material additions.

## 2. Dragos - CRASHOVERRIDE: Analysis of the Threat to Electric Grid Operations (whitepaper)

- URL: https://hub.dragos.com/hubfs/116-Whitepapers/CrashOverride-whitepaper.pdf
  (v2.20170613; title in the PDF metadata is "CrashOverride_revised091118").
- Read: direct (Firecrawl PDF parse, 35 of 35 pages).
- Records touched: ICS-MAL-0004, ICS-INC-0002.

Quotes brought in:

- "Dragos assesses with high confidence that the same malware was used in the
  cyber-attack to de-energize a transmission substation on December 17, 2016,
  resulting in outages for an unspecified number of customers." (ICS-INC-0002
  source.)
- "CRASHOVERRIDE is the first ever malware framework designed and deployed to
  attack electric grids." (ICS-MAL-0004 source.)
- Data wiper "Overwrites all ICS configuration files across the hard drives and
  all mapped network drives specifically targeting ABB PCM600 configuration files
  in this sample" - confirms the record's wiper/ABB detail (ICS-MAL-0004 source).
- IEC 104 module modes added to the native-protocol capability detail: "sequence"
  continuously sets RTU IOAs to open; "range" interrogates each RTU for valid IOAs
  then toggles each between open and closed - this is the mechanism behind CISA's
  "open-close-open-close" summary.
- OPC DA module: added an "OPC-based denial of visibility" capability - OPC.exe
  writes a 0x01 status read as "Primary Variable Out of Limits", a Denial of
  Visibility that can show operators breakers closed when they are open. Added
  `loss-of-view` to ics_effects accordingly (no new ATT&CK id, so MAPPINGS
  unchanged).
- **Nuance on the SIPROTEC module (CVE-2015-5374).** Dragos says the SIPROTEC DoS
  module "was unavailable to Dragos at the time of publication" and that Dragos
  "could not validate that this module exists" (a later section says Dragos has
  "independent evidence that this module exists but it cannot be confirmed" - the
  two statements sit uneasily together in the report). ESET analysed the module;
  Dragos did not have it. This strengthens the ICS-INC-0002 caveat that there is
  no evidence the relay-DoS ran in the 2016 incident, and was added to the
  SIPROTEC capability detail and both records' notes.
- The dragos_crashoverride_* YARA rules are printed in the whitepaper appendix
  and "Also found at https://github.com/dragosinc/CRASHOVERRIDE" - added as a
  `published_rules` pointer (the same rules CISA mirrors in TA17-163A, which the
  record already cited).

For the coordinator (ELECTRUM, ICS-TA-0002, owned by another agent): the
whitepaper's attribution line is "Dragos, Inc. tracks the adversary group behind
CRASHOVERRIDE as ELECTRUM and assesses with high confidence through confidential
sources that ELECTRUM has direct ties to the Sandworm team." I did not edit
ICS-TA-0002; the fragment "assesses with high confidence through confidential
sources that ELECTRUM has direct ties to the Sandworm team" is quoted in the
ICS-INC-0002 attribution step only (where ELECTRUM is already listed as an actor),
and left here for the ELECTRUM record owner to add with read: direct.

Contradictions / corrections: none against ICS-MAL-0004's claims; the SIPROTEC
caveat is a refinement, not a reversal.

## 3. Dragos - TRISIS: Analysis of Safety System Targeted Malware (whitepaper)

- URL: https://hub.dragos.com/hubfs/116-Whitepapers/TRISIS-01.pdf
- Read: direct (Firecrawl PDF parse, 19 of 19 pages).
- Records touched: ICS-MAL-0005, ICS-INC-0003. **Not** ICS-TA-0004 (XENOTIME):
  see below.

Quotes brought in:

- "In mid-November 2017, the Dragos, Inc. team discovered ICS-tailored malware
  deployed against at least one victim in the Middle East." - this is the first
  **directly read** source for the "Middle East" label (previously the label came
  from reporting not read). Added to ICS-INC-0003.
- "The Triconex SIS Controller was configured with the physical keyswitch in
  'program mode' during operation. If the controller is placed in Run mode
  (program changes not permitted), arbitrary changes in logic are not possible
  substantially reducing the likelihood of manipulation." - supports the
  keyswitch lesson; added to ICS-INC-0003.
- "TRISIS is a compiled Python script using the publicly-available 'py2exe'
  compiler..." and targeting of "Triconex 3008 processor modules specifically" -
  confirms ICS-MAL-0005's trilog.exe/py2exe and MP3008 details; added as a source.
- **Contradiction logged.** Dragos (2017): "An additional point to emphasize is
  that no real vulnerability or exploit is utilized by TRISIS. Rather, TRISIS
  functionality depends upon understanding how Triconex SIS devices function..."
  and "the malware leverages no inherent vulnerability in Schneider Electric
  products." This sits against Mandiant/CISA (and ICS-MAL-0005), which describe a
  firmware 0-day that inject.bin uses to escalate privilege. Both readings are
  kept: ICS-MAL-0005's firmware-implant capability now carries Dragos's "no
  exploit" framing as an explicit caveat, and ICS-INC-0003's note records the
  divergence. This is a genuine reporter disagreement (Dragos's 2017 report
  predates the later 0-day analysis), not an error to silently "correct"; logged
  in VERIFICATION.
- The TRISIS report also fixes "fifth ever publicly known ICS-tailored malware
  following STUXNET, HAVEX, BLACKENERGY2, and CRASHOVERRIDE" and gives Schneider's
  deployment recommendations ("never be left in the 'Program' mode"; "Operator
  stations should be configured to display an alarm whenever the Tricon key switch
  is in the 'Program Mode.'") - context for the existing lessons; not separately
  quoted into the records.

Why ICS-TA-0004 (XENOTIME) got no edit: the 2017 TRISIS whitepaper **predates and
does not use** the XENOTIME cluster name, and states "Dragos does not comment
publicly on attribution". Adding it as an XENOTIME source would mis-attribute a
document that names no cluster. The XENOTIME record already rests on the later
dragos.com/threat/xenotime page. The "does not comment publicly on attribution"
line is consistent with that record's state_nexus note; no change needed.

## 4. E-ISAC / SANS - Analysis of the Cyber Attack on the Ukrainian Power Grid (2016)

- URL (current host): https://nsarchive.gwu.edu/sites/default/files/documents/3891751/SANS-and-Electricity-Information-Sharing-and.pdf
  (the ics.sans.org and assets.contentstack.io copies were unreachable; the
  National Security Archive hosts a clean 30-page copy, found via its document
  landing page).
- Read: direct (Firecrawl PDF parse, 30 of 30 pages).
- Records touched: ICS-INC-0001, ICS-MAL-0003 (BlackEnergy).

Note: planned in this round; the record edits for ICS-INC-0001 and ICS-MAL-0003
are being made from this reading. Key verbatim material available to cite:

- Cause of the outage, not the malware: "neither BlackEnergy 3 nor KillDisk
  contained the required components to cause the outage. The outages were caused
  by the use of the control systems and their software through direct interaction
  by the adversary." And "BlackEnergy 3 was simply a tool used in Stage 1 of the
  attacks and KillDisk was an amplifying tool used in Stage 2" - these are the
  firmest sourced statements on BlackEnergy's role, and agree with CISA's "we do
  not know whether the malware played a role".
- Attack mechanics confirmed: spear-phish with BlackEnergy-3-laden Office macros
  -> credential theft -> VPN into the ICS lacking two-factor -> operator HMIs used
  to open breakers -> KillDisk MBR wipe, malicious serial-to-ethernet firmware
  ("blowing the bridges"), scheduled UPS disconnects, and a **telephonic
  denial-of-service** against the call centre (the TDoS was not in the record).
- "approximately 225,000 customers" confirms the CISA figure (ESET's ~250,000 is
  a separate count already noted).
- The report is explicit it "does not focus on attribution of the attack".

## 5. Mandiant - APT44: Unearthing Sandworm (landing page)

- URL: https://cloud.google.com/blog/topics/threat-intelligence/apt44-unearthing-sandworm
- Read: direct (curl -> HTML to text; the 60+ page report PDF was not opened, per
  the cap instruction).
- Record touched: ICS-TA-0001 (Sandworm). Cluster boundary unchanged.

Added Mandiant's own words on scope and attribution of action:

- "APT44 has aggressively pursued a multi-pronged effort to help the Russian
  military gain a wartime advantage and is responsible for nearly all of the
  disruptive and destructive operations against Ukraine over the past decade."
- "These operations include first-of-their-kind disruptions of Ukraine's energy
  grid in the winters of 2015 and 2016, the global NotPetya attack timed to
  coincide with Ukraine's Constitution Day in 2017, and the disruption of the
  opening ceremony of the 2018 Pyeongchang Olympics..." - ties Mandiant directly
  to ICS-INC-0001 and ICS-INC-0002.

The record already carried one APT44 quote ("Sponsored by Russian military
intelligence..."); the note is corrected from "Mandiant's full APT44 report (PDF)
was not read; nothing here rests on it" to record that the landing page is now
read directly and two statements are cited, with the full PDF still unread and the
cluster boundary untouched.

## 6. SANS - The Five ICS Cybersecurity Critical Controls

- URL: https://www.sans.org/white-papers/five-ics-cybersecurity-critical-controls
- **Not read.** The white-paper landing page returned HTTP 500 on three tries
  (2026-12-03) and the PDF is gated behind a "Login to download" form, as the task
  anticipated ("if the download sits behind a form, skip it and say so"). Non-SANS
  mirrors (a radensa.ru copy, Scribd) exist but are not the primary publisher and
  were not used. No baseline change; the existing note already records that the
  five controls overlap base-ot-ir-plan, base-it-ot-dmz, base-monitor-ot-traffic,
  base-brokered-remote-access and base-patch-in-windows-kev-first and add no claim
  not already sourced. The baseline note is updated to record this retry.

## 7. DOE CESER guidance

- Document chosen (Firecrawl search): DOE CESER / NARUC "Cybersecurity Baselines
  for Electric Distribution Systems and DER" (February 2024), the current CESER
  primary guidance most relevant to OT baseline cybersecurity (the task's own
  example).
- URL: https://www.energy.gov/sites/default/files/2025-01/NARUC_Cybersecurity-Baselines-Report%201.pdf
  (energy.gov; CESER-funded, NARUC-authored, Award DE-CR0000009).
- Read: direct (Firecrawl PDF parse, 12 of 12 pages).
- Record touched: artifacts/hardening/baseline.yml.

It is a non-prescriptive baseline set tailored from CISA's CPGs for electric
distribution and DER - it states controls, not vendor syntax. Nine baselines map
onto existing controls and were added as government sources with verbatim quotes;
no new control was introduced (none in the document is absent from the baseline):

| NARUC baseline | Control | Quote (verbatim) |
| --- | --- | --- |
| 1.A Asset Inventory | base-asset-inventory | "Maintain an inventory of critical IT and digital OT assets, using the organization's risk-based criteria for classifying the criticality of assets that are essential to the delivery of energy." |
| 1.E Mitigating Known Vulnerabilities | base-patch-in-windows-kev-first | "...a vulnerability management plan to address known exploited vulnerabilities, prioritizing critical assets identified in 1.A." |
| 2.A Changing Default Passwords | base-no-default-passwords | "Establish and maintain a process to change default passwords before installation." |
| 2.F Network Segmentation | base-it-ot-dmz | "Separate IT and OT networks, and OT networks of different trust levels." |
| 2.H Phishing-Resistant MFA | base-brokered-remote-access | "Implement MFA for remote access to assets using the strongest available method for that asset and where technically feasible." |
| 2.R System Backups | base-offline-logic-backups | "...a documented system restoration plan, including processes to back up critical systems where deemed appropriate by the organization." |
| 2.S Incident Response (IR) Plans | base-ot-ir-plan | "...validate IT and OT cybersecurity incident response plans for both common and organizationally specific threat scenarios and TTPs through cybersecurity exercises." |
| 2.T Log Collection | base-monitor-ot-traffic | "For OT assets where logs are non-standard or not available, collect network traffic and communications between those assets and other assets where feasible." |
| 2.X Limit OT Connections to Public Internet | base-ot-off-internet | "Establish and implement a process to ensure OT assets are not placed on the public internet, unless explicitly required for operation." |

Not mapped (stated in the baseline but no matching control, or a near-miss left
to the research note only): 2.G Unsuccessful (Automated) Login Attempts (close to
base-monitor-ot-traffic / base-brokered-remote-access but about login-failure
detection specifically); 2.N Disable Macros by Default; 2.V Prohibit Connection of
Unauthorized Devices; 2.W No Exploitable Services on the Internet (overlaps
base-scan-own-exposure / base-disable-unused-services); the governance baselines
(1.B-1.D leadership, 2.I-2.J training). These are noted here rather than forced
into controls.

Contradictions / corrections: none - the baselines are consistent with the
existing CISA/ASD/NIST-sourced controls.
