# Licence requirements: liminal-libs

## This repository's code

Everything in this repository that is not listed under "Third-party parts" below is Liminal's own code, released under
the **BSD Zero Clause License (0BSD)**. The full text is in [LICENSE](LICENSE). You may use, copy, modify and
distribute it for any purpose, with or without a fee, and nothing is asked of you in return: no notice to keep, no
credit to give, no conditions. It comes with no warranty.

The copyright holder (the Liminal authors, pcxmac-dev) may release *future* versions under a stricter licence if that is
ever needed. Every version already released stays 0BSD: a copy you have under 0BSD stays yours under 0BSD.
Contributions from outside are accepted only under 0BSD terms that keep that freedom: by offering one, you license it
under 0BSD, so it can go on with the code whatever licence a later version takes.

## Third-party parts in this repository

These files are not ours. Each keeps its own licence, and the duties below fall on anyone who copies or ships them
(this repository, a wheel built from it, or an image that installs it). All of them are package-data, so a wheel
carries them.

- **world-atlas 2.0.2** maps, `src/liminal_libs/ui/static/vendor/world/countries-110m.json`, `countries-50m.json`,
  `countries-10m.json` (TopoJSON by Michael Bostock, copied unchanged; origin and checksums in `vendor/world/VERSION`).
  Licence: **ISC** (`vendor/world/LICENSE`). Asks: keep the copyright notice and the permission notice with every copy.
  The map data inside is **Natural Earth**, public domain: nothing asked.
- **GSHHG 2.3.7** coastlines and borders (Wessel and Smith; the WDBII borders), `src/liminal_libs/ui/static/vendor/world/coast-h/`:
  433 tiles and `index.json`, **changed** from GSHHG's files (cut into 10-degree tiles, points rounded; built by
  liminal-charts' `tools/build_coastlines.py` from `gshhg-bin-2.3.7.zip`, as `vendor/world/VERSION` records).
  Licence: **LGPL-3.0-or-later**, with GSHHG's older permission notice (`coast-h/LICENSE.TXT`). Asks of anyone who
  copies or ships them: keep them under LGPL-3.0-or-later; keep `LICENSE.TXT`, `COPYING.LESSERv3` and `COPYINGv3` (the
  GPL-3.0 text the LGPL builds on) with them; keep the statement of the changes (`VERSION`); make the corresponding
  source available (GSHHG's zip, linked in `VERSION`, plus the build script); charge no more than a reasonable fee for
  copies; do not use GSHHG's name in advertising. All of this is in place today, and the globe credits GSHHG on screen
  while it draws them. The LGPL covers these data files only, not the code that reads them. Under D21 they are to be
  replaced by Natural Earth (public domain).
- **Makers' marks** drawn as plug-in icons in `src/liminal_libs/ui/static/icons.js` (about 45: Ubuntu, Claude, OpenAI,
  GitHub, Docker, Kubernetes, Jenkins, Git and others). They were drawn anew in this set's own line, not traced from the
  makers' files, so no copyright licence is relied on; each mark is its owner's **trademark**. Asks: use them only to
  name the software a plug-in drives, with no suggestion of endorsement; some owners' brand rules forbid altered logos.
  Two of them follow artwork under a Creative Commons licence and would carry its terms if they count as adaptations:
  the **Jenkins** butler (CC BY-SA 3.0: credit the Jenkins project, and share that drawing under CC BY-SA) and the
  **Git** logo (by Jason Long, CC BY 3.0: credit him and name the licence). Under D21 both are to be replaced by our
  own glyphs.
- **The rails' line icons** in the same file (24-pixel stroke drawings such as `expand`, `globe`, `sort`): UNKNOWN (to
  check). They are in the style of the Lucide and Feather sets, and `expand` matches Lucide's `maximize-2` path; if any
  were copied from Lucide (ISC) or Feather (MIT), their notice must be kept with copies.
- **Test fixture**: `tests/test_sockets_judge.py` holds the comment header of Windows' stock `hosts` file
  ("Copyright (c) 1993-2009 Microsoft Corp."). A few lines, used as test input only, not part of the package. Licence:
  UNKNOWN (to check).
- `src/liminal_libs/linuxsys/recorded/` holds short excerpts of Linux systems' configuration files (`/etc/group`,
  `/etc/os-release` and the like) recorded as test machines: factual system data, no licence relied on.

## Dependencies (installed, not included)

None of these is in this repository: pip installs them. Versions marked "here" are the ones installed in Liminal's
environment on 2026-12-03, where each licence was read from the package's metadata.

Declared by this package:

- **requests** (>=2.31; 2.34.2 here): Apache-2.0 (ships a NOTICE file)
- **pandas** (>=2.1,<3.1; 3.0.6 here): BSD-3-Clause
- **numpy** (>=1.26; 2.5.4 here): BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0, and its wheels bundle OpenBLAS
  and LAPACK (BSD-3-Clause), the GCC runtime (GPL-3.0-or-later WITH the GCC Runtime Library Exception, which leaves
  only a notice duty) and, on Windows, Microsoft's `msvcp140.dll` (see below)
- **plotly** (>=5.18; 7.1.0 here): MIT
- **tzdata** (>=2023.3; 2026.6 here): Apache-2.0 (the IANA time zone data inside is public domain)
- **exchange_calendars** (>=4.5; 4.13.2 here): Apache-2.0
- **duckdb** (>=1.1; 2.0.0 here): MIT
- **pymongo** (>=4.9; 4.19.0 here): Apache-2.0
- Optional `geo` extra: **maxminddb** (>=3.2; 3.2.0 here): Apache-2.0
- Tests only (`dev` extra): **pytest** (MIT), **cryptography** (Apache-2.0 OR BSD-3-Clause), **maxminddb**
- At run time, `src/liminal_libs/dkim.py` also imports **cryptography** (Apache-2.0 OR BSD-3-Clause), only when
  used; this package does not declare it: liminal-xiu, which signs mail with it, does.

Brought in by those: certifi (MPL-2.0), urllib3 (MIT), idna (BSD-3-Clause), charset-normalizer (MIT), python-dateutil
(Apache-2.0 for contributions since 2017-12-01 and BSD-3-Clause for earlier ones, as its LICENSE file says; its metadata
names only BSD-3-Clause: keep both notices), dnspython (ISC), narwhals (MIT), packaging (Apache-2.0 OR BSD-2-Clause),
toolz (BSD-3-Clause), pyluach (MIT), korean_lunar_calendar (MIT); for the tests colorama (BSD-3-Clause), iniconfig
(MIT), pluggy (MIT), Pygments (BSD-2-Clause), cffi (MIT-0), pycparser (BSD-3-Clause).

All of these are notice-only: installing and using them asks nothing of you, and whoever redistributes them (a frozen
executable, an installer, an image) keeps their licence and notice files with them. Two are not purely notice-only:

- **certifi** (through requests): **MPL-2.0**, a file-level copyleft. Unchanged, it only needs its notice kept and its
  source named; a changed copy of its files would have to be offered under MPL-2.0. Our code is not affected.
- **msvcp140.dll** inside numpy's and pandas' Windows wheels: Microsoft's Visual C++ redistributable terms (proprietary,
  redistributable with an application). Nothing applies while pip installs the wheels; it matters only if someone
  ships a whole environment.

CI only: `.github/workflows/ci.yml` runs GitHub's `actions/checkout` and `actions/setup-python` on GitHub's runners
(both MIT; nothing of them is shipped).

## Software and services it drives

These are separate programs, drivers and services. The user installs them (or a container engine the user picked pulls
them) and accepts their terms. Liminal does not ship, bundle or re-publish any of them, so their licences put no duty on
Liminal or on anyone who copies this repository; duties such as a GPL source offer fall on whoever redistributes them.

- **MongoDB Community Server** (`mongo.py` finds and starts `mongod`, version 9.0.4 here): **SSPL-1.0**. No duty for
  local use; the SSPL's duties start only if MongoDB is redistributed or offered to others as a service.
- **Docker Engine and the docker CLI** (Apache-2.0), **Podman** and **nerdctl** (Apache-2.0), run through `docker.py`;
  **Docker Desktop**, if the user picks it, is under Docker's subscription terms (free for personal use, education,
  non-commercial open source and small businesses; paid otherwise), which bind that user.
- **WSL** (`wsl.exe`, MIT since 2025), **Windows PowerShell**, the Task Scheduler, `nslookup`, `taskkill`, `tracert`
  and other Windows components: the Windows licence.
- **Git** (GPL-2.0-only), **Mercurial** (GPL-2.0-or-later), **Subversion** (Apache-2.0), run as commands.
- **bpftool** (GPL-2.0-only OR BSD-2-Clause), **bpftrace** (Apache-2.0; the `.bt` programs in `ebpf/scripts/` are our
  own), **systemd**/`systemctl` (LGPL-2.1-or-later), `sudo`, `traceroute`, `ping` on Linux.
- **nvidia-smi** (NVIDIA's driver tool): NVIDIA's proprietary licence.
- **Npcap** (`wpcap.dll`, loaded through ctypes by `capture.py`): **proprietary**, free on up to five systems and not
  redistributable; the user installs it. On Linux, libpcap (BSD-3-Clause). Liminal never ships either.
- **sgp4** (Brandon Rhodes, MIT): downloaded into the data folder only after the user accepts its licence, which is shown
  first (`machines/satellites.py`).
- **uv**, model servers and **Hugging Face models** (`machines/uv.py`, `hub.py`, `ai.py`, `modelserver.py`): each
  package's and model's own licence, some of them use-restricted (Llama-style, non-commercial). `hub.py` reads a model's
  licence and `ai.py` refuses an install until the user accepts it; those terms bind the user who accepts them.
  Liminal ships and preselects no model.
- **Mail** through the user's own SMTP/IMAP provider (`mail.py`, `mailbox.py`): the provider's account terms.

## Data terms

This library bundles the map data above and reads data that the plug-ins and the user fetch. The fetched data stays on
the user's machine; each source keeps its own terms, and Liminal re-publishes none of it.

- **Bundled**: Natural Earth (public domain: personal, commercial and redistribution all allowed, no credit required);
  GSHHG (LGPL-3.0-or-later, as above: use and redistribution allowed with the licence kept; credit shown on screen).
- **IP geolocation** (`geo.py`): DB-IP's Lite databases, **CC BY 4.0**: personal and commercial use and redistribution
  allowed with credit; the credit "IP Geolocation by DB-IP" is shown wherever places are drawn. MaxMind GeoLite2 (only a
  `.tar.gz` unpacker here, no source offers it): its EULA requires an account and attribution and forbids
  redistribution, to confirm before any source is added. IPinfo Lite (named, not offered): CC BY-SA 4.0.
- **Internet-infrastructure data sets** (`machines/infrastructure.py`, installed only after the user accepts each
  licence, for the World Wide Web plug-in): OpenStreetMap (**ODbL 1.0**: credit "© OpenStreetMap contributors";
  share-alike if a derived database is shared publicly), GeoNames, EMODnet and Topology Zoo (**CC BY 4.0**: credit),
  OurAirports (public domain), Wikidata (CC0); RIPE Atlas (its own terms, non-commercial: to confirm); CelesTrak,
  AfTerFibre and TopoHub's data: UNKNOWN (to confirm).
- **Ad and tracker lists** (`classify.py`, read locally to label traffic; nothing downloads them yet): EasyList and
  EasyPrivacy (GPL-3.0 or CC BY-SA 3.0: fine to read locally, share-alike and credit if a list or a database derived
  from one is passed on); HaGeZi's lists and AdGuard's companiesdb: UNKNOWN (to confirm before a downloader is added).
- **DataHub data sets** (`datasets.py` imports the git submodules liminal-charts holds): see liminal-charts' LICENSE.md.
- **Company logos and market data** (`collector.py`, through the plug-ins): each vendor's terms, in each
  plug-in's LICENSE.md. The logos Massive supplies are kept locally and shown only beside their symbols; Massive's terms
  for them are to confirm, and the logos themselves are their companies' trademarks.

Liminal's master licence summary: https://github.com/pcxmac-dev/liminal/blob/main/LICENSES.md
