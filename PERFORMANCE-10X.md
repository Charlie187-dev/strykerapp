# StrykerOSS — 10x hot-path upgrade (v6.5.2)

> Ang bottleneck ng app ay hindi ang tools mismo, kundi ang **paulit-ulit na
> mahal na operasyon** sa paligid nila: bawat `su` spawn, bawat
> `cat /proc/mounts`, bawat SQLite `LIKE '%…%'` scan, bawat JSON parse ng
> buong exploit list. Ang upgrade na ito ay nagko-collapse ng mga iyon:
> **N checks → 1 spawn**, at **repeat checks → cache hit (0 spawn)**.
> Walang binagong tool behavior; puro pagtanggal ng redundant work.

## Ano ang binago

| # | Saan | Dati | Ngayon |
|---|------|------|--------|
| 1 | `Core.isToolInstalled` / `isToolsInstalled` (bago) | Bawat tool: hanggang **2 `su` spawns** (`guestFileExists` + `hasBinary`), sunud-sunod | Lahat ng tools sa **1 guest invocation** (`ProbeScript`), cache 15s, explicit invalidation sa install/uninstall/mount |
| 2 | `CoreManager.refreshToolRows` | 4 tools × 2 spawns = **hanggang 8 spawns** bawat refresh | **1 spawn** (0 kung naka-cache) |
| 3 | `Core.probePaths` (bago) + `checkFiles/checkFolders` (bago) | 1 spawn **bawat path** (+hanggang 2 retries × 1.2s sleep) | **1 spawn para sa lahat ng paths**; paths naka-shell-quote na rin (dati raw interpolation — nababasag sa paths na may space) |
| 4 | `Core.hasLegacyChroot`, `purgeChroot` | Hanggang 3+2 sequential probes | Tig-**1 batched probe** |
| 5 | `Core.mountSnapshot` (bago) | Bawat `mountsUnder`/`isMounted`/`mountTableReadable` = sariling `cat /proc/mounts` spawn (`safeDeleteTree` = 2, `unmountCore` = 2, purge loop ≤10) | Isang snapshot, shared sa loob ng 1.5s window; invalidate sa mount/unmount; **`safeDeleteTree` laging fresh read** (destructive path) |
| 6 | `Core.getVendorByMacFromDB` / `getDeviceByCodeNameFromDB` | Bawat tawag (bawat adapter bind/scan row): DB open-check + **full-table `LIKE` scan**; cursor leak pag nag-throw | OUI/codename **LRU cache (512)** kasama ang misses, `dbLock`, cursor naka-close sa `finally` |
| 7 | `Core.getExploits` | Bawat tawag: prefs read + split + **parse lahat ng JSON** + 4× `list.toString().contains(...)` scan | Parse **once**, cached prototypes, deep copies sa callers (hindi na tumatagas ang `setIp/setGw` mutations) |
| 8 | `LocalAdapter` exploit picker | `getExploits()` tinatawag **2+ beses bawat loop iteration** (~2n+2 full parses) | Hoisted sa local variable: **1 tawag** |
| 9 | `Core.checkModel` | Bawat tawag: `getRouters()` prefs read + split + regex-normalize **bawat router** | Cached normalized list; invalidate sa `putRouters` |
| 10 | `Core.ping` | 3× `getResponseCode()`, bagong `Handler` + `postDelayed(disconnect)` bawat tawag, walang read timeout | 1× `getResponseCode()`, connect+read timeout, `disconnect()` sa `finally` |
| 11 | `Core.threadCommand/threadChrootCommand`, `CoreManager` refresh | Bagong `Thread` bawat task (unbounded) | Shared bounded pools sa `StrykerThreads` (named daemon threads, CallerRuns pag puno) |
| 12 | Bagong utilities | — | `ProbeScript` (batch probe script build/parse), `TtlCache`, `StrykerThreads` — puro Java, walang Android types, kaya **na-test sa desktop JVM** |

## Before → after (spawn/parse counts)

| Flow | Dati | Ngayon |
|------|------|--------|
| Core Manager tool refresh (4 tools) | ≤8 `su` spawns | **1** (0 on cache hit) |
| `isToolInstalled` ×1 | ≤2 spawns | **1** (0 on cache hit) |
| `hasLegacyChroot` | ≤3 spawns (+retries) | **1** |
| `safeDeleteTree` mount check | 2 spawns | **1** (fresh, by design) |
| `unmountCore` verify | 2 spawns | **1** |
| Exploit picker, n=10 exploits | ~22 × (prefs+10 JSON parses) ≈ 220 parses | **10 parses once**, tapos copies |
| Vendor lookup, paulit-ulit na OUI | 1 full scan bawat tawag | HashMap hit |

## Behavior notes (mga sinadyang pagbabago)

- **Seeded exploits**: ang 4 bundled defaults (EternalBlue/SMBGhost/Bluekeep/
  CVE-2022-27255) ay kasama na sa **unang** `getExploits()` call (dati: sa
  pangalawa pa). Title check ay exact-match na sa `HashSet`, hindi na
  substring sa buong JSON blob.
- **`ping` read timeout**: may hangganan na ngayon ang paghihintay ng
  response body (dati: `Handler` na nagdi-disconnect after timeout+4s habang
  naka-block ang calling thread).
- **Tool cache staleness bound**: 15s TTL; agad na-a-invalidate pag
  nag-install/uninstall/mount ang app mismo. Ang installer pref flags
  (`msf`, `nuclei`, …) ay carries pa rin ng shortcut (`true` ⇒ installed,
  0 spawns).

## Verification (ginawa sa environment na ito)

- ✅ `ProbeScript` + `TtlCache` + `StrykerThreads`: compiled at pinatakbo
  sa desktop JVM (OpenJDK 21) — build/parse, **totoong `sh` execution ng
  generated script** (file/dir/missing, `command -v`, path na may
  space+quote), TTL expiry, bounded pool.
- ✅ Tool-check script (kaparehong logic ng `Core.toolCondition`):
  end-to-end sa totoong `sh` — missing/`command -v`/existing-file cases pass.
- ✅ Syntax parse ng lahat ng binagong Java files (javalang parser).
- ⚠️ **Hindi na-build ang APK**: walang Android SDK/NDK dito. Bago i-release:
  `./gradlew assembleDebug` sa makina na may SDK (compileSdk 37, NDK 25.1).

## Files

- Bago: `utils/ProbeScript.java`, `utils/TtlCache.java`, `utils/StrykerThreads.java`
- Binago: `utils/Core.java`, `coremanger/CoreManager.java`,
  `localnetwork/LocalAdapter.java`, `app/build.gradle` (6.5.1→6.5.2, 651→652)
