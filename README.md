# PhishGuard - phishing detection console (plain Java, no frameworks)

Rule-based phishing detector with seven dashboards in one terminal-green theme. Only the JDK is needed.

**Live demo:** https://renewed-stillness-production-99af8ca8.up.railway.app/ (deployed on [Railway](https://railway.com));


## Team Ambit Nexus - PIEAS University
| Member | Role |
|---|---|
| Maham Tanveer Malik | Team Lead. Coordinated the project and the team |
| Ayesha Sadaf | Web Designer and developer. Designed the entire website (UI and layout) |
| Imbisat Fatima | Presentation & Design |
| Tehreem Fatima | PowerPoint, video editing, Design & Reserach |
| Basma | PowerPoint and video editing & Design |

The design was discussed with the whole team.
Institution: PIEAS (Pakistan Institute of Engineering and Applied Sciences) University.

## Run locally
1. Install JDK 17 or newer (`javac -version`).
2. Windows: double-click `run.bat`  |  Linux/macOS: `./run.sh`
3. Open http://localhost:8081.

Your old `data/history.tsv` is upgraded automatically on first start (a copy of the new format replaces it).

## Deploy on Railway
PhishGuard is deployed on Railway from this GitHub repository. There is no Maven or Gradle file, so the build is described by the `Dockerfile` in the repo root (JDK 21: it compiles `src/*.java` and runs `Main`).

1. Push the project to GitHub. The `Dockerfile` must be in the repo root, next to `src/` and `web/`.
2. On [railway.com](https://railway.com): **New Project -> Deploy from GitHub repo** and pick this repository. Railway detects the `Dockerfile` and builds it.
3. Open the service: **Variables**, then add the settings you need (table below). Never commit them to GitHub.
4. **Settings -> Networking -> Generate Domain** to get the public link.
5. Open the link. If the first load shows `403`, redeploy once so `RAILWAY_PUBLIC_DOMAIN` is picked up.

| Variable | Required | Purpose |
|---|---|---|
| `PORT` | No | Set by Railway automatically; the server reads it and binds to `0.0.0.0` when it is set |
| `RAILWAY_PUBLIC_DOMAIN` | No | Set by Railway once a domain is generated; added to the allowed hosts |
| `ALLOWED_HOSTS` | No | Extra allowed hosts, comma-separated (for example a custom domain) |
| `SB_KEY` | No | Google Safe Browsing key; the extra rule is off without it |
| `DB_URL`, `DB_USER`, `DB_PASS` | No | MySQL connection; without `DB_URL` the app stores history in a file |

Notes for the deployed version:
- Without MySQL, scan history is stored in `data/history.tsv` inside the container and is **reset on every redeploy**. For persistence attach a Railway Volume mounted at `/app/data`, or use MySQL.
- On Railway's free trial the service can stop when the trial credit or 30 days run out. Open the link before a demo to make sure it is awake.
- The host check (DNS-rebinding protection) still rejects any `Host` header that is not `localhost`, `127.0.0.1` or an allowed host above.

## Pages (`web/`)
| Page | What it shows |
|---|---|
| `index.html` | Landing page: hero, live stats, feature cards, how a scan works |
| `dashboard.html` | KPIs, risk gauge, verdict donut, 24h/7d/30d trend, attack vectors, top domains, origins, engine internals |
| `intel.html` | Severity radar, simulated threat map, latest attacks, top brands, trends, detection accuracy, alert pipeline rings |
| `scan.html` | Scanner + forensic report (risk level, findings, risk breakdown, links, highlighted message, actions) |
| `history.html` | Searchable, sortable, paged scan history with CSV export |
| `alerts.html` | Priority queue ordered by a max-heap, "Triage next", live heap tree |
| `domains.html` | Look-alike domain watch, blocklist (trie lookup demo), allowlist |

## Data structures and algorithms (`src/`)
| Where | Concept | Used for |
|---|---|---|
| `MaxHeap.java` | Binary max-heap, heapify O(n), poll O(log n), heap sort | Alert priority queue, top-K lists |
| `DomainTrie.java` | Trie on reversed domain labels | Blocklist: covers subdomains, O(labels) lookup |
| `LruCache.java` | Hash map + linked list (LRU) | Cache of scan results |
| `EditDistance.java` | Dynamic programming (Levenshtein) | Typosquatting (paypai / paypa1 vs paypal) |
| `Blocklist.java` | HashSet | Allowlist, O(1) |
| `StatsService.java` | Fixed time buckets (direct addressing) | Hourly / daily trends |

## OOP concepts
- **Interface + polymorphism**: `DetectionRule` (12 rules in `DetectionRules.java`), `HistoryStore` (`FileHistoryStore`, `MySqlHistoryStore`)
- **Strategy**: `PhishingDetector` runs any list of rules
- **Observer**: `ScanListener` is implemented by `AlertService` and `Blocklist`; `ScanService` notifies them after each scan
- **Encapsulation / immutability**: records (`Finding`, `LinkInfo`, `ScanResult`, `HistoryEntry`), enums (`Severity`, `Dimension`)
- **Dependency injection**: everything is wired by constructors in `Main`
- **Router / controller split**: `Router`, `Request`, `Response`, `Controllers`

## API
`POST /api/scan` (raw text) - `GET /api/scans/{id}` - `GET|DELETE /api/history` - `GET /api/stats?range=0|1|7|30`
`GET /api/alerts` - `POST /api/alerts/next` - `POST /api/alerts/{id}/status` - `GET /api/domains`
`GET|POST|DELETE /api/blocklist` - `GET /api/blocklist/check?host=` - `POST|DELETE /api/domains/safe`
`POST /api/seed?n=36` - `GET /api/health`
Every non-GET request must send the header `X-PG: 1` (blocks cross-site requests). The server only answers `localhost` and, when deployed, the host set by `RAILWAY_PUBLIC_DOMAIN` / `ALLOWED_HOSTS`.

## Notes
- Threat-map locations are **simulated** from the domain ending (no GeoIP database).
- URL signals are no longer capped at 50/60 points, so a link like `paypal-secure-verify.xyz` now scores High Risk instead of Suspicious.
- Domains from scans scoring 85+ are added to the blocklist automatically (`data/lists.tsv`); unblock them on the Domains page.

## MySQL (optional)
Run `sql/schema.sql`, put `mysql-connector-j-*.jar` in `lib/`, put `DB_URL`, `DB_USER`, `DB_PASS` in your private `env.bat` (Windows) or `.env` (Linux/macOS), copied from the `*.example` files. Never hard-code the password. If MySQL can't be reached the app falls back to file storage. History now uses the new `scans` table.

## Google Safe Browsing (optional)
Adds one rule, **"Listed by Google Safe Browsing"** (+50 points, Domain Integrity), for every link Google lists as phishing (`SOCIAL_ENGINEERING`), malware or unwanted software. Code: `SafeBrowsing.java` (client + cache) and `DetectionRules.SafeBrowsingRule`.

Setup:
1. In Google Cloud Console create a project and enable the **Safe Browsing API**.
2. Create an API key (restrict it to the Safe Browsing API).
3. Set it as an environment variable, like `DB_PASS`: put `SB_KEY` in your private `env.bat` / `.env`. Never hard-code the key or commit it.
4. Start the app. The console prints `Google Safe Browsing: on`.

Behaviour:
- No key set: the rule is not added and the app works exactly as before.
- Timeout, network error, quota error or odd reply: treated as "no information"; the other rules still decide.
- Results are cached in an `LruCache` (500 links), so a repeated link is not sent twice. Scan results are cached too.
- **Not listed does not mean safe.** New phishing sites are often not listed yet, so the other rules stay important.
- **Privacy:** this API version (Lookup API v4) sends the full URL to Google. Google also offers a hash-based version (Update API) that sends only hash prefixes: more private, but more complex. Mention this in the report.
- **Terms:** free use is for non-commercial projects. Google has been introducing a newer API version, so check the current documentation.

Tests (no key or internet needed; uses a fake Google reply): run `run-tests.bat` / `./run-tests.sh`.
Real check: with your key set, scan Google's official test URL `http://testsafebrowsing.appspot.com/s/phishing.html` and look for the new finding.

## Keeping secrets out of GitHub
- `DB_PASS`, `SB_KEY` and the other settings are read from environment variables only (`Main.java`, `SafeBrowsing.java`).
- `run.bat` / `run.sh` load them from a private `env.bat` / `.env`. Copy `env.bat.example` or `.env.example`, fill it in, and never commit it (both are in `.gitignore`).
- `data/` (scan history) and the MySQL jar are git-ignored too. Download `mysql-connector-j-*.jar` into `lib/`.r-j-*.jar` into `lib/`.
