9# PhishGuard

**Paste a suspicious message. Get a verdict, a risk score, and the evidence behind it.**

PhishGuard is a rule-based phishing detector with a web console. It is written in plain Java with no frameworks: the JDK's built-in HTTP server, hand-written routing and JSON, and a browser front end in HTML, CSS and JavaScript. It has seven pages, with a light theme and a blue dark theme.

**Live demo:** https://renewed-stillness-production-99af8ca8.up.railway.app/ (hosted on [Railway](https://railway.com))
**Demo Video:** https://youtu.be/Q-X1znP78YE?si=xyfi9UAZPmxPe4Pm on YouTube(hosted on [Youtube.com](https://www.youtube.com/))

---

## How a scan works

1. You paste an email or message into the scanner.
2. 11 rules plus an optional Safe Browsing rule inspect it: keywords, links and look-alike domains, sender details, writing style, attachments, link volume and, optionally, Google Safe Browsing.
3. Each rule adds points and a finding, and the total becomes a risk level and verdict.
4. The report shows the findings, a risk breakdown, the extracted links and the message with suspicious parts highlighted.
5. Scans that score 85 or more add their domains to the blocklist automatically.

For example, a link such as `paypal-secure-verify.xyz` scores **High Risk**.

## Why rule-based?

Because of our limited resources (time, budget and API quotas), we chose to build the detection ourselves with transparent rules instead of relying on existing API tools such as VirusTotal. This keeps the project free to run, works without an internet connection, and lets every verdict be explained finding by finding. The only external service is Google Safe Browsing, which is optional and off by default.

## Quick start

You need **JDK 21 or newer** (check with `javac -version`).

| System | Command |
|---|---|
| Windows | double-click `run.bat` |
| Linux / macOS | `./run.sh` |

Then open http://localhost:8080.

The app runs with file storage and no Google Safe Browsing until you add settings. See [Configuration](#configuration).

## The seven pages (`web/`)

| Page | What it shows |
|---|---|
| `index.html` | Landing page with live stats, feature cards and how a scan works |
| `scan.html` | The scanner and forensic report |
| `dashboard.html` | KPIs, risk gauge, verdict donut, 24h / 7d / 30d trends, attack vectors, top domains, origins, engine internals |
| `intel.html` | Severity radar, simulated threat map, latest attacks, top brands, detection accuracy, alert pipeline |
| `history.html` | Searchable, sortable, paged scan history with CSV export |
| `alerts.html` | Priority queue of alerts with a "Triage next" button and a live heap tree |
| `domains.html` | Look-alike domain watch, blocklist (trie lookup demo) and allowlist |

## Built with

- **Language:** Java 21, JDK only
- **Server:** `com.sun.net.httpserver.HttpServer`, with your own `Router`, `Request`, `Response` and `Controllers`
- **Storage:** tab-separated files by default, or MySQL through plain JDBC (optional)
- **External service:** Google Safe Browsing Lookup API v4 (optional)
- **Front end:** HTML, CSS and JavaScript
- **Hosting:** Docker on Railway

## Computer science inside

**Data structures and algorithms (`src/`)**

| File | Concept | Used for |
|---|---|---|
| `MaxHeap.java` | Binary max-heap: heapify O(n), poll O(log n), heap sort | Alert priority queue, top-K lists |
| `DomainTrie.java` | Trie on reversed domain labels | Blocklist that also covers subdomains, O(labels) lookup |
| `LruCache.java` | Hash map and linked list | Cache of scan results |
| `EditDistance.java` | Dynamic programming (Levenshtein) | Typosquatting, such as `paypa1` vs `paypal` |
| `Blocklist.java` | `HashSet` | Allowlist with O(1) lookup |
| `StatsService.java` | Fixed time buckets (direct addressing) | Hourly and daily trends |

**Object-oriented design**

- **Interfaces and polymorphism:** `DetectionRule` (11 rules plus optional Safe Browsing rule in `DetectionRules.java`) and `HistoryStore` (`FileHistoryStore`, `MySqlHistoryStore`)
- **Strategy:** `PhishingDetector` runs any list of rules
- **Observer:** `ScanService` notifies `AlertService` and `Blocklist` through `ScanListener` after each scan
- **Immutability:** records (`Finding`, `LinkInfo`, `ScanResult`, `HistoryEntry`) and enums (`Severity`, `Dimension`)
- **Dependency injection:** everything is wired through constructors in `Main`

## API

Every request that is not a `GET` must send the header `X-PG: 1`, which blocks cross-site requests. The server answers only `localhost` and, when deployed, the hosts set by `RAILWAY_PUBLIC_DOMAIN` and `ALLOWED_HOSTS`.

| Area | Endpoints |
|---|---|
| Scanning | `POST /api/scan` (raw text), `GET /api/scans/{id}` |
| History | `GET /api/history`, `DELETE /api/history` |
| Stats | `GET /api/stats?range=0\|1\|7\|30` |
| Alerts | `GET /api/alerts`, `POST /api/alerts/next`, `POST /api/alerts/{id}/status` |
| Domains | `GET /api/domains`, `POST /api/domains/safe`, `DELETE /api/domains/safe` |
| Blocklist | `GET /api/blocklist`, `POST /api/blocklist`, `DELETE /api/blocklist`, `GET /api/blocklist/check?host=` |
| Utility | `POST /api/seed?n=36` (sample data), `GET /api/health` |

## Configuration

Settings are read from environment variables only. For local use, copy `.env.example` (Linux/macOS) or `env.bat.example` (Windows) to `.env` or `env.bat` and fill it in. Both private files are git-ignored. Never commit real values.

| Variable | Purpose |
|---|---|
| `PORT` | Server port. Defaults to 8081. When set, as on Railway, the server binds to `0.0.0.0` |
| `DB_URL`, `DB_USER`, `DB_PASS` | MySQL connection. Without `DB_URL`, history is stored in `data/history.tsv` |
| `SB_KEY` | Google Safe Browsing key. Without it, that rule is simply off |
| `RAILWAY_PUBLIC_DOMAIN` | Set by Railway once a domain is generated. It is added to the allowed hosts |
| `ALLOWED_HOSTS` | Extra allowed hosts, comma-separated, such as a custom domain |

### MySQL (optional)

1. Run `sql/schema.sql`. The app also creates the `scans` table itself.
2. Download `mysql-connector-j-*.jar` into `lib/`. The jar is git-ignored.
3. Set `DB_URL`, `DB_USER` and `DB_PASS`.

If MySQL can't be reached, the app falls back to file storage.

### Google Safe Browsing (optional)

When enabled, the rule **"Listed by Google Safe Browsing"** adds 50 points (Domain Integrity) for every link Google lists as phishing, malware or unwanted software. The code is in `SafeBrowsing.java` and `DetectionRules.SafeBrowsingRule`.

1. In Google Cloud Console, create a project and enable the **Safe Browsing API**.
2. Create an API key and restrict it to the Safe Browsing API.
3. Put it in `SB_KEY` in your private `.env` or `env.bat`.
4. Start the app. The console prints `Google Safe Browsing: on`.

How it behaves:

- A timeout, network error, quota error or odd reply counts as "no information", and the other rules still decide.
- Results are cached in an `LruCache` (500 links), so a repeated link is not sent twice.
- **Not listed does not mean safe.** New phishing sites are often not listed yet.
- **Privacy:** Lookup API v4 sends the full URL to Google. Google's hash-based Update API sends only hash prefixes, which is more private but more complex.
- **Terms:** free use is for non-commercial projects. Google has been introducing a newer API version, so check the current documentation.

## Tests

Run `run-tests.bat` or `./run-tests.sh`. The tests need no key and no internet, because they use a fake Google reply.

To check the real service, set your key, scan Google's official test URL `http://testsafebrowsing.appspot.com/s/phishing.html`, and look for the Safe Browsing finding.

## Deploy on Railway

There is no Maven or Gradle file, so the `Dockerfile` in the repo root describes the build. It uses JDK 21, compiles `src/*.java` and runs `Main`.

1. Push the project to GitHub, with the `Dockerfile` next to `src/` and `web/`.
2. On [railway.com](https://railway.com), choose **New Project → Deploy from GitHub repo** and pick this repository.
3. Under **Variables**, add the settings you need from the table above.
4. Under **Settings → Networking**, click **Generate Domain**.
5. Open the link. If the first load shows `403`, redeploy once so `RAILWAY_PUBLIC_DOMAIN` is picked up.

Good to know:

- Without MySQL, history lives in `data/history.tsv` inside the container and **resets on every redeploy**. To keep it, attach a Railway Volume mounted at `/app/data`, or use MySQL.
- On Railway's free trial the service can stop when the credit or 30 days run out. Open the link before a demo to make sure it is awake.
- The host check (DNS-rebinding protection) rejects any `Host` header that is not `localhost`, `127.0.0.1` or an allowed host.

## Limits

- Threat-map locations are **simulated** from the domain ending. There is no GeoIP database.
- Detection is rule-based, so a new kind of attack can slip past until a rule covers it. Due to limited resources we did not integrate threat-intelligence APIs such as VirusTotal, which could be a future improvement.

## Team Ambit Nexus, PIEAS

| Member | Role |
|---|---|
| Maham Tanveer Malik | Team Lead – Coordinated team activities and overall project progress. |
| Ayesha Sadaf | Lead Web Developer, UI/UX Designer & Presenter – Designed and developed the complete website interface, managed deployment, handled GitHub repository integration, and will present the technical implementation. |
| Imbisat Fatima | Presenter and video editor - Presents the project to the judges and edited the demo video. |
| Tehreem Fatima | Project Analyst & Functional Tester – Reviewed website functionality, tested features, and identified potential issues. |
| Basma Zahid | Presentation Designer – Prepared and designed the PowerPoint presentation |

The design was discussed with the whole team. Institution: PIEAS (Pakistan Institute of Engineering and Applied Sciences), Islamabad.
