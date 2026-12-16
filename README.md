<div align="center">

# TakeoverWatch

**Subdomain takeover detection inside Burp: CNAME chains, dangling records and unclaimed-service fingerprints for 45 providers.**

[![build](https://github.com/BegdeBekir/TakeoverWatch/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/TakeoverWatch/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/TakeoverWatch?label=release&color=orange)](https://github.com/BegdeBekir/TakeoverWatch/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

TakeoverWatch checks every host you touch for **subdomain takeover**: it follows the DNS **CNAME chain**, recognises
records pointing to **45 takeover-prone services**, detects **dangling (NXDOMAIN) targets**, and matches the provider's
"unclaimed resource" page. Hosts are checked automatically as they appear in Proxy, or in bulk from a pasted list.

## Features

- **45 services**: AWS S3, Google Cloud Storage, GitHub Pages, Heroku, Microsoft Azure (App Service, Traffic Manager, Blob, CDN, Front Door …), Shopify, Fastly, Ghost, Pantheon, Tumblr, WordPress.com, Zendesk, Surge.sh, Bitbucket, Netlify, Vercel, ReadMe, Webflow, Help Scout, Unbounce, Strikingly, Cargo, Agile CRM, Elastic Beanstalk, Kinsta, LaunchRock, ngrok, Smartling, Uberflip, YouTrack, Short.io, Canny, Gemfury, Frontify, Worksites.
- **Real DNS resolution** of the full CNAME chain (system resolver or a DNS server of your choice, e.g. `1.1.1.1`).
- **NXDOMAIN-hijack proof**: many ISP / corporate resolvers answer non-existent names with an ad or search page, which hides dangling records.
  TakeoverWatch detects this and warns once. It never sends lookups elsewhere on its own: set a DNS server, or tick the opt-in
  *Use public resolvers* option (off by default) to fall back to 1.1.1.1, 8.8.8.8 and 9.9.9.9.
- **Verdicts**:
  - `VULNERABLE` — provider CNAME **and** (unclaimed page **or** NXDOMAIN target)
  - `LIKELY` — unclaimed page without a matching CNAME
  - `POTENTIAL` — provider CNAME only, or a dangling CNAME to an unknown service
- **Automatic** checking of new Proxy hosts, **bulk** host list, context menu for selected hosts or every **in-scope host in the site map**.
- Passive scanner check on unclaimed-resource pages.
- **Broken link hijacking** (new in 1.4): pages and scripts often load resources from S3 / GCS buckets, Azure Blob, GitHub Pages, Heroku and other takeover-prone services. TakeoverWatch extracts those references from proxied responses (path-style bucket URLs included), checks each resource once (NXDOMAIN, or the provider's *unclaimed* page) and lists hijackable ones in the *Hijackable references* tab. A `<script>`, frame or stylesheet reference is **High** — whoever claims the bucket runs JavaScript on the page — a link or image is **Medium**.
- **10 new services in 1.2**: Pingdom, Read the Docs, Teamwork, Hatena Blog, Intercom, Help Juice, Helprace, SmartJobBoard, Campaign Monitor and Discourse.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

The Anonymous Cloud, Configuration and Subdomain Takeover Scanner covers takeovers among other cloud checks. TakeoverWatch is dedicated to them:

- **Full CNAME-chain resolution** with **NXDOMAIN-hijack detection** — many ISP and corporate resolvers hide dangling records.
- **45 service fingerprints** with *vulnerable / likely / potential* verdicts.
- Automatic checks of new Proxy hosts, bulk host lists and the in-scope site map.
- **Broken link hijacking**: unclaimed buckets and pages that the application's own pages load or link to.

## How it works

For each host the CNAME chain is resolved via JNDI DNS (2 s timeout). Each CNAME is matched against provider suffixes; the
final target is checked for NXDOMAIN; the HTTP response (fetched if needed) is matched against provider fingerprints. Generic
fingerprints (e.g. "Repository not found") only count when the CNAME confirms the provider.

## Installation

### Prebuilt JAR (recommended)

1. Download **`TakeoverWatch.jar`** from the [latest release](https://github.com/BegdeBekir/TakeoverWatch/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **TakeoverWatch** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

- Keep **Check every new host seen in Proxy** on and browse / spider the target.
- Paste a subdomain list (e.g. from your recon tools) into **Hosts to check** → **Check these hosts**.
- Right-click → **TakeoverWatch: check host(s)** or **check every in-scope host in the site map**.
- Right-click responses → **TakeoverWatch: check third-party resources referenced by selected response(s)** for broken link hijacking.

## Settings

| Setting | Description |
|---|---|
| Check every new host seen in Proxy | Automatic mode |
| In-scope only | Only scope hosts in automatic mode |
| DNS server | Empty = system resolver, or an IP such as `1.1.1.1` |
| Use public resolvers if the system resolver hijacks NXDOMAIN | Opt-in fallback to 1.1.1.1 / 8.8.8.8 / 9.9.9.9 (default off) |
| Check third-party buckets / pages referenced by proxied pages | Broken link hijacking check, one request per referenced resource (default on) |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| Subdomain takeover (*service*) | High (Firm) |
| Subdomain takeover candidate (*service*) | Medium / Info |
| Broken link hijacking: unclaimed *service* resource referenced | High (script / frame) / Medium (link / media) |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| TakeoverWatch tab and context-menu actions | ✅ | ✅ |
| Automatic analysis of Proxy traffic (checks new hosts and referenced third-party resources) | ✅ | ✅ |
| Passive scan check (unclaimed-resource pages) | ✅ | — |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/TakeoverWatch.jar`.

```bash
git clone https://github.com/BegdeBekir/TakeoverWatch.git
cd TakeoverWatch
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/TakeoverWatch.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.takeoverwatch` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/TakeoverWatch/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/takeoverwatch/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| **TakeoverWatch** (this one) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
