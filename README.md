# ReconAgent

An autonomous cybersecurity reconnaissance agent that performs intelligent, multi-stage recon using agentic AI — not a script, not a workflow tool, but a system that reasons about what to investigate next based on what it just found.

Built at the intersection of agentic AI and cybersecurity.

---

## What it does

ReconAgent takes a target domain and autonomously works through six recon stages, deciding what to investigate next based on the evidence it collects — the same way a human analyst would. It finishes by producing a structured threat intelligence report with attack-path narratives, a scored risk breakdown, and actionable remediation guidance.

---

## How it works

ReconAgent uses a three-phase architecture:

**Phase 1 — Autonomous Recon Agent**
A tool-calling agent powered by LLaMA 3.3 70B via Groq. Given a target, it decides which tools to run and in what order — adapting based on findings. It reasons before every tool call and after every result. It is not given a fixed sequence to follow.

**Phase 2 — Guaranteed Vulnerability Enrichment**
After the recon agent finishes, a deterministic Python step extracts confirmed software versions from nmap output and runs CVE lookup → EPSS score → CISA KEV check for each one. This step runs in code — not left to the agent's discretion — so it can never be skipped or forgotten.

**Phase 3 — Analysis and Report Generation**
A dedicated LLM call (no tools) receives the complete raw output of every recon tool, plus the enrichment data. Its job is reasoning, not transcription: explaining why findings matter, chaining them into attack-path narratives, scoring the attack surface across five categories, and producing a report a real security team can act on.

---

## Recon stages

**Stage 1 — Passive recon and asset discovery**
WHOIS, ASN enumeration, assetfinder, subfinder, certificate transparency (crt.sh), Shodan InternetDB, Wayback Machine

**Stage 2 — DNS and email intelligence**
All DNS record types (A, AAAA, MX, TXT, NS, SOA, CNAME, SRV), SPF, DKIM, DMARC — with spoofing risk assessment and mechanism explanation

**Stage 3 — Active network recon**
Nmap with service version detection and OS fingerprinting, SSL/TLS certificate inspection

**Stage 4 — Web application recon**
HTTP header fingerprinting, security header audit, robots.txt and sitemap.xml, Katana crawler, GAU URL harvest

**Stage 5 — Cloud and infrastructure discovery**
Cloud provider detection (AWS, Azure, GCP, Cloudflare), exposed S3/Blob/GCS bucket probing, CDN and WAF fingerprinting

**Stage 6 — Vulnerability intelligence**
NVD CVE lookup per confirmed software version, EPSS exploitation probability, CISA Known Exploited Vulnerabilities (KEV) catalog check

---

## Report structure

Every run produces a markdown report covering:

- Executive summary — verdict on overall security posture, top 3 risks
- Attack path analysis — how findings chain into realistic attacker scenarios
- Target overview — domain, IPs, ASN, hosting
- Attack surface inventory — all discovered assets and subdomains
- DNS and email security — actual records with spoofing verdict and reasoning
- Infrastructure — open ports, services, versions, OS
- SSL/TLS analysis
- Web technologies — tech stack, missing security headers with real-world risk explanation
- Cloud infrastructure — provider, exposed storage
- Vulnerability intelligence — CVE IDs, CVSS, EPSS, KEV status, attacker impact
- Attack surface score — 0–100 across five categories with justification
- Risk summary table — severity, affected asset, business impact, confidence
- Recommendations — quick wins, medium-term, long-term, tied to specific findings

---

## Stack

| Component | Technology |
|---|---|
| Agent framework | LangGraph (create_react_agent) + LangChain |
| LLM | LLaMA 3.3 70B via Groq API (free tier) |
| Passive recon | assetfinder, subfinder, crt.sh, Shodan InternetDB, Wayback Machine CDX API |
| Active recon | Nmap |
| Web recon | Katana (ProjectDiscovery), GAU |
| Vuln intelligence | nvdlib (NVD), EPSS API (FIRST.org), CISA KEV catalog |
| Language | Python 3.10+ |

---

## Setup

**Prerequisites:** Python 3.10+, Go 1.21+, Homebrew (macOS)

```bash
# Clone the repo
git clone https://github.com/AlaaAlhussaini/reconagent.git
cd reconagent

# Create and activate virtual environment
python -m venv venv
source venv/bin/activate

# Install Python dependencies
pip install langchain langchain-groq langchain-core langgraph \
            python-dotenv requests nvdlib

# Install system tools
brew install nmap whois subfinder

# Install Go-based tools
go install github.com/tomnomnom/assetfinder@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/lc/gau/v2/cmd/gau@latest

# Add Go binaries to PATH
echo 'export PATH=$PATH:~/go/bin' >> ~/.zshrc
source ~/.zshrc
```

**API key setup:**

Get a free Groq API key at [console.groq.com](https://console.groq.com). Create a `.env` file in the project root:

```
GROQ_API_KEY=your_key_here
```

---

## Usage

```bash
python agent/reconagent.py
```

Enter a target domain when prompted. Reports are saved to `output/` as markdown files.

**Legal targets for testing:**
- `scanme.nmap.org` — Nmap's official test host, purpose-built for scanning
- Your own infrastructure
- Targets you have explicit written permission to test

---

## Known limitations

- Active nmap scans against CDN-fronted targets (Akamai, Cloudflare) may time out — these providers filter port scans at the edge. The agent and report handle this gracefully without hallucinating data.
- SSL inspection fails on HTTP-only hosts — reported honestly rather than fabricated.
- WHOIS runs on the root domain; for subdomains it correctly strips to the registrable part before querying.
- Groq's free tier has a 100k token daily limit — each full run consumes a significant portion. Plan test runs accordingly.

---

## License

MIT License — see LICENSE file.

This project is intended for authorized security testing, research, and educational use only. Never run ReconAgent against targets you do not have explicit permission to scan.