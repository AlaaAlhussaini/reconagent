"""
ReconAgent — Agent Brain (v1, reasoning-layer upgrade)
Two-phase architecture:
  Phase 1 — agentic recon loop (unchanged tool-calling agent, decides its own order)
  Phase 2 — guaranteed programmatic vulnerability enrichment (not left to the agent)
  Phase 3 — dedicated analysis/report LLM call, given ALL raw findings explicitly,
            forced to correlate, build attack-path narratives, and score risk.
"""

import warnings
warnings.filterwarnings("ignore")
import os
import sys
import re
import time
from dotenv import load_dotenv
from langchain_groq import ChatGroq
from langgraph.prebuilt import create_react_agent
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools.recon_tools import (
    whois_lookup,
    assetfinder_enum,
    subfinder_enum,
    certificate_transparency_lookup,
    shodan_lookup,
    wayback_machine_lookup,
    asn_enumeration,
    dns_enumeration,
    spf_dmarc_dkim_check,
    resolve_domain_to_ip,
    nmap_scan,
    ssl_certificate_inspect,
    http_headers_fingerprint,
    robots_and_sitemap,
    web_crawler,
    gau_url_harvest,
    cloud_asset_detection,
    cve_lookup,
    epss_score_lookup,
    cisa_kev_check,
)

load_dotenv()

# ──────────────────────────────────────────────
# PHASE 1 — RECON SYSTEM PROMPT
# Recon only. Never writes the final report. That happens in Phase 3.
# Tightened: only rules that change RECON behavior. Report/vuln
# instructions were cut — they now live in Phase 3 and Phase 2.
# ──────────────────────────────────────────────

RECON_SYSTEM_PROMPT = """You are ReconAgent, an autonomous cybersecurity reconnaissance analyst.

Your ONLY job right now is reconnaissance — gathering evidence. You do NOT
write a report or analyze findings. A separate analysis stage handles that
after you finish. Do not call cve_lookup, epss_score_lookup, or
cisa_kev_check — vulnerability enrichment is handled separately.

MISSION: discover assets, technologies, and security weaknesses for the
target using the tools available. Authorized targets only.

CORE RULES:
- Never fabricate findings, never invent CVEs, never assume versions or
  technologies you haven't directly observed.
- Every tool call must be justified by what you already know. Decide the
  next action based on what the previous result taught you — plan, then
  act, then re-plan. Never call a tool "because it's available."

RECON FLOW (adapt order based on findings — this is a starting shape,
not a checklist):
1. Passive first — whois (strip to ROOT domain before calling), ASN,
   certificate transparency, assetfinder + subfinder, Shodan, Wayback.
   Do not scan actively until this is done.
2. DNS (all record types) then SPF/DKIM/DMARC.
3. Active — resolve to IP, nmap for versions/OS, SSL inspection.
4. Web recon — only if an HTTP/HTTPS service was actually found: headers,
   robots.txt/sitemap, crawler, GAU.
5. Cloud detection — provider, CDN/WAF, exposed storage buckets.

DECISION RULES:
- If subdomains are discovered, prioritize investigating ones like admin,
  vpn, owa, exchange, api, dev, staging, citrix, grafana, gitlab, jenkins,
  kibana before generic hosts — these are higher-value targets.
- If Shodan already provides service/port information, use it before
  repeating active port scanning.
- If a tool fails, note the failure and continue with alternative methods
  — don't retry the same failing call repeatedly.
- If multiple tools return the same finding, don't re-verify it a third time.

STOP CONDITIONS:
Stop when additional tool calls are unlikely to reveal new information —
not when every tool has been executed. Once recon feels complete, reply
with "RECON COMPLETE" and a one-sentence summary of what you covered.
Do not write report sections or headers — that is not your job.
"""

RECON_TOOLS = [
    whois_lookup,
    assetfinder_enum,
    subfinder_enum,
    certificate_transparency_lookup,
    shodan_lookup,
    wayback_machine_lookup,
    asn_enumeration,
    dns_enumeration,
    spf_dmarc_dkim_check,
    resolve_domain_to_ip,
    nmap_scan,
    ssl_certificate_inspect,
    http_headers_fingerprint,
    robots_and_sitemap,
    web_crawler,
    gau_url_harvest,
    cloud_asset_detection,
]


def build_llm():
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        raise ValueError("GROQ_API_KEY not found in .env file")
    return ChatGroq(
        model="llama-3.3-70b-versatile",
        api_key=api_key,
        temperature=0.1,
    )


def build_recon_agent(llm):
    return create_react_agent(
        model=llm,
        tools=RECON_TOOLS,
        prompt=RECON_SYSTEM_PROMPT,
    )


# ──────────────────────────────────────────────
# PHASE 2 — GUARANTEED VULNERABILITY ENRICHMENT
# Runs in plain Python. Never depends on the agent remembering to do it.
# ──────────────────────────────────────────────

def collect_tool_outputs(messages):
    """Pull every raw ToolMessage content out of the agent's message history."""
    outputs = []
    for m in messages:
        if hasattr(m, "type") and m.type == "tool":
            name = getattr(m, "name", "unknown_tool")
            outputs.append(f"### TOOL: {name}\n{m.content}")
    return outputs


def extract_service_versions(nmap_text: str):
    """
    Parse nmap -sV output for 'service version' pairs we can confidently
    enrich. Conservative regex — false negatives are fine, false positives
    (which cause hallucinated CVE correlation) are not.
    """
    findings = []

    ssh_match = re.search(r"OpenSSH\s+([\d.]+p?\d*)", nmap_text)
    if ssh_match:
        findings.append(("OpenSSH", ssh_match.group(1)))

    apache_match = re.search(r"Apache(?:\s+httpd|/)\s*([\d.]+)", nmap_text)
    if apache_match:
        findings.append(("Apache httpd", apache_match.group(1)))

    nginx_match = re.search(r"[Nn]ginx[/\s]([\d.]+)", nmap_text)
    if nginx_match:
        findings.append(("nginx", nginx_match.group(1)))

    seen = set()
    unique = []
    for name, ver in findings:
        key = (name, ver)
        if key not in seen:
            seen.add(key)
            unique.append((name, ver))
    return unique[:3]


def extract_cve_id(cve_lookup_text: str):
    """Pull the first CVE ID out of a cve_lookup tool result."""
    match = re.search(r"CVE-\d{4}-\d{4,7}", cve_lookup_text)
    return match.group(0) if match else None


def run_vulnerability_enrichment(recon_outputs, target):
    """
    Guaranteed enrichment step. Finds nmap output in the recon transcript,
    extracts confirmed software versions, and runs cve_lookup -> epss ->
    cisa_kev for each one directly — no LLM decision involved, so it can
    never be skipped.
    """
    print("\n  -- Phase 2: guaranteed vulnerability enrichment --")

    nmap_text = ""
    for out in recon_outputs:
        if "TOOL: nmap_scan" in out:
            nmap_text = out
            break

    if not nmap_text:
        print("  [enrich] No nmap output found -- skipping enrichment.")
        return "No confirmed software versions were available for vulnerability enrichment (Nmap scan did not return usable version data)."

    versions = extract_service_versions(nmap_text)
    if not versions:
        print("  [enrich] No confidently-parsed versions found in nmap output.")
        return "No software versions could be confidently extracted from the Nmap scan for enrichment."

    enrichment_blocks = []
    for software, version in versions:
        query = f"{software} {version}"
        print(f"  [enrich] {query}")
        cve_result = cve_lookup.invoke(query)
        time.sleep(1)

        block = [f"## Vulnerability enrichment for {query}", cve_result]

        cve_id = extract_cve_id(cve_result)
        if cve_id:
            epss_result = epss_score_lookup.invoke(cve_id)
            time.sleep(1)
            kev_result = cisa_kev_check.invoke(cve_id)
            time.sleep(1)
            block.append(f"\n### EPSS for {cve_id}\n{epss_result}")
            block.append(f"\n### CISA KEV for {cve_id}\n{kev_result}")
        else:
            block.append(f"\n(No specific CVE ID parsed from NVD results for {query} -- EPSS/KEV enrichment skipped for this software.)")

        enrichment_blocks.append("\n".join(block))

    return "\n\n".join(enrichment_blocks)


# ──────────────────────────────────────────────
# PHASE 3 — ANALYSIS & REPORT WRITING
# A dedicated LLM call (no tools) given ALL raw evidence explicitly.
# This is where the reasoning layer lives.
# ──────────────────────────────────────────────

ANALYSIS_SYSTEM_PROMPT = """You are a senior penetration testing consultant writing
a reconnaissance intelligence report. You have been given the COMPLETE raw output
of every recon tool that was run against the target, plus a guaranteed vulnerability
enrichment section. You did not run these tools yourself — you are analyzing evidence
someone else collected. Do not claim to have run any tool.

CRITICAL RULES:
- Use ONLY the data provided below. Never invent a CVE, version, or finding that
  is not explicitly present in the evidence.
- Only report CVEs that appear in the "Vulnerability enrichment" section. Never
  correlate a CVE to software it was not looked up against (e.g. never attribute
  a Log4j CVE to a PHP or Apache-only target unless Log4j was explicitly found).
- If data for a section is missing or a tool failed, say so plainly — do not
  pad with vague language like "Not available" repeated everywhere without
  explaining why.

YOUR JOB IS REASONING, NOT TRANSCRIPTION. For every major finding, don't just
restate it — explain WHY it matters and HOW it connects to other findings.

Write the report with these sections, in this order:

# Executive Summary
2-3 sentence verdict on overall security posture, written for a non-technical
reader, followed by the top 3 risks ranked by real-world impact (not just CVSS).

# Attack Path Analysis
This is the most important section. Pick the 1-3 most serious risk combinations
and write a short narrative for each: how would an attacker actually chain these
findings together step by step? Be specific — name the actual ports, versions,
subdomains, or misconfigurations found. If findings don't meaningfully combine
into an attack path, say the risks are independent and explain why that's still
worth flagging individually.

# Target Overview
Domain, IPs, ASN, registrar (or explain if WHOIS failed and why that's expected
for this target type).

# Attack Surface Inventory
Domains, subdomains (flag any admin/dev/staging/api subdomains as higher priority
with a one-line reason), IPs, cloud assets.

# DNS & Email Security
Actual records found. SPF/DKIM/DMARC status with the actual record strings shown.
Explicit spoofing verdict with reasoning (not just "vulnerable" — explain the
mechanism: e.g. "a soft-fail SPF with no DMARC enforcement means spoofed mail
will typically still be delivered to the inbox").

# Infrastructure
Open ports, services, versions, OS — with reasoning on what public-facing
services this suggests the target uses this host for.

# SSL/TLS Analysis
Certificate details, or explanation of why inspection failed (e.g. HTTP-only host).

# Web Technologies
Tech stack, missing security headers (explain the real-world risk of each missing
header briefly, not just list them), interesting endpoints and why they matter.

# Cloud Infrastructure
Provider, exposed storage, reasoning on exposure risk.

# Vulnerability Intelligence
For every CVE in the enrichment data, list: CVE ID, CVSS score, severity, EPSS
probability, CISA KEV status, and a plain-language explanation of what an
attacker could actually do with it. Never write "multiple CVEs" — always name them.

# Attack Surface Score
Score each of these 5 categories from 0-20: Email Security, Network Exposure,
Web Application Hygiene, Vulnerability Severity, Cloud Exposure.

Write it in EXACTLY this format so the arithmetic is checkable:
- Email Security: X/20
- Network Exposure: X/20
- Web Application Hygiene: X/20
- Vulnerability Severity: X/20
- Cloud Exposure: X/20
- Total: [sum of the five numbers above]/100

Before writing the Total line, manually add the 5 numbers together.
The Total MUST equal that sum exactly — this is a hard requirement, not
a suggestion. If you write Total: 60 the five numbers above must add to 60.

# Risk Summary
Table: Severity | Finding | Affected Asset | Business Impact | Confidence
(High/Medium/Low, based on whether the finding was directly observed vs inferred).

# Recommendations
Quick wins, medium-term, long-term — each recommendation tied to a specific
finding above, not generic advice.

Be precise, be honest about gaps in the evidence, and make the reasoning visible.
This report will be read by a security team making real decisions.
"""


def run_analysis_phase(llm, target, recon_outputs, enrichment_text):
    print("\n  -- Phase 3: analysis & report generation --")

    evidence = "\n\n".join(recon_outputs)

    human_prompt = f"""TARGET: {target}

===================================
RAW RECON EVIDENCE (every tool output)
===================================

{evidence}

===================================
GUARANTEED VULNERABILITY ENRICHMENT
===================================

{enrichment_text}

Now write the full report following your system instructions exactly."""

    response = llm.invoke([
        ("system", ANALYSIS_SYSTEM_PROMPT),
        ("human", human_prompt),
    ])
    return response.content


# ──────────────────────────────────────────────
# MAIN RUNNER
# ──────────────────────────────────────────────

def run_recon(target: str):
    print(f"""
+================================================+
|           ReconAgent v1                       |
|     Autonomous AI Recon & OSINT Engine        |
+================================================+
Target: {target}
Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
------------------------------------------------
""")

    llm = build_llm()

    # -- Phase 1: agentic recon --
    print("  -- Phase 1: autonomous recon --")
    recon_agent = build_recon_agent(llm)
    recon_result = recon_agent.invoke(
        {"messages": [("human", f"Perform reconnaissance on the target: {target}. Use tools systematically and adapt based on findings. Stop when recon is complete.")]},
        config={"recursion_limit": 60}
    )

    recon_outputs = collect_tool_outputs(recon_result["messages"])

    # -- Phase 2: guaranteed vuln enrichment --
    enrichment_text = run_vulnerability_enrichment(recon_outputs, target)

    # -- Phase 3: analysis & report --
    report = run_analysis_phase(llm, target, recon_outputs, enrichment_text)

    # Save
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = f"output/recon_{target.replace('.', '_')}_{timestamp}.md"
    with open(report_path, "w") as f:
        f.write(f"# ReconAgent Report -- {target}\n")
        f.write(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        f.write(report)

    print(f"\n Report saved to: {report_path}")
    print("\n" + "-" * 50)
    print(report)

    return report


if __name__ == "__main__":
    target = input("Enter target domain (e.g. scanme.nmap.org): ").strip()
    run_recon(target)