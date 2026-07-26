"""
ReconAgent — Tool Layer (v2)
Professional-grade recon tools across 8 stages.
"""

import subprocess
import socket
import ssl
import requests
import nvdlib
import json
import re
from datetime import datetime
from langchain.tools import tool
import time

# ──────────────────────────────────────────────
# PATH HELPER — Go tools live in ~/go/bin/
# ──────────────────────────────────────────────

import os
GO_BIN = os.path.expanduser("~/go/bin")
BREW_BIN = "/opt/homebrew/bin"

def go_tool(name):
    return os.path.join(GO_BIN, name)

def brew_tool(name):
    return os.path.join(BREW_BIN, name)


# ──────────────────────────────────────────────
# STAGE 1: PASSIVE RECON & ASSET DISCOVERY
# ──────────────────────────────────────────────

@tool
def whois_lookup(domain: str) -> str:
    """
    Run WHOIS lookup on a domain.
    Returns registrar, creation/expiry dates, nameservers, and registrant info.
    Input: domain name.
    """
    try:
        parts = domain.split(".")
        root_domain = ".".join(parts[-2:]) if len(parts) > 2 else domain
        print(f"  [whois] Looking up {root_domain} (root of {domain})...")
        result = subprocess.run(
            [brew_tool("whois"), root_domain],
            capture_output=True, text=True, timeout=30
        )
        output = result.stdout
        key_lines = []
        keywords = ["registrar", "creation", "expir", "updated", "name server",
                    "registrant", "status", "organization", "country", "dnssec"]
        for line in output.splitlines():
            if any(k in line.lower() for k in keywords):
                key_lines.append(line.strip())
        return f"WHOIS for {domain}:\n" + "\n".join(key_lines[:30]) if key_lines else f"WHOIS raw:\n{output[:1500]}"
    except Exception as e:
        return f"WHOIS error: {str(e)}"


@tool
def assetfinder_enum(domain: str) -> str:
    """
    Use assetfinder to passively discover subdomains of a domain
    from multiple public sources.
    Input: domain name.
    """
    try:
        print(f"  [assetfinder] Enumerating subdomains for {domain}...")
        result = subprocess.run(
            [go_tool("assetfinder"), "--subs-only", domain],
            capture_output=True, text=True, timeout=60
        )
        subs = sorted(set(result.stdout.strip().splitlines()))
        if not subs:
            return f"Assetfinder: No subdomains found for {domain}"
        return f"ASSETFINDER — {len(subs)} subdomains found for {domain}:\n" + "\n".join(f"  - {s}" for s in subs[:50])
    except Exception as e:
        return f"Assetfinder error: {str(e)}"


@tool
def subfinder_enum(domain: str) -> str:
    """
    Use subfinder to passively enumerate subdomains using multiple
    passive sources including DNS, certificate transparency, and APIs.
    Input: domain name.
    """
    try:
        print(f"  [subfinder] Enumerating subdomains for {domain}...")
        time.sleep(1)
        result = subprocess.run(
            [brew_tool("subfinder"), "-d", domain, "-silent"],
            capture_output=True, text=True, timeout=90
        )
        subs = sorted(set(result.stdout.strip().splitlines()))
        if not subs:
            return f"Subfinder: No subdomains found for {domain}"
        return f"SUBFINDER — {len(subs)} subdomains found for {domain}:\n" + "\n".join(f"  - {s}" for s in subs[:50])
    except Exception as e:
        return f"Subfinder error: {str(e)}"


@tool
def certificate_transparency_lookup(domain: str) -> str:
    """
    Query crt.sh certificate transparency logs to find all subdomains
    that ever had an SSL certificate issued. Reveals hidden assets.
    Input: domain name.
    """
    try:
        print(f"  [crt.sh] Querying cert transparency for {domain}...")
        time.sleep(1)
        resp = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=20,
            headers={"User-Agent": "ReconAgent/2.0"}
        )
        if resp.status_code != 200:
            return f"crt.sh returned status {resp.status_code}"
        data = resp.json()
        subdomains = set()
        for entry in data:
            name = entry.get("name_value", "")
            for sub in name.splitlines():
                sub = sub.strip().lstrip("*.")
                if sub and domain in sub:
                    subdomains.add(sub)
        if not subdomains:
            return f"No cert transparency records found for {domain}"
        sorted_subs = sorted(subdomains)
        return (
            f"CERTIFICATE TRANSPARENCY for {domain}:\n"
            f"  {len(sorted_subs)} unique domains found:\n"
            + "\n".join(f"  - {s}" for s in sorted_subs[:50])
        )
    except Exception as e:
        return f"Cert transparency error: {str(e)}"


@tool
def shodan_lookup(ip: str) -> str:
    """
    Query Shodan InternetDB (free, no API key) for an IP address.
    Returns open ports, software CPEs, known CVEs, and tags.
    Input: IP address (use resolve_domain_to_ip first if you have a domain).
    """
    try:
        print(f"  [shodan] Querying InternetDB for {ip}...")
        time.sleep(1)
        resp = requests.get(
            f"https://internetdb.shodan.io/{ip.strip()}",
            timeout=15,
            headers={"User-Agent": "ReconAgent/2.0"}
        )
        if resp.status_code == 404:
            return f"Shodan: No data for {ip}"
        if resp.status_code != 200:
            return f"Shodan returned status {resp.status_code}"
        data = resp.json()
        ports = data.get("ports", [])
        cpes = data.get("cpes", [])
        vulns = data.get("vulns", [])
        tags = data.get("tags", [])
        hostnames = data.get("hostnames", [])
        output = [f"SHODAN INTERNETDB for {ip}:"]
        output.append(f"  Hostnames: {', '.join(hostnames) if hostnames else 'None'}")
        output.append(f"  Open Ports: {', '.join(map(str, ports)) if ports else 'None'}")
        output.append(f"  CPE (software): {', '.join(cpes[:5]) if cpes else 'None'}")
        output.append(f"  Tags: {', '.join(tags) if tags else 'None'}")
        if vulns:
            output.append(f"  KNOWN CVEs ({len(vulns)} total): {', '.join(list(vulns)[:10])}{'...' if len(vulns) > 10 else ''}")
        else:
            output.append("  Known CVEs: None flagged")
        return "\n".join(output)
    except Exception as e:
        return f"Shodan error: {str(e)}"


@tool
def wayback_machine_lookup(domain: str) -> str:
    """
    Query the Wayback Machine CDX API to find historically archived URLs
    for a domain. Useful for finding old endpoints, admin panels, and
    forgotten assets that may still be live.
    Input: domain name.
    """
    try:
        print(f"  [wayback] Querying Wayback Machine for {domain}...")
        time.sleep(1)
        resp = requests.get(
            f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=50",
            timeout=20,
            headers={"User-Agent": "ReconAgent/2.0"}
        )
        if resp.status_code != 200:
            return f"Wayback Machine returned status {resp.status_code}"
        data = resp.json()
        if len(data) <= 1:
            return f"Wayback Machine: No archived URLs found for {domain}"
        urls = [row[0] for row in data[1:]]
        interesting = [u for u in urls if any(k in u.lower() for k in
                      ["admin", "login", "api", "backup", "config", "dev",
                       "staging", "test", "upload", "wp-", ".sql", ".env", ".git"])]
        output = [f"WAYBACK MACHINE for {domain}: {len(urls)} archived URLs found"]
        if interesting:
            output.append(f"\n  INTERESTING URLs ({len(interesting)} found):")
            output.extend(f"  - {u}" for u in interesting[:20])
        output.append(f"\n  Sample of all URLs:")
        output.extend(f"  - {u}" for u in urls[:15])
        return "\n".join(output)
    except Exception as e:
        return f"Wayback Machine error: {str(e)}"


@tool
def asn_enumeration(domain: str) -> str:
    """
    Enumerate the ASN (Autonomous System Number) and IP ranges
    owned by an organization based on their domain.
    Input: domain name.
    """
    try:
        print(f"  [asn] Enumerating ASN for {domain}...")
        time.sleep(1)
        ip = socket.gethostbyname(domain)
        resp = requests.get(
            f"https://api.hackertarget.com/aslookup/?q={ip}",
            timeout=15,
            headers={"User-Agent": "ReconAgent/2.0"}
        )
        asn_info = resp.text.strip()

        # Get IP ranges for the ASN
        asn_match = re.search(r'AS(\d+)', asn_info)
        ranges_output = ""
        if asn_match:
            asn_num = asn_match.group(0)
            ranges_resp = requests.get(
                f"https://api.hackertarget.com/aslookup/?q={asn_num}",
                timeout=15,
                headers={"User-Agent": "ReconAgent/2.0"}
            )
            ranges_output = f"\n  IP Ranges:\n{ranges_resp.text[:500]}"

        return f"ASN ENUMERATION for {domain} ({ip}):\n  {asn_info}{ranges_output}"
    except Exception as e:
        return f"ASN enumeration error: {str(e)}"


# ──────────────────────────────────────────────
# STAGE 2: DNS & EMAIL INTELLIGENCE
# ──────────────────────────────────────────────

@tool
def dns_enumeration(domain: str) -> str:
    """
    Enumerate all DNS records for a domain: A, AAAA, MX, TXT, NS, SOA, CNAME, SRV.
    Also probes common subdomains.
    Input: domain name.
    """
    try:
        print(f"  [dns] Enumerating DNS records for {domain}...")
        time.sleep(1)
        results = []
        record_types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "SRV"]
        for rtype in record_types:
            resp = requests.get(
                f"https://dns.google/resolve?name={domain}&type={rtype}", timeout=10
            ).json()
            answers = resp.get("Answer", [])
            if answers:
                records = [a["data"] for a in answers]
                results.append(f"  {rtype}: {', '.join(records[:5])}")

        common_subs = ["www", "mail", "ftp", "admin", "api", "dev",
                       "staging", "vpn", "portal", "remote", "cdn", "app"]
        found_subs = []
        for sub in common_subs:
            try:
                fqdn = f"{sub}.{domain}"
                resp = requests.get(
                    f"https://dns.google/resolve?name={fqdn}&type=A", timeout=5
                ).json()
                if resp.get("Answer"):
                    ips = [a["data"] for a in resp["Answer"]]
                    found_subs.append(f"  {fqdn} → {', '.join(ips)}")
            except Exception:
                pass

        output = f"DNS ENUMERATION for {domain}:\n" + "\n".join(results)
        if found_subs:
            output += f"\n\nACTIVE SUBDOMAINS:\n" + "\n".join(found_subs)
        return output
    except Exception as e:
        return f"DNS error: {str(e)}"


@tool
def spf_dmarc_dkim_check(domain: str) -> str:
    """
    Check SPF, DMARC, and DKIM records for email spoofing vulnerabilities.
    Missing or weak records mean the domain can be spoofed for phishing.
    Input: domain name.
    """
    try:
        print(f"  [email-sec] Checking SPF/DMARC/DKIM for {domain}...")
        time.sleep(1)
        results = []

        # SPF check
        spf_resp = requests.get(
            f"https://dns.google/resolve?name={domain}&type=TXT", timeout=10
        ).json()
        spf_records = [
            a["data"] for a in spf_resp.get("Answer", [])
            if "v=spf1" in a.get("data", "")
        ]
        if spf_records:
            spf = spf_records[0]
            if "-all" in spf:
                results.append(f"SPF: STRONG — hard fail (-all) ✓\n    Record: {spf}")
            elif "~all" in spf:
                results.append(f"SPF: WEAK — soft fail (~all), spoofing may succeed ⚠\n    Record: {spf}")
            elif "?all" in spf or "+all" in spf:
                results.append(f"SPF: CRITICAL — neutral/allow all, domain is spoofable ✗\n    Record: {spf}")
        else:
            results.append("SPF: MISSING — domain is spoofable ✗")

        # DMARC check
        dmarc_resp = requests.get(
            f"https://dns.google/resolve?name=_dmarc.{domain}&type=TXT", timeout=10
        ).json()
        dmarc_records = [
            a["data"] for a in dmarc_resp.get("Answer", [])
            if "v=DMARC1" in a.get("data", "")
        ]
        if dmarc_records:
            dmarc = dmarc_records[0]
            if "p=reject" in dmarc:
                results.append(f"DMARC: STRONG — reject policy ✓\n    Record: {dmarc}")
            elif "p=quarantine" in dmarc:
                results.append(f"DMARC: MODERATE — quarantine policy ⚠\n    Record: {dmarc}")
            elif "p=none" in dmarc:
                results.append(f"DMARC: MONITORING ONLY — no enforcement ✗\n    Record: {dmarc}")
        else:
            results.append("DMARC: MISSING — no enforcement policy ✗")

        # DKIM check (common selectors)
        dkim_selectors = ["default", "google", "mail", "dkim", "k1", "selector1", "selector2"]
        dkim_found = []
        for selector in dkim_selectors:
            dkim_resp = requests.get(
                f"https://dns.google/resolve?name={selector}._domainkey.{domain}&type=TXT",
                timeout=5
            ).json()
            if dkim_resp.get("Answer"):
                dkim_found.append(selector)

        if dkim_found:
            results.append(f"DKIM: FOUND — selectors: {', '.join(dkim_found)} ✓")
        else:
            results.append("DKIM: NOT FOUND with common selectors (may exist with custom selector) ⚠")

        return f"EMAIL SECURITY for {domain}:\n" + "\n".join(f"  {r}" for r in results)
    except Exception as e:
        return f"Email security check error: {str(e)}"


# ──────────────────────────────────────────────
# STAGE 3: ACTIVE NETWORK RECON
# ──────────────────────────────────────────────

@tool
def resolve_domain_to_ip(domain: str) -> str:
    """
    Resolve a domain name to its IP address(es).
    Always run this before shodan_lookup — Shodan needs an IP not a domain.
    Input: domain name.
    """
    try:
        print(f"  [resolve] Resolving {domain}...")
        time.sleep(1)
        ips = socket.getaddrinfo(domain, None)
        unique_ips = list(set(info[4][0] for info in ips))
        return f"RESOLUTION for {domain}: {', '.join(unique_ips)}"
    except Exception as e:
        return f"Resolution error: {str(e)}"


@tool
def nmap_scan(target: str) -> str:
    """
    Run an aggressive Nmap scan on a target.
    Detects open ports, service versions, OS fingerprinting, and runs default scripts.
    Input: IP address or domain name.
    """
    try:
        print(f"  [nmap] Scanning {target}...")
        time.sleep(1)
        result = subprocess.run(
            ["nmap", "-sV", "-Pn", "--top-ports", "100", "-T4", "--max-retries", "1", "--host-timeout", "60s", "--open", target],
            capture_output=True, text=True, timeout=120
        )
        output = result.stdout or result.stderr
        return f"NMAP SCAN for {target}:\n{output}"
    except subprocess.TimeoutExpired:
        return f"Nmap scan timed out for {target}."
    except Exception as e:
        return f"Nmap error: {str(e)}"


@tool
def masscan_sweep(target: str) -> str:
    """
    Run a fast Masscan port sweep on a target to quickly identify
    all open ports before deep scanning with Nmap.
    Input: IP address or CIDR range.
    """
    try:
        print(f"  [masscan] Sweeping {target}...")
        time.sleep(1)
        result = subprocess.run(
            [brew_tool("masscan"), target, "-p", "0-65535",
             "--rate", "1000", "--wait", "2"],
            capture_output=True, text=True, timeout=120
        )
        output = result.stdout or result.stderr
        if not output.strip():
            return f"Masscan: No open ports found on {target}"
        return f"MASSCAN SWEEP for {target}:\n{output}"
    except subprocess.TimeoutExpired:
        return f"Masscan timed out for {target}"
    except Exception as e:
        return f"Masscan error: {str(e)}"


@tool
def ssl_certificate_inspect(domain: str) -> str:
    """
    Inspect the SSL/TLS certificate of a domain.
    Checks expiry, issuer, SANs, and flags weak configurations.
    Input: domain name.
    """
    try:
        print(f"  [ssl] Inspecting certificate for {domain}...")
        time.sleep(1)
        context = ssl.create_default_context()
        conn = context.wrap_socket(
            socket.socket(socket.AF_INET), server_hostname=domain
        )
        conn.settimeout(10)
        conn.connect((domain, 443))
        cert = conn.getpeercert()
        conn.close()

        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        not_after = cert.get("notAfter", "Unknown")
        not_before = cert.get("notBefore", "Unknown")
        san = cert.get("subjectAltName", [])

        try:
            expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry_dt - datetime.utcnow()).days
            expiry_warning = f"EXPIRES IN {days_left} DAYS" if days_left < 30 else f"Valid for {days_left} more days"
        except Exception:
            expiry_warning = "Could not parse expiry"

        sans = [v for k, v in san if k == "DNS"]
        return (
            f"SSL CERTIFICATE for {domain}:\n"
            f"  Subject CN: {subject.get('commonName', 'N/A')}\n"
            f"  Issuer: {issuer.get('organizationName', 'N/A')}\n"
            f"  Valid From: {not_before}\n"
            f"  Valid Until: {not_after} ({expiry_warning})\n"
            f"  SANs ({len(sans)} total): {', '.join(sans[:10])}\n"
        )
    except ssl.SSLError as e:
        return f"SSL Error for {domain}: {str(e)}"
    except Exception as e:
        return f"SSL inspect error: {str(e)}"


# ──────────────────────────────────────────────
# STAGE 4: WEB APPLICATION RECON
# ──────────────────────────────────────────────

@tool
def http_headers_fingerprint(url: str) -> str:
    """
    Grab HTTP response headers to fingerprint the server, framework,
    CDN, WAF, and identify missing security headers.
    Input: domain or full URL.
    """
    try:
        if not url.startswith("http"):
            try:
              requests.get(f"https://{url}", timeout=5)
              url = f"https://{url}"
            except Exception:
                url = f"http://{url}"
        print(f"  [http] Fingerprinting {url}...")
        time.sleep(1)
        resp = requests.get(url, timeout=15, allow_redirects=True,
                            headers={"User-Agent": "Mozilla/5.0 ReconAgent/2.0"})
        headers = dict(resp.headers)

        tech_headers = ["server", "x-powered-by", "x-aspnet-version",
                        "via", "x-served-by", "x-cache", "cf-ray",
                        "x-amz-cf-id", "x-drupal-cache", "x-generator"]
        security_headers = ["strict-transport-security", "content-security-policy",
                            "x-frame-options", "x-content-type-options",
                            "referrer-policy", "permissions-policy",
                            "cross-origin-opener-policy", "cross-origin-resource-policy"]

        interesting = {}
        for h in tech_headers:
            match = next((v for k, v in headers.items() if k.lower() == h), None)
            if match:
                interesting[h] = match

        missing_security = []
        present_security = []
        for h in security_headers:
            match = next((v for k, v in headers.items() if k.lower() == h), None)
            if match:
                present_security.append(f"  PRESENT — {h}: {match[:80]}")
            else:
                missing_security.append(f"  MISSING — {h}")

        output = [f"HTTP HEADERS for {url} (HTTP {resp.status_code}):"]
        output.append(f"  Final URL after redirects: {resp.url}")
        if interesting:
            output.append("\nTECHNOLOGY FINGERPRINT:")
            for k, v in interesting.items():
                output.append(f"  {k}: {v}")
        output.append(f"\nSECURITY HEADERS ({len(present_security)} present, {len(missing_security)} missing):")
        output.extend(present_security)
        output.extend(missing_security)
        return "\n".join(output)
    except Exception as e:
        return f"HTTP fingerprint error: {str(e)}"


@tool
def robots_and_sitemap(url: str) -> str:
    """
    Fetch robots.txt and sitemap.xml from a web target to discover
    hidden paths, disallowed directories, and site structure.
    Input: domain or base URL.
    """
    try:
        if not url.startswith("http"):
            try:
                requests.get(f"https://{url}", timeout=5)
                url = f"https://{url}"
            except Exception:
                url = f"http://{url}"
        base = url.rstrip("/")
        print(f"  [robots/sitemap] Checking {base}...")
        time.sleep(1)
        output = []

        # robots.txt
        try:
            r = requests.get(f"{base}/robots.txt", timeout=10,
                           headers={"User-Agent": "ReconAgent/2.0"})
            if r.status_code == 200:
                lines = r.text.splitlines()
                disallowed = [l for l in lines if "disallow" in l.lower()]
                output.append(f"ROBOTS.TXT ({len(lines)} lines, {len(disallowed)} disallowed paths):")
                output.extend(f"  {l}" for l in lines[:30])
            else:
                output.append(f"ROBOTS.TXT: Not found (HTTP {r.status_code})")
        except Exception as e:
            output.append(f"ROBOTS.TXT error: {str(e)}")

        # sitemap.xml
        try:
            s = requests.get(f"{base}/sitemap.xml", timeout=10,
                           headers={"User-Agent": "ReconAgent/2.0"})
            if s.status_code == 200:
                urls_found = re.findall(r'<loc>(.*?)</loc>', s.text)
                output.append(f"\nSITEMAP.XML: Found {len(urls_found)} URLs")
                output.extend(f"  {u}" for u in urls_found[:20])
            else:
                output.append(f"\nSITEMAP.XML: Not found (HTTP {s.status_code})")
        except Exception as e:
            output.append(f"\nSITEMAP.XML error: {str(e)}")

        return "\n".join(output)
    except Exception as e:
        return f"Robots/sitemap error: {str(e)}"


@tool
def web_crawler(url: str) -> str:
    """
    Use katana to crawl a web target and discover all endpoints,
    forms, parameters, and JavaScript files.
    Input: full URL or domain.
    """
    try:
        if not url.startswith("http"):
            try:
                requests.get(f"https://{url}", timeout=5)
                url = f"https://{url}"
            except Exception:
             url = f"http://{url}"
        print(f"  [katana] Crawling {url}...")
        result = subprocess.run(
            [go_tool("katana"), "-u", url, "-silent", "-depth", "2",
             "-max-response-size", "5000000"],
            capture_output=True, text=True, timeout=120
        )
        lines = result.stdout.strip().splitlines()
        if not lines:
            return f"Katana: No endpoints discovered on {url}"

        interesting = [l for l in lines if any(k in l.lower() for k in
                      ["admin", "login", "api", "upload", "config",
                       "backup", "debug", "test", ".js", ".json", ".php"])]

        output = [f"WEB CRAWLER for {url}: {len(lines)} endpoints discovered"]
        if interesting:
            output.append(f"\nINTERESTING ENDPOINTS ({len(interesting)}):")
            output.extend(f"  - {l}" for l in interesting[:20])
        output.append(f"\nSAMPLE OF ALL ENDPOINTS:")
        output.extend(f"  - {l}" for l in lines[:20])
        return "\n".join(output)
    except Exception as e:
        return f"Katana crawler error: {str(e)}"


@tool
def gau_url_harvest(domain: str) -> str:
    """
    Use gau (GetAllURLs) to harvest all known URLs for a domain
    from Wayback Machine, Common Crawl, and other sources.
    Input: domain name.
    """
    try:
        print(f"  [gau] Harvesting URLs for {domain}...")
        result = subprocess.run(
            [go_tool("gau"), "--threads", "5", "--timeout", "30", domain],
            capture_output=True, text=True, timeout=90
        )
        lines = result.stdout.strip().splitlines()
        if not lines:
            return f"GAU: No URLs found for {domain}"

        interesting = [l for l in lines if any(k in l.lower() for k in
                      ["admin", "login", "api", "upload", "config",
                       "backup", ".sql", ".env", ".git", "debug", "token", "key"])]

        output = [f"GAU URL HARVEST for {domain}: {len(lines)} URLs found"]
        if interesting:
            output.append(f"\nHIGH-VALUE URLs ({len(interesting)}):")
            output.extend(f"  - {l}" for l in interesting[:20])
        output.append(f"\nSAMPLE:")
        output.extend(f"  - {l}" for l in lines[:15])
        return "\n".join(output)
    except Exception as e:
        return f"GAU error: {str(e)}"


# ──────────────────────────────────────────────
# STAGE 5: CLOUD & INFRASTRUCTURE DISCOVERY
# ──────────────────────────────────────────────

@tool
def cloud_asset_detection(domain: str) -> str:
    """
    Detect cloud infrastructure providers and exposed cloud assets
    for a domain. Checks for AWS, Azure, GCP, Cloudflare, and
    potential exposed storage buckets.
    Input: domain name.
    """
    try:
        print(f"  [cloud] Detecting cloud assets for {domain}...")
        results = []

        # Resolve main IP and check headers
        try:
            ip = socket.gethostbyname(domain)
            results.append(f"Main IP: {ip}")
        except Exception:
            ip = None

        # Check HTTP headers for cloud indicators
        try:
            resp = requests.get(f"https://{domain}", timeout=10,
                              headers={"User-Agent": "ReconAgent/2.0"},
                              allow_redirects=True)
            headers = {k.lower(): v for k, v in resp.headers.items()}

            if "cf-ray" in headers:
                results.append("CDN: Cloudflare detected (cf-ray header)")
            if "x-amz-cf-id" in headers or "x-amz-request-id" in headers:
                results.append("CDN/Hosting: Amazon CloudFront detected")
            if "x-azure-ref" in headers or "x-ms-request-id" in headers:
                results.append("Hosting: Microsoft Azure detected")
            if "x-goog-" in str(headers) or "via" in headers and "google" in headers.get("via", "").lower():
                results.append("Hosting: Google Cloud Platform detected")
            if "server" in headers:
                srv = headers["server"].lower()
                if "cloudflare" in srv:
                    results.append("Server: Cloudflare")
                elif "awselb" in srv or "amazons3" in srv:
                    results.append("Server: Amazon Web Services")
                elif "nginx" in srv:
                    results.append("Server: Nginx (check if cloud-hosted)")
        except Exception as e:
            results.append(f"Header check failed: {str(e)}")

        # Check common cloud storage bucket patterns
        org_name = domain.split(".")[0]
        bucket_patterns = [
            f"{org_name}.s3.amazonaws.com",
            f"{org_name}-backup.s3.amazonaws.com",
            f"{org_name}-assets.s3.amazonaws.com",
            f"{org_name}.blob.core.windows.net",
            f"{org_name}.storage.googleapis.com",
        ]

        exposed_buckets = []
        for bucket in bucket_patterns:
            try:
                r = requests.get(f"https://{bucket}", timeout=5,
                               headers={"User-Agent": "ReconAgent/2.0"})
                if r.status_code in [200, 403]:
                    status = "PUBLICLY ACCESSIBLE" if r.status_code == 200 else "EXISTS but access denied"
                    exposed_buckets.append(f"  {bucket} — {status}")
            except Exception:
                pass

        if exposed_buckets:
            results.append("\nCLOUD STORAGE BUCKETS FOUND:")
            results.extend(exposed_buckets)
        else:
            results.append("Cloud storage buckets: None found with common patterns")

        return f"CLOUD ASSET DETECTION for {domain}:\n" + "\n".join(f"  {r}" for r in results)
    except Exception as e:
        return f"Cloud detection error: {str(e)}"


# ──────────────────────────────────────────────
# STAGE 6: VULNERABILITY INTELLIGENCE
# ──────────────────────────────────────────────

@tool
def cve_lookup(search_term: str) -> str:
    """
    Search NIST NVD for CVEs related to a software name and version.
    Returns CVE IDs, CVSS scores, severity, and descriptions.
    Input: software + version (e.g. 'OpenSSH 7.4' or 'Apache 2.4.7').
    """
    try:
        print(f"  [nvd] Looking up CVEs for: {search_term}...")
        time.sleep(2)
        results = nvdlib.searchCVE(keywordSearch=search_term, limit=5)
        if not results:
            return f"NVD: No CVEs found for '{search_term}'"
        output = [f"CVE LOOKUP for '{search_term}':"]
        for cve in results:
            cve_id = cve.id
            desc = cve.descriptions[0].value[:200] if cve.descriptions else "No description"
            try:
                score = cve.score[2] if cve.score else "N/A"
                severity = cve.score[3] if cve.score else "N/A"
            except Exception:
                score, severity = "N/A", "N/A"
            output.append(f"\n  [{cve_id}] CVSS: {score} ({severity})")
            output.append(f"  {desc}...")
        return "\n".join(output)
    except Exception as e:
        return f"CVE lookup error: {str(e)}"


@tool
def epss_score_lookup(cve_id: str) -> str:
    """
    Look up the EPSS (Exploit Prediction Scoring System) score for a CVE.
    EPSS tells you the probability that a CVE will be exploited in the wild
    in the next 30 days — more actionable than CVSS alone.
    Input: CVE ID (e.g. CVE-2021-44228).
    """
    try:
        print(f"  [epss] Looking up EPSS score for {cve_id}...")
        time.sleep(2)
        resp = requests.get(
            f"https://api.first.org/data/v1/epss?cve={cve_id}",
            timeout=10,
            headers={"User-Agent": "ReconAgent/2.0"}
        )
        data = resp.json()
        if not data.get("data"):
            return f"EPSS: No data found for {cve_id}"
        entry = data["data"][0]
        epss = float(entry.get("epss", 0)) * 100
        percentile = float(entry.get("percentile", 0)) * 100
        risk = "CRITICAL" if epss > 10 else "HIGH" if epss > 1 else "MEDIUM" if epss > 0.1 else "LOW"
        return (
            f"EPSS SCORE for {cve_id}:\n"
            f"  Exploitation Probability: {epss:.2f}% ({risk})\n"
            f"  Percentile: Top {100-percentile:.1f}% most likely to be exploited\n"
            f"  Interpretation: {'Actively being exploited — patch immediately' if epss > 10 else 'High exploitation risk' if epss > 1 else 'Moderate risk' if epss > 0.1 else 'Low exploitation probability'}"
        )
    except Exception as e:
        return f"EPSS lookup error: {str(e)}"


@tool
def cisa_kev_check(cve_id: str) -> str:
    """
    Check if a CVE is in CISA's Known Exploited Vulnerabilities (KEV) catalog.
    If a CVE is in KEV, it means it is actively being exploited in the wild
    and requires immediate attention.
    Input: CVE ID (e.g. CVE-2021-44228).
    """
    try:
        print(f"  [cisa-kev] Checking KEV catalog for {cve_id}...")
        time.sleep(2)
        resp = requests.get(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            timeout=20,
            headers={"User-Agent": "ReconAgent/2.0"}
        )
        data = resp.json()
        vulns = data.get("vulnerabilities", [])
        for vuln in vulns:
            if vuln.get("cveID") == cve_id:
                return (
                    f"CISA KEV — {cve_id} IS IN THE KNOWN EXPLOITED VULNERABILITIES CATALOG:\n"
                    f"  Vulnerability Name: {vuln.get('vulnerabilityName', 'N/A')}\n"
                    f"  Vendor/Product: {vuln.get('vendorProject', 'N/A')} / {vuln.get('product', 'N/A')}\n"
                    f"  Date Added to KEV: {vuln.get('dateAdded', 'N/A')}\n"
                    f"  Due Date for Remediation: {vuln.get('dueDate', 'N/A')}\n"
                    f"  Required Action: {vuln.get('requiredAction', 'N/A')}\n"
                    f"  SHORT DESCRIPTION: {vuln.get('shortDescription', 'N/A')}"
                )
        return f"CISA KEV: {cve_id} is NOT in the Known Exploited Vulnerabilities catalog."
    except Exception as e:
        return f"CISA KEV check error: {str(e)}"