import datetime
import os
import socket
import ssl
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
import requests
import tldextract
import whois


@dataclass
class URLThreatReport:
    raw_url: str
    domain: str
    domain_age_days: Optional[int]
    is_newly_registered: bool  # < 30 days
    ssl_valid: bool
    ssl_issuer: Optional[str]
    ssl_expiry_days: Optional[int]
    vt_malicious_count: int
    vt_suspicious_count: int
    vt_reputation: int
    risk_score_penalty: float  # 0.0 to 100.0
    detected_threat_flags: List[str]


class URLThreatIntelligence:
    def __init__(self, vt_api_key: Optional[str] = None):
        # Set API key from parameter or environment variable
        self.vt_api_key = vt_api_key or os.getenv("VT_API_KEY")
        self.vt_headers = (
            {"x-apikey": self.vt_api_key} if self.vt_api_key else {}
        )

    def extract_domain(self, url: str) -> str:
        """Pulls the registrable domain name (eTLD+1) avoiding subdomain masking."""
        extracted = tldextract.extract(url)
        return f"{extracted.domain}.{extracted.suffix}".strip(".")

    def check_whois_age(self, domain: str) -> tuple[Optional[int], List[str]]:
        """Queries WHOIS records to check when the domain was registered."""
        flags = []
        try:
            record = whois.whois(domain)
            creation_date = record.creation_date

            # WHOIS responses can return lists when multiple dates exist
            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            if not creation_date:
                flags.append("NO_CREATION_DATE_RECORDED")
                return None, flags

            # Normalize timezone-aware vs naive datetimes
            if (
                hasattr(creation_date, "tzinfo")
                and creation_date.tzinfo is not None
            ):
                now = datetime.datetime.now(datetime.timezone.utc)
            else:
                now = datetime.datetime.now()

            age_days = (now - creation_date).days

            if age_days < 14:
                flags.append("BRAND_NEW_DOMAIN_UNDER_14_DAYS")
            elif age_days < 30:
                flags.append("NEW_DOMAIN_UNDER_30_DAYS")

            return age_days, flags

        except Exception as e:
            flags.append(f"WHOIS_LOOKUP_FAILED: {str(e)[:30]}")
            return None, flags

    def inspect_ssl(
        self, domain: str, port: int = 443
    ) -> tuple[bool, Optional[str], Optional[int], List[str]]:
        """Inspects TLS/SSL certificate status and validates trust chains."""
        flags = []
        ctx = ssl.create_default_context()

        try:
            with socket.create_connection((domain, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()

                    # Extract common name / issuer
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    issuer_org = issuer.get(
                        "organizationName", "Unknown Issuer"
                    )

                    # Calculate expiry
                    not_after_str = cert.get("notAfter")
                    expire_date = datetime.datetime.strptime(
                        not_after_str, "%b %d %H:%M:%S %Y %Z"
                    )
                    days_to_expire = (expire_date - datetime.datetime.now()).days

                    if days_to_expire <= 0:
                        flags.append("EXPIRED_SSL_CERTIFICATE")

                    return True, issuer_org, days_to_expire, flags

        except ssl.SSLCertVerificationError:
            flags.append("INVALID_OR_SELF_SIGNED_SSL")
            return False, None, None, flags
        except Exception:
            flags.append("NO_VALID_TLS_CONNECTION")
            return False, None, None, flags

    def query_virustotal_domain(self, domain: str) -> tuple[int, int, int, List[str]]:
        """Queries VirusTotal v3 domain report endpoint for active detections."""
        flags = []
        if not self.vt_api_key:
            return 0, 0, 0, ["NO_VIRUSTOTAL_KEY_PROVIDED"]

        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        try:
            resp = requests.get(url, headers=self.vt_headers, timeout=8)
            if resp.status_code == 200:
                data = resp.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                reputation = data.get("reputation", 0)

                if malicious > 0:
                    flags.append(f"VT_FLAGGED_MALICIOUS_{malicious}_VENDORS")
                if suspicious > 0:
                    flags.append(f"VT_FLAGGED_SUSPICIOUS_{suspicious}_VENDORS")

                return malicious, suspicious, reputation, flags
            else:
                flags.append(f"VT_API_ERROR_HTTP_{resp.status_code}")
                return 0, 0, 0, flags

        except Exception as e:
            flags.append(f"VT_CONNECTION_ERROR: {str(e)[:30]}")
            return 0, 0, 0, flags

    def analyze(self, destination_url: str) -> URLThreatReport:
        """Runs the complete network threat intelligence assessment."""
        domain = self.extract_domain(destination_url)
        flags: List[str] = []

        # 1. Check WHOIS Age
        age_days, whois_flags = self.check_whois_age(domain)
        flags.extend(whois_flags)
        is_newly_registered = age_days is not None and age_days < 30

        # 2. Inspect SSL/TLS
        ssl_valid, issuer, expiry_days, ssl_flags = self.inspect_ssl(domain)
        flags.extend(ssl_flags)

        # 3. Query Threat Intelligence (VirusTotal)
        malicious, suspicious, reputation, vt_flags = self.query_virustotal_domain(domain)
        flags.extend(vt_flags)

        # 4. Calculate Risk Penalty
        penalty = 0.0
        if is_newly_registered:
            penalty += 35.0
        if not ssl_valid:
            penalty += 25.0
        if malicious > 0:
            penalty += min(malicious * 30.0, 50.0)
        if suspicious > 0:
            penalty += min(suspicious * 15.0, 25.0)

        return URLThreatReport(
            raw_url=destination_url,
            domain=domain,
            domain_age_days=age_days,
            is_newly_registered=is_newly_registered,
            ssl_valid=ssl_valid,
            ssl_issuer=issuer,
            ssl_expiry_days=expiry_days,
            vt_malicious_count=malicious,
            vt_suspicious_count=suspicious,
            vt_reputation=reputation,
            risk_score_penalty=min(penalty, 100.0),
            detected_threat_flags=flags,
        )


if __name__ == "__main__":
    import json
    from dataclasses import asdict

    # Set VT_API_KEY environment variable or pass your key directly
    threat_intel = URLThreatIntelligence(vt_api_key=os.getenv("VT_API_KEY"))

    # Test with a live domain
    sample_url = "https://example.com/promotions/gift-card"
    report = threat_intel.analyze(sample_url)

    print("\n--- URL THREAT INTELLIGENCE REPORT ---")
    print(json.dumps(asdict(report), indent=2))