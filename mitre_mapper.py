import json
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional


@dataclass
class MitreTechniqueMapping:
    tactic: str
    technique_id: str
    technique_name: str
    subtechnique_name: Optional[str]
    confidence: str
    triggering_evidence: str
    mitigation_guidance: str


@dataclass
class MitreAttackReport:
    total_techniques_mapped: int
    primary_tactic: str
    mapped_techniques: List[MitreTechniqueMapping]
    attack_matrix_tags: List[str]


class MitreAttackMapper:
    def __init__(self):
        self.attack_catalog = {
            "T1566.002": {
                "tactic": "Initial Access",
                "name": "Phishing",
                "subtechnique": "Spearphishing Link",
                "mitigation": "Enforce URL isolation/sandboxing and social-engineering awareness training."
            },
            "T1056.003": {
            "tactic": "Credential Access",
            "name": "Input Capture",
            "subtechnique": "Web Portal Credential Capture",
            "mitigation": "Deploy anti-phishing gateway filters and browser isolation."
             },
            "T1204.001": {
                "tactic": "Execution",
                "name": "User Execution",
                "subtechnique": "Malicious Link",
                "mitigation": "Disable untrusted outbound protocol handling; implement browser web-reputation filtering."
            },
            "T1583.001": {
                "tactic": "Resource Development",
                "name": "Acquire Infrastructure",
                "subtechnique": "Domains",
                "mitigation": "Block outbound resolution to newly registered domains (<30 days old)."
            },
            "T1584.004": {
                "tactic": "Resource Development",
                "name": "Compromise Infrastructure",
                "subtechnique": "Server",
                "mitigation": "Correlate host reputation and verify SSL/TLS trust chains with CA transparency logs."
            },
            "T1036.007": {
                "tactic": "Defense Evasion",
                "name": "Masquerading",
                "subtechnique": "Lookalike Brand / Visual Spoofing",
                "mitigation": "Deploy automated brand-protection image scanning and external domain takedowns."
            },
            "T1027": {
                "tactic": "Defense Evasion",
                "name": "Obfuscated Files or Information",
                "subtechnique": None,
                "mitigation": "Unwind multi-hop redirect chains and analyze canonical landing targets."
            },
        }

    def map_behaviors(
        self,
        nlp_result: Dict[str, Any],
        url_report: Dict[str, Any],
        scoring_verdict: Dict[str, Any],
        redirect_chain: Optional[List[str]] = None,
        brand_report: Optional[Dict[str, Any]] = None,
        sandbox_report: Optional[Dict[str, Any]] = None,
    ) -> MitreAttackReport:
        chain = redirect_chain or []
        mappings: List[MitreTechniqueMapping] = []

        nlp_score = nlp_result.get("scam_risk_score", 0.0)
        heuristics = nlp_result.get("matched_heuristics", [])
        is_new_domain = url_report.get("is_newly_registered", False)
        vt_malicious = url_report.get("vt_malicious_count", 0)
        ssl_valid = url_report.get("ssl_valid", True)
        risk_score = scoring_verdict.get("risk_score", 0.0)

        # 1. Check Brand Impersonation (T1036.007)
        if brand_report and brand_report.get("is_impersonation"):
            brand_name = (brand_report.get("brand_detected") or "Unknown").upper()
            meta = self.attack_catalog["T1036.007"]
            mappings.append(
                MitreTechniqueMapping(
                    tactic=meta["tactic"],
                    technique_id="T1036.007",
                    technique_name=meta["name"],
                    subtechnique_name=meta["subtechnique"],
                    confidence="HIGH",
                    triggering_evidence=brand_report.get("evidence_description", f"Visual logo mismatch for {brand_name}."),
                    mitigation_guidance=meta["mitigation"],
                )
            )

        # 2. Check Spearphishing Link (T1566.002)
        if (nlp_score >= 50.0 or "GIVEAWAY_REWARD" in heuristics or vt_malicious > 0) and url_report.get("raw_url"):
            meta = self.attack_catalog["T1566.002"]
            mappings.append(
                MitreTechniqueMapping(
                    tactic=meta["tactic"],
                    technique_id="T1566.002",
                    technique_name=meta["name"],
                    subtechnique_name=meta["subtechnique"],
                    confidence="HIGH" if vt_malicious > 0 or nlp_score > 70 else "MEDIUM",
                    triggering_evidence=f"Outbound link with social-engineering cues (NLP score: {nlp_score}, VT: {vt_malicious}).",
                    mitigation_guidance=meta["mitigation"],
                )
            )

        # 3. Check User Execution: Malicious Link (T1204.001)
        if "FALSE_URGENCY" in heuristics or "SECURITY_SPOOF" in heuristics:
            meta = self.attack_catalog["T1204.001"]
            mappings.append(
                MitreTechniqueMapping(
                    tactic=meta["tactic"],
                    technique_id="T1204.001",
                    technique_name=meta["name"],
                    subtechnique_name=meta["subtechnique"],
                    confidence="HIGH",
                    triggering_evidence=f"Pin uses psychological execution triggers: {', '.join([h for h in heuristics if h in ('FALSE_URGENCY', 'SECURITY_SPOOF')])}.",
                    mitigation_guidance=meta["mitigation"],
                )
            )

        # 4. Check Disposable Domain Infrastructure (T1583.001)
        if is_new_domain:
            age = url_report.get("domain_age_days", "Unknown")
            meta = self.attack_catalog["T1583.001"]
            mappings.append(
                MitreTechniqueMapping(
                    tactic=meta["tactic"],
                    technique_id="T1583.001",
                    technique_name=meta["name"],
                    subtechnique_name=meta["subtechnique"],
                    confidence="HIGH",
                    triggering_evidence=f"Disposable domain registered {age} days ago ({url_report.get('domain')}).",
                    mitigation_guidance=meta["mitigation"],
                )
            )

        # 5. Check Obfuscated Information / Redirection Traversal (T1027)
        if len(chain) > 2:
            meta = self.attack_catalog["T1027"]
            mappings.append(
                MitreTechniqueMapping(
                    tactic=meta["tactic"],
                    technique_id="T1027",
                    technique_name=meta["name"],
                    subtechnique_name=meta["subtechnique"],
                    confidence="MEDIUM",
                    triggering_evidence=f"URL cloaked through {len(chain)} hops: {' -> '.join(chain[:3])}...",
                    mitigation_guidance=meta["mitigation"],
                )
            )

        # Check Web Portal Credential / Card Capture (T1056.003)
        if sandbox_report and (sandbox_report.get("has_password_field") or sandbox_report.get("has_credit_card_field")):
            forms_found = sandbox_report.get("detected_form_types", [])
            meta = self.attack_catalog["T1056.003"]
            mappings.append(
                MitreTechniqueMapping(
                    tactic=meta["tactic"],
                    technique_id="T1056.003",
                    technique_name=meta["name"],
                    subtechnique_name=meta["subtechnique"],
                    confidence="HIGH",
                    triggering_evidence=f"Live DOM inspection revealed data-theft forms: {', '.join(forms_found)}.",
                    mitigation_guidance=meta["mitigation"],
                )
            )

        # 6. Check Untrusted TLS Certificate (T1584.004)
        if not ssl_valid and risk_score >= 50.0:
            meta = self.attack_catalog["T1584.004"]
            mappings.append(
                MitreTechniqueMapping(
                    tactic=meta["tactic"],
                    technique_id="T1584.004",
                    technique_name=meta["name"],
                    subtechnique_name=meta["subtechnique"],
                    confidence="MEDIUM",
                    triggering_evidence=f"Target host {url_report.get('domain')} lacks trusted TLS/SSL authority.",
                    mitigation_guidance=meta["mitigation"],
                )
            )

        tactics_count: Dict[str, int] = {}
        for m in mappings:
            tactics_count[m.tactic] = tactics_count.get(m.tactic, 0) + 1

        primary_tactic = max(tactics_count, key=tactics_count.get) if tactics_count else "None"
        tag_list = [m.technique_id for m in mappings]

        return MitreAttackReport(
            total_techniques_mapped=len(mappings),
            primary_tactic=primary_tactic,
            mapped_techniques=mappings,
            attack_matrix_tags=tag_list,
        )