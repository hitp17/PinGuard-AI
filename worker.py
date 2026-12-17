import datetime
from dataclasses import asdict
import uuid
from typing import Optional
from sqlalchemy.orm import Session

from database import IncidentRecord, PinScanRecord, SessionLocal
from landing_sandbox import DynamicLandingSandbox
from logo_detector import BrandLogoDetector
from mitre_mapper import MitreAttackMapper
from pinguard_poc import PinGuardIngestionPipeline
from risk_engine import PinGuardScoringEngine
from text_analyzer import PinTextAnalyzer
from url_analyzer import URLThreatIntelligence


class PinGuardAsyncWorker:
    def __init__(self):
        print("[*] Initializing Background Worker Engines...")
        self.ingestion = PinGuardIngestionPipeline(use_gpu=False)
        self.nlp = PinTextAnalyzer()
        self.url_intel = URLThreatIntelligence()
        self.logo_detector = BrandLogoDetector()
        self.sandbox = DynamicLandingSandbox()
        self.scoring = PinGuardScoringEngine()
        self.mitre = MitreAttackMapper()
        print("[+] Background Worker ready.")

    def run_inspection_job(self, scan_id: str, pin_url: str, trigger_auto_incident: bool = True):
        """Runs inside an asynchronous background thread with a fresh DB session."""
        db: Session = SessionLocal()
        scan_row: Optional[PinScanRecord] = db.query(PinScanRecord).filter(PinScanRecord.scan_id == scan_id).first()

        if not scan_row:
            db.close()
            return

        try:
            # Mark status as PROCESSING
            scan_row.status = "PROCESSING"
            db.commit()

            # 1. Ingestion & OCR
            raw_pin = self.ingestion.process(pin_url)
            
            # 2. NLP Analysis
            nlp_res = self.nlp.analyze(
                title=raw_pin.title or "",
                description=raw_pin.description or "",
                ocr_text=raw_pin.ocr_full_text or ""
            )
            nlp_dict = asdict(nlp_res)

            # 3. URL Threat Intel
            target_link = raw_pin.unshortened_destination_url or raw_pin.raw_destination_link
            if target_link:
                url_res = self.url_intel.analyze(target_link)
                url_dict = asdict(url_res)
            else:
                url_dict = {
                    "raw_url": "", "domain": "", "domain_age_days": None,
                    "is_newly_registered": False, "ssl_valid": True, "ssl_issuer": None,
                    "ssl_expiry_days": None, "vt_malicious_count": 0, "vt_suspicious_count": 0,
                    "vt_reputation": 0, "risk_score_penalty": 0.0,
                    "detected_threat_flags": ["NO_OUTBOUND_LINK"]
                }

            # 4. Brand Logo Matching
            brand_res = self.logo_detector.analyze(
                image_url=raw_pin.image_url or "",
                destination_url=target_link
            )
            brand_dict = asdict(brand_res)

            # 5. Dynamic Sandbox Inspection
            if target_link:
                sandbox_res = self.sandbox.analyze(target_link)
                sandbox_dict = asdict(sandbox_res)
            else:
                sandbox_res = None
                sandbox_dict = {}

            # 6. Multimodal Risk Scoring
            verdict = self.scoring.evaluate(
                nlp_result=nlp_dict,
                url_report=url_dict,
                redirect_chain=raw_pin.redirect_chain,
                brand_report=brand_dict,
                sandbox_report=sandbox_dict
            )

            # 7. MITRE ATT&CK Mapping
            attack_rep = self.mitre.map_behaviors(
                nlp_result=nlp_dict,
                url_report=url_dict,
                scoring_verdict=asdict(verdict),
                redirect_chain=raw_pin.redirect_chain,
                brand_report=brand_dict,
                sandbox_report=sandbox_dict
            )

            # 8. Update DB Record to COMPLETED
            now_dt = datetime.datetime.utcnow()
            scan_row.status = "COMPLETED"
            scan_row.title = raw_pin.title
            scan_row.description = raw_pin.description
            scan_row.image_url = raw_pin.image_url
            scan_row.raw_destination_link = raw_pin.raw_destination_link
            scan_row.unshortened_destination_url = raw_pin.unshortened_destination_url
            scan_row.redirect_chain = raw_pin.redirect_chain
            scan_row.ocr_full_text = raw_pin.ocr_full_text

            scan_row.nlp_scam_risk_score = nlp_res.scam_risk_score
            scan_row.nlp_classification_label = nlp_res.classification_label
            scan_row.nlp_confidence = nlp_res.confidence
            scan_row.nlp_matched_heuristics = nlp_res.matched_heuristics

            scan_row.target_domain = url_dict.get("domain")
            scan_row.domain_age_days = url_dict.get("domain_age_days")
            scan_row.is_newly_registered = url_dict.get("is_newly_registered", False)
            scan_row.ssl_valid = url_dict.get("ssl_valid", True)
            scan_row.ssl_issuer = url_dict.get("ssl_issuer")
            scan_row.vt_malicious_count = url_dict.get("vt_malicious_count", 0)
            scan_row.vt_suspicious_count = url_dict.get("vt_suspicious_count", 0)
            scan_row.url_threat_flags = url_dict.get("detected_threat_flags")

            scan_row.brand_detected = brand_res.brand_detected
            scan_row.brand_confidence = brand_res.confidence_score
            scan_row.is_brand_impersonation = brand_res.is_impersonation
            scan_row.brand_evidence = brand_res.evidence_description

            if sandbox_res:
                scan_row.landing_resolved_url = sandbox_res.final_url
                scan_row.landing_page_title = sandbox_res.page_title
                scan_row.has_password_field = sandbox_res.has_password_field
                scan_row.has_credit_card_field = sandbox_res.has_credit_card_field
                scan_row.screenshot_path = sandbox_res.screenshot_path
                scan_row.landing_threat_indicators = sandbox_res.threat_indicators

            scan_row.risk_score = verdict.risk_score
            scan_row.risk_level = verdict.risk_level
            scan_row.verdict = verdict.verdict
            scan_row.base_expected_score = verdict.base_expected_score
            scan_row.top_explanations = [asdict(e) for e in verdict.top_explanations]
            scan_row.raw_feature_vector = verdict.raw_feature_vector

            scan_row.primary_mitre_tactic = attack_rep.primary_tactic
            scan_row.mitre_tags = attack_rep.attack_matrix_tags
            scan_row.mitre_techniques_detail = [asdict(t) for t in attack_rep.mapped_techniques]

            # 9. Auto-Incident Ticket Creation
            if trigger_auto_incident and verdict.risk_score >= 60.0:
                inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
                incident_row = IncidentRecord(
                    incident_id=inc_id,
                    scan_id=scan_id,
                    created_at=now_dt,
                    pin_url=pin_url,
                    verdict=verdict.verdict,
                    risk_score=verdict.risk_score,
                    risk_level=verdict.risk_level,
                    mitre_tags=attack_rep.attack_matrix_tags,
                    analyst_review_status="PENDING_REVIEW"
                )
                db.add(incident_row)

            db.commit()

        except Exception as e:
            db.rollback()
            scan_row.status = "FAILED"
            scan_row.error_message = str(e)
            db.commit()
        finally:
            db.close()