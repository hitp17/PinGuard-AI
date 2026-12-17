import datetime
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid
from contextlib import asynccontextmanager
from dataclasses import asdict
from enum import Enum

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field, HttpUrl
from sqlalchemy.orm import Session

from database import IncidentRecord, PinScanRecord, get_db, init_db
from landing_sandbox import DynamicLandingSandbox, LandingPageEvidence
from logo_detector import BrandDetectionResult, BrandLogoDetector
from mitre_mapper import MitreAttackMapper, MitreAttackReport
from pinguard_poc import PinGuardIngestionPipeline
from risk_engine import PinGuardScoringEngine, SecurityVerdict
from text_analyzer import PinTextAnalyzer
from url_analyzer import URLThreatIntelligence, URLThreatReport
from worker import PinGuardAsyncWorker

class IncidentStatus(str, Enum):
    PENDING_REVIEW = "PENDING_REVIEW"
    RESOLVED_TRUE_POSITIVE = "RESOLVED_TRUE_POSITIVE"
    RESOLVED_FALSE_POSITIVE = "RESOLVED_FALSE_POSITIVE"

class SingleScanRequest(BaseModel):
    pin_url: HttpUrl = Field(..., examples=["https://www.pinterest.com/pin/123456789012345678/"])
    trigger_auto_incident: bool = Field(default=True)

class BatchScanRequest(BaseModel):
    pin_urls: List[HttpUrl] = Field(
        ...,
        examples=[[
            "https://www.pinterest.com/pin/111111111111111111/",
            "https://www.pinterest.com/pin/222222222222222222/"
        ]],
        description="List of up to 50 Pinterest URLs to enqueue."
    )
    trigger_auto_incident: bool = Field(default=True)

class JobQueuedResponse(BaseModel):
    scan_id: str
    pin_url: str
    status: str
    poll_url: str
    queued_at: str

class ScanStatusResponse(BaseModel):
    scan_id: str
    pin_url: str
    status: str
    scanned_at: str
    error_message: Optional[str] = None
    results: Optional[Dict[str, Any]] = None

class AnalystFeedbackRequest(BaseModel):
    analyst_id: str = Field(..., examples=["analyst_secops_42"])
    decision: IncidentStatus = Field(
        ..., description="Must be RESOLVED_TRUE_POSITIVE or RESOLVED_FALSE_POSITIVE"
    )
    analyst_notes: Optional[str] = Field(
        default=None, examples=["Confirmed legitimate promotion run by verified retailer."]
    )
    corrected_risk_label: Optional[str] = Field(
        default=None, examples=["BENIGN"]
    )

class SecurityIncident(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: str
    scan_id: str
    timestamp: str
    pin_url: str
    verdict: str
    risk_score: float
    risk_level: str
    mitre_tags: List[str]
    analyst_review_status: IncidentStatus
    analyst_id: Optional[str] = None
    analyst_notes: Optional[str] = None
    resolved_at: Optional[str] = None

class PinScanRequest(BaseModel):
    pin_url: HttpUrl = Field(..., examples=["https://www.pinterest.com/pin/123456789012345678/"])
    trigger_auto_incident: bool = Field(default=True)

class PinScanResponse(BaseModel):
    scan_id: str
    scanned_at: str
    pin_metadata: Dict[str, Any]
    text_analysis: Dict[str, Any]
    url_threat_report: Optional[Dict[str, Any]]
    brand_analysis: Dict[str, Any]
    sandbox_evidence: Optional[Dict[str, Any]] = None
    security_verdict: Dict[str, Any]
    mitre_attack: Dict[str, Any]
    incident_created: Optional[SecurityIncident] = None
    ai_summary: Optional[Dict[str, Any]] = None

FEEDBACK_DATASET_FILE = Path("feedback_dataset.jsonl")

def generate_ai_summary(
    verdict: Dict[str, Any],
    nlp: Dict[str, Any],
    url_intel: Dict[str, Any],
    brand: Dict[str, Any],
    sandbox: Dict[str, Any],
    pin_meta: Dict[str, Any]
) -> Dict[str, Any]:
    verdict = verdict or {}
    nlp = nlp or {}
    url_intel = url_intel or {}
    brand = brand or {}
    sandbox = sandbox or {}
    pin_meta = pin_meta or {}

    score = float(verdict.get("risk_score", 0.0))
    level = str(verdict.get("risk_level", "LOW"))
    verdict_text = str(verdict.get("verdict", "BENIGN"))

    if score >= 80:
        headline = f"CRITICAL THREAT DETECTED: This Pin strongly exhibits deceptive and malicious behavior ({score:.1f}/100)."
    elif score >= 60:
        headline = f"HIGH-RISK CONTENT: This Pin shows multiple indicators of phishing or scam activity ({score:.1f}/100)."
    elif score >= 35:
        headline = f"SUSPICIOUS ACTIVITY: This Pin shows questionable characteristics and requires caution ({score:.1f}/100)."
    else:
        headline = f"BENIGN & SAFE: No severe threats, credential theft, or malicious behaviors were detected ({score:.1f}/100)."

    findings = []

    # NLP Finding
    nlp_score = float(nlp.get("scam_risk_score", 0.0))
    heuristics = nlp.get("matched_heuristics", []) or []
    if nlp_score >= 65 or heuristics:
        reasons = []
        if "FALSE_URGENCY" in heuristics:
            reasons.append("artificial urgency/pressure tactics")
        if "GIVEAWAY_REWARD" in heuristics:
            reasons.append("unrealistic prizes or financial lures")
        if "SECURITY_SPOOF" in heuristics:
            reasons.append("fake security or account suspension warnings")
        reason_str = f" including {', '.join(reasons)}" if reasons else ""
        findings.append(f"Content Wording: Uses high-pressure phishing patterns (NLP score: {nlp_score:.1f}/100){reason_str}.")
    else:
        findings.append(f"Content Wording: Natural and low-risk text phrasing (NLP score: {nlp_score:.1f}/100).")

    # Brand Authentication Finding
    if brand.get("is_impersonation"):
        findings.append(f"Brand Masquerading: Impersonates the '{brand.get('brand_detected', 'commercial').upper()}' logo without authorization on an unrelated domain.")
    elif brand.get("brand_detected"):
        findings.append(f"Brand Authentication: Authenticated logo for '{brand.get('brand_detected').upper()}' matching its legitimate web destination.")
    else:
        findings.append("Brand Authentication: No commercial brand trademarks detected in the media.")

    # Sandbox Finding
    if sandbox:
        harvest_forms = sandbox.get("detected_form_types", []) or []
        if harvest_forms:
            findings.append(f"Live Website Inspection: Active data-harvesting forms detected on landing page ({', '.join(harvest_forms)}).")
        elif sandbox.get("final_url"):
            findings.append("Live Website Inspection: Destination page rendered cleanly with no credential or credit card capture fields.")
    else:
        findings.append("Live Website Inspection: No external outbound website was linked to this Pin.")

    # Domain Infrastructure Finding
    domain = url_intel.get("domain")
    if domain:
        age = url_intel.get("domain_age_days")
        age_str = f"{age} days old" if age is not None else "registration age unknown"
        vt_mal = url_intel.get("vt_malicious_count", 0)
        vt_str = f"{vt_mal} security vendors flagged it as malicious" if vt_mal > 0 else "clean vendor reputation"
        findings.append(f"Destination Domain ({domain}): Registered {age_str}, {vt_str}.")

    # Recommended Action
    if score >= 60:
        recommended_action = "DO NOT CLICK OR INTERACT. Block this Pin, report the account to Pinterest Trust & Safety, and avoid entering any credentials on the destination site."
    elif score >= 35:
        recommended_action = "PROCEED WITH CAUTION. Verify the external destination URL before typing passwords, personal data, or payment information."
    else:
        recommended_action = "SAFE TO PROCEED. Standard browsing caution applies."

    formatted_report = f"""===================================================================
PINGUARD AI - THREAT INVESTIGATION EXECUTIVE SUMMARY
===================================================================
Scan Target : {pin_meta.get('title') or 'Target Pin'}
Date & Time : {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}
Risk Score  : {score:.1f} / 100 ({level} - {verdict_text})
===================================================================

[OVERALL VERDICT]
{headline}

[KEY FINDINGS IN PLAIN ENGLISH]
{chr(10).join(['• ' + f for f in findings])}

[RECOMMENDED ACTION]
{recommended_action}

[DETAILED SIGNALS]
- NLP Scam Confidence: {nlp.get('confidence', 0.0) * 100:.1f}%
- Target Domain: {domain or 'None (Internal)'}
- Brand Detection: {brand.get('brand_detected') or 'None'} (Mismatch: {brand.get('is_impersonation', False)})
- Live Forms Detected: {', '.join(sandbox.get('detected_form_types', [])) if sandbox else 'None'}
===================================================================
Generated by PinGuard AI Automated SOC Platform
"""

    return {
        "headline": headline,
        "findings": findings,
        "recommended_action": recommended_action,
        "full_text_report": formatted_report
    }

class SecurityPipelineContainer:
    def __init__(self):
        print("[*] Initializing PinGuard AI Engines...")
        self.ingestion = PinGuardIngestionPipeline(use_gpu=False)
        self.nlp_engine = PinTextAnalyzer()
        self.url_engine = URLThreatIntelligence()
        self.logo_detector = BrandLogoDetector()
        self.scoring_engine = PinGuardScoringEngine()
        self.mitre_mapper = MitreAttackMapper()
        self.sandbox = DynamicLandingSandbox()
        print("[+] All detection engines booted successfully.")

pipeline_container: Optional[SecurityPipelineContainer] = None
worker_instance: Optional[PinGuardAsyncWorker] = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global pipeline_container, worker_instance
    init_db()
    pipeline_container = SecurityPipelineContainer()
    worker_instance = PinGuardAsyncWorker()
    yield
    print("[*] Shutting down PinGuard AI Engines...")

app = FastAPI(
    title="PinGuard AI - Asynchronous Threat Engine",
    version="1.4.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.post("/api/v1/scan", response_model=PinScanResponse, status_code=status.HTTP_200_OK, tags=["Analysis"])
def analyze_pin(payload: PinScanRequest, db: Session = Depends(get_db)):
    if not pipeline_container:
        raise HTTPException(status_code=503, detail="Pipeline engines are still initializing.")

    scan_id = str(uuid.uuid4())
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    scanned_at = now_dt.isoformat()
    pin_str = str(payload.pin_url)

    # 1. Ingest Pin or Direct Link
    if "pinterest.com/pin" in pin_str or "pin.it" in pin_str:
        raw_pin_data = pipeline_container.ingestion.process(pin_str)
        target_link = raw_pin_data.unshortened_destination_url or raw_pin_data.raw_destination_link
        pin_meta = asdict(raw_pin_data)
        ocr_text = raw_pin_data.ocr_full_text or ""
        pin_title = raw_pin_data.title or ""
        pin_desc = raw_pin_data.description or ""
        img_url = raw_pin_data.image_url or ""
        redirect_chain = raw_pin_data.redirect_chain or []
    else:
        target_link = pin_str
        pin_meta = {
            "title": f"Direct Target: {target_link}",
            "description": "Direct URL submitted for forensic inspection.",
            "image_url": None,
            "raw_destination_link": target_link,
            "unshortened_destination_url": target_link,
            "redirect_chain": [target_link],
            "ocr_full_text": ""
        }
        ocr_text = ""
        pin_title = f"Direct Target: {target_link}"
        pin_desc = ""
        img_url = ""
        redirect_chain = [target_link]

    # 2. NLP & Urgency Heuristics
    nlp_res = pipeline_container.nlp_engine.analyze(
        title=pin_title,
        description=pin_desc,
        ocr_text=ocr_text,
    )
    nlp_dict = asdict(nlp_res)

    # 3. URL Threat Intelligence
    if target_link:
        url_res = pipeline_container.url_engine.analyze(target_link)
        url_report_dict = asdict(url_res)
    else:
        url_report_dict = {
            "raw_url": "", "domain": "", "domain_age_days": None,
            "is_newly_registered": False, "ssl_valid": True, "ssl_issuer": None,
            "ssl_expiry_days": None, "vt_malicious_count": 0, "vt_suspicious_count": 0,
            "vt_reputation": 0, "risk_score_penalty": 0.0,
            "detected_threat_flags": ["NO_OUTBOUND_LINK"],
        }

    # 4. Dynamic Sandbox Execution
    sandbox_res: Optional[LandingPageEvidence] = None
    if target_link:
        sandbox_res = pipeline_container.sandbox.analyze(target_link)
        sandbox_dict = asdict(sandbox_res)
    else:
        sandbox_dict = {}

    # 5. Brand Logo Matching & Impersonation
    brand_res: BrandDetectionResult = pipeline_container.logo_detector.analyze(
        image_url=img_url,
        destination_url=target_link,
    )
    brand_dict = asdict(brand_res)

    # 6. Risk Scoring & SHAP Explanations
    verdict: SecurityVerdict = pipeline_container.scoring_engine.evaluate(
        nlp_result=nlp_dict,
        url_report=url_report_dict,
        redirect_chain=redirect_chain,
        brand_report=brand_dict,
        sandbox_report=sandbox_dict,
    )
    verdict_dict = asdict(verdict)

    # 7. MITRE ATT&CK Mapping
    attack_report: MitreAttackReport = pipeline_container.mitre_mapper.map_behaviors(
        nlp_result=nlp_dict,
        url_report=url_report_dict,
        scoring_verdict=verdict_dict,
        redirect_chain=redirect_chain,
        brand_report=brand_dict,
        sandbox_report=sandbox_dict,
    )
    attack_dict = asdict(attack_report)

    # 8. Persist Scan Record to SQLite
    scan_row = PinScanRecord(
        scan_id=scan_id,
        scanned_at=now_dt,
        pin_url=pin_str,
        title=pin_title,
        description=pin_desc,
        image_url=img_url,
        raw_destination_link=pin_meta.get("raw_destination_link"),
        unshortened_destination_url=pin_meta.get("unshortened_destination_url"),
        redirect_chain=redirect_chain,
        ocr_full_text=ocr_text,
        nlp_scam_risk_score=nlp_res.scam_risk_score,
        nlp_classification_label=nlp_res.classification_label,
        nlp_confidence=nlp_res.confidence,
        nlp_matched_heuristics=nlp_res.matched_heuristics,
        target_domain=url_report_dict.get("domain"),
        domain_age_days=url_report_dict.get("domain_age_days"),
        is_newly_registered=url_report_dict.get("is_newly_registered", False),
        ssl_valid=url_report_dict.get("ssl_valid", True),
        ssl_issuer=url_report_dict.get("ssl_issuer"),
        vt_malicious_count=url_report_dict.get("vt_malicious_count", 0),
        vt_suspicious_count=url_report_dict.get("vt_suspicious_count", 0),
        url_threat_flags=url_report_dict.get("detected_threat_flags"),
        landing_resolved_url=sandbox_res.final_url if sandbox_res else None,
        landing_page_title=sandbox_res.page_title if sandbox_res else None,
        has_password_field=sandbox_res.has_password_field if sandbox_res else False,
        has_credit_card_field=sandbox_res.has_credit_card_field if sandbox_res else False,
        screenshot_path=sandbox_res.screenshot_path if sandbox_res else None,
        landing_threat_indicators=sandbox_res.threat_indicators if sandbox_res else [],
        brand_detected=brand_res.brand_detected,
        brand_confidence=brand_res.confidence_score,
        is_brand_impersonation=brand_res.is_impersonation,
        brand_evidence=brand_res.evidence_description,
        risk_score=verdict.risk_score,
        risk_level=verdict.risk_level,
        verdict=verdict.verdict,
        base_expected_score=verdict.base_expected_score,
        top_explanations=[asdict(e) for e in verdict.top_explanations],
        raw_feature_vector=verdict.raw_feature_vector,
        primary_mitre_tactic=attack_report.primary_tactic,
        mitre_tags=attack_report.attack_matrix_tags,
        mitre_techniques_detail=[asdict(t) for t in attack_report.mapped_techniques],
    )
    db.add(scan_row)

    # 9. Auto-Incident Creation
    incident = None
    if payload.trigger_auto_incident and verdict.risk_score >= 60.0:
        inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        incident_row = IncidentRecord(
            incident_id=inc_id,
            scan_id=scan_id,
            created_at=now_dt,
            pin_url=pin_str,
            verdict=verdict.verdict,
            risk_score=verdict.risk_score,
            risk_level=verdict.risk_level,
            mitre_tags=attack_report.attack_matrix_tags,
            analyst_review_status=IncidentStatus.PENDING_REVIEW.value,
        )
        db.add(incident_row)

        incident = SecurityIncident(
            incident_id=inc_id,
            scan_id=scan_id,
            timestamp=scanned_at,
            pin_url=pin_str,
            verdict=verdict.verdict,
            risk_score=verdict.risk_score,
            risk_level=verdict.risk_level,
            mitre_tags=attack_report.attack_matrix_tags,
            analyst_review_status=IncidentStatus.PENDING_REVIEW,
        )

    db.commit()

    # 10. Generate Plain-English AI Summary
    summary_data = generate_ai_summary(
        verdict=verdict_dict,
        nlp=nlp_dict,
        url_intel=url_report_dict,
        brand=brand_dict,
        sandbox=sandbox_dict,
        pin_meta=pin_meta
    )
    
    return PinScanResponse(
        scan_id=scan_id,
        scanned_at=scanned_at,
        pin_metadata=pin_meta,
        text_analysis=nlp_dict,
        url_threat_report=url_report_dict,
        brand_analysis=brand_dict,
        sandbox_evidence=sandbox_dict,
        security_verdict=verdict_dict,
        mitre_attack=attack_dict,
        incident_created=incident,
        ai_summary=summary_data,
    )

@app.post(
    "/api/v1/scan/async",
    response_model=JobQueuedResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Async Queue"]
)
def enqueue_pin_scan(
    payload: SingleScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    scan_id = str(uuid.uuid4())
    pin_str = str(payload.pin_url)
    now_dt = datetime.datetime.now(datetime.timezone.utc)

    scan_record = PinScanRecord(
        scan_id=scan_id,
        scanned_at=now_dt,
        pin_url=pin_str,
        status="QUEUED"
    )
    db.add(scan_record)
    db.commit()

    background_tasks.add_task(
        worker_instance.run_inspection_job,
        scan_id=scan_id,
        pin_url=pin_str,
        trigger_auto_incident=payload.trigger_auto_incident
    )

    return JobQueuedResponse(
        scan_id=scan_id,
        pin_url=pin_str,
        status="QUEUED",
        poll_url=f"/api/v1/scan/{scan_id}",
        queued_at=now_dt.isoformat()
    )

@app.post(
    "/api/v1/scan/batch",
    response_model=List[JobQueuedResponse],
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Async Queue"]
)
def enqueue_batch_scan(
    payload: BatchScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    if len(payload.pin_urls) > 50:
        raise HTTPException(status_code=400, detail="Batch limit is 50 Pins per submission.")

    responses = []
    now_dt = datetime.datetime.now(datetime.timezone.utc)

    for url_obj in payload.pin_urls:
        scan_id = str(uuid.uuid4())
        pin_str = str(url_obj)

        scan_record = PinScanRecord(
            scan_id=scan_id,
            scanned_at=now_dt,
            pin_url=pin_str,
            status="QUEUED"
        )
        db.add(scan_record)

        background_tasks.add_task(
            worker_instance.run_inspection_job,
            scan_id=scan_id,
            pin_url=pin_str,
            trigger_auto_incident=payload.trigger_auto_incident
        )

        responses.append(
            JobQueuedResponse(
                scan_id=scan_id,
                pin_url=pin_str,
                status="QUEUED",
                poll_url=f"/api/v1/scan/{scan_id}",
                queued_at=now_dt.isoformat()
            )
        )

    db.commit()
    return responses

@app.get(
    "/api/v1/scan/{scan_id}",
    response_model=ScanStatusResponse,
    tags=["Async Queue"]
)
def poll_scan_status(scan_id: str, db: Session = Depends(get_db)):
    record = db.query(PinScanRecord).filter(PinScanRecord.scan_id == scan_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Scan ID not found.")

    payload = None
    if record.status == "COMPLETED":
        payload = {
            "risk_score": record.risk_score,
            "risk_level": record.risk_level,
            "verdict": record.verdict,
            "title": record.title,
            "destination_url": record.unshortened_destination_url or record.raw_destination_link,
            "target_domain": record.target_domain,
            "brand_detected": record.brand_detected,
            "is_brand_impersonation": record.is_brand_impersonation,
            "has_password_field": record.has_password_field,
            "has_credit_card_field": record.has_credit_card_field,
            "primary_mitre_tactic": record.primary_mitre_tactic,
            "mitre_tags": record.mitre_tags,
            "top_explanations": record.top_explanations
        }

    return ScanStatusResponse(
        scan_id=record.scan_id,
        pin_url=record.pin_url,
        status=record.status,
        scanned_at=record.scanned_at.isoformat(),
        error_message=record.error_message,
        results=payload
    )

@app.get("/api/v1/incidents", response_model=List[SecurityIncident], tags=["SOC Incidents"])
def list_incidents(
    status_filter: Optional[IncidentStatus] = Query(None, description="Filter by review state"),
    db: Session = Depends(get_db),
):
    query = db.query(IncidentRecord)
    if status_filter:
        query = query.filter(IncidentRecord.analyst_review_status == status_filter.value)

    records = query.order_by(IncidentRecord.created_at.desc()).all()
    results = []
    for r in records:
        results.append(
            SecurityIncident(
                incident_id=r.incident_id,
                scan_id=r.scan_id,
                timestamp=r.created_at.isoformat(),
                pin_url=r.pin_url,
                verdict=r.verdict,
                risk_score=r.risk_score,
                risk_level=r.risk_level,
                mitre_tags=r.mitre_tags or [],
                analyst_review_status=IncidentStatus(r.analyst_review_status),
                analyst_id=r.analyst_id,
                analyst_notes=r.analyst_notes,
                resolved_at=r.resolved_at.isoformat() if r.resolved_at else None,
            )
        )
    return results

@app.post(
    "/api/v1/incidents/{incident_id}/feedback",
    response_model=SecurityIncident,
    status_code=status.HTTP_200_OK,
    tags=["SOC Incidents"],
)
def submit_analyst_feedback(
    incident_id: str,
    feedback: AnalystFeedbackRequest,
    db: Session = Depends(get_db),
):
    incident = db.query(IncidentRecord).filter(IncidentRecord.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")

    if feedback.decision == IncidentStatus.PENDING_REVIEW:
        raise HTTPException(
            status_code=400,
            detail="Resolution decision must be RESOLVED_TRUE_POSITIVE or RESOLVED_FALSE_POSITIVE.",
        )

    resolved_time = datetime.datetime.now(datetime.timezone.utc)
    incident.analyst_review_status = feedback.decision.value
    incident.analyst_id = feedback.analyst_id
    incident.analyst_notes = feedback.analyst_notes
    incident.corrected_risk_label = feedback.corrected_risk_label
    incident.resolved_at = resolved_time

    scan_row = db.query(PinScanRecord).filter(PinScanRecord.scan_id == incident.scan_id).first()
    is_true_positive = feedback.decision == IncidentStatus.RESOLVED_TRUE_POSITIVE

    active_learning_record = {
        "incident_id": incident.incident_id,
        "scan_id": incident.scan_id,
        "resolved_at": resolved_time.isoformat(),
        "analyst_id": feedback.analyst_id,
        "analyst_notes": feedback.analyst_notes,
        "ground_truth_label": 1 if is_true_positive else 0,
        "analyst_assigned_verdict": feedback.corrected_risk_label or ("MALICIOUS" if is_true_positive else "BENIGN"),
        "original_prediction": {
            "model_risk_score": scan_row.risk_score if scan_row else None,
            "predicted_verdict": scan_row.verdict if scan_row else None,
        },
        "feature_vector": scan_row.raw_feature_vector if scan_row else {},
        "analyzed_text_sample": (
            f"{scan_row.title or ''}. {scan_row.description or ''}. {scan_row.ocr_full_text or ''}".strip()
            if scan_row
            else ""
        ),
    }

    try:
        with open(FEEDBACK_DATASET_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(active_learning_record) + "\n")
    except Exception as e:
        print(f"[-] Failed to append to feedback dataset: {e}")

    db.commit()
    db.refresh(incident)

    return SecurityIncident(
        incident_id=incident.incident_id,
        scan_id=incident.scan_id,
        timestamp=incident.created_at.isoformat(),
        pin_url=incident.pin_url,
        verdict=incident.verdict,
        risk_score=incident.risk_score,
        risk_level=incident.risk_level,
        mitre_tags=incident.mitre_tags or [],
        analyst_review_status=IncidentStatus(incident.analyst_review_status),
        analyst_id=incident.analyst_id,
        analyst_notes=incident.analyst_notes,
        resolved_at=incident.resolved_at.isoformat() if incident.resolved_at else None,
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)