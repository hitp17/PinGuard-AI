import base64
import os
import re
import uuid
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError, sync_playwright


@dataclass
class LandingPageEvidence:
    final_url: str
    page_title: str
    has_password_field: bool
    has_credit_card_field: bool
    has_identity_harvesting_form: bool
    has_suspicious_iframe: bool
    detected_form_types: List[str]
    screenshot_path: Optional[str]
    screenshot_base64: Optional[str]
    dom_text_snippet: str
    sandbox_risk_penalty: float  # 0.0 to 100.0
    threat_indicators: List[str]


class DynamicLandingSandbox:
    def __init__(self, screenshot_dir: str = "sandbox_artifacts"):
        self.screenshot_dir = screenshot_dir
        os.makedirs(self.screenshot_dir, exist_ok=True)

    def analyze(self, target_url: str, timeout_ms: int = 15000) -> LandingPageEvidence:
        """
        Spins up an isolated headless context, loads the untrusted URL, snapshots the viewport,
        and analyzes the rendered DOM for harvesting elements.
        """
        if not target_url or not target_url.startswith(("http://", "https://")):
            return LandingPageEvidence(
                final_url=target_url or "",
                page_title="",
                has_password_field=False,
                has_credit_card_field=False,
                has_identity_harvesting_form=False,
                has_suspicious_iframe=False,
                detected_form_types=[],
                screenshot_path=None,
                screenshot_base64=None,
                dom_text_snippet="",
                sandbox_risk_penalty=0.0,
                threat_indicators=["INVALID_OR_MISSING_URL"],
            )

        indicators: List[str] = []
        form_types: List[str] = []
        screenshot_path = None
        screenshot_b64 = None

        has_password = False
        has_credit_card = False
        has_identity_form = False
        has_iframe = False
        title = ""
        dom_snippet = ""
        resolved_url = target_url

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    headless=True,
                    args=[
                        "--no-sandbox",
                        "--disable-setuid-sandbox",
                        "--disable-dev-shm-usage",
                        "--disable-gpu",
                    ],
                )
                # Anti-bot fingerprint masking context
                context = browser.new_context(
                    user_agent=(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/124.0.0.0 Safari/537.36"
                    ),
                    viewport={"width": 1280, "height": 800},
                    ignore_https_errors=True,
                )

                page = context.new_page()

                # Block intrusive telemetry / web-sockets to reduce hang-times
                page.route(
                    "**/*",
                    lambda route: (
                        route.abort()
                        if route.request.resource_type in ["media", "font"]
                        else route.continue_()
                    ),
                )

                try:
                    response = page.goto(
                        target_url, wait_until="domcontentloaded", timeout=timeout_ms
                    )
                    page.wait_for_timeout(2000)  # Allow JS hydration / redirects
                    resolved_url = page.url
                    title = page.title() or ""
                except PlaywrightTimeoutError:
                    indicators.append("LANDING_PAGE_NAVIGATION_TIMEOUT")
                    resolved_url = page.url or target_url
                except Exception as e:
                    indicators.append(f"NAVIGATION_ERROR: {str(e)[:40]}")

                # 1. Full-Page Screenshot Evidence Capture
                try:
                    shot_id = f"snap_{uuid.uuid4().hex[:8]}.png"
                    screenshot_path = os.path.join(self.screenshot_dir, shot_id)
                    shot_bytes = page.screenshot(full_page=True, type="png")
                    with open(screenshot_path, "wb") as f:
                        f.write(shot_bytes)
                    screenshot_b64 = base64.b64encode(shot_bytes).decode("utf-8")
                except Exception as e:
                    indicators.append(f"SCREENSHOT_FAILED: {str(e)[:30]}")

                # 2. Extract DOM Inner Text Sample
                try:
                    body_text = page.inner_text("body")
                    clean_text = " ".join(body_text.split())
                    dom_snippet = clean_text[:600]
                except Exception:
                    dom_snippet = ""

                # 3. DOM Heuristics & Form Introspection
                # A. Password Inputs
                passwords = page.locator('input[type="password"]')
                if passwords.count() > 0:
                    has_password = True
                    form_types.append("CREDENTIAL_LOGIN_FORM")
                    indicators.append("CREDENTIAL_HARVESTER_PASSWORD_INPUT")

                # B. Payment & Credit Card Fields
                cc_patterns = [
                    'input[name*="card"]',
                    'input[id*="card"]',
                    'input[autocomplete*="cc-number"]',
                    'input[name*="cvv"]',
                    'input[id*="cvv"]',
                    'input[name*="security_code"]',
                    'input[placeholder*="Card Number"]',
                ]
                for sel in cc_patterns:
                    if page.locator(sel).count() > 0:
                        has_credit_card = True
                        form_types.append("CREDIT_CARD_HARVEST_FORM")
                        indicators.append("PAYMENT_CARD_HARVESTING_FIELD")
                        break

                # C. Personal Identity / PII Fields
                pii_patterns = [
                    'input[name*="ssn"]',
                    'input[id*="ssn"]',
                    'input[name*="tax"]',
                    'input[name*="dob"]',
                    'input[autocomplete*="bday"]',
                ]
                for sel in pii_patterns:
                    if page.locator(sel).count() > 0:
                        has_identity_form = True
                        form_types.append("PII_HARVEST_FORM")
                        indicators.append("IDENTITY_PII_EXTRACTION_FIELD")
                        break

                # D. Suspicious Hidden / Fullscreen Iframes
                iframes = page.locator("iframe")
                if iframes.count() > 0:
                    has_iframe = True
                    indicators.append(f"EMBEDDED_IFRAMES_COUNT_{iframes.count()}")

                context.close()
                browser.close()

        except Exception as general_err:
            indicators.append(f"SANDBOX_CONTAINER_FAULT: {str(general_err)[:40]}")

        # 4. Risk Penalty Calculation
        penalty = 0.0
        if has_credit_card:
            penalty += 45.0
        if has_password:
            penalty += 35.0
        if has_identity_form:
            penalty += 25.0
        if has_iframe:
            penalty += 10.0

        return LandingPageEvidence(
            final_url=resolved_url,
            page_title=title,
            has_password_field=has_password,
            has_credit_card_field=has_credit_card,
            has_identity_harvesting_form=has_identity_form,
            has_suspicious_iframe=has_iframe,
            detected_form_types=list(set(form_types)),
            screenshot_path=screenshot_path,
            screenshot_base64=screenshot_b64,
            dom_text_snippet=dom_snippet,
            sandbox_risk_penalty=min(penalty, 100.0),
            threat_indicators=indicators,
        )


if __name__ == "__main__":
    sandbox = DynamicLandingSandbox()
    test_target = "https://example.com"
    print(f"[*] Running sandbox on {test_target}...")
    evidence = sandbox.analyze(test_target)
    print("\n--- SANDBOX EVIDENCE ---")
    print(f"Resolved URL:   {evidence.final_url}")
    print(f"Title:          {evidence.page_title}")
    print(f"Forms Detected: {evidence.detected_form_types}")
    print(f"Indicators:     {evidence.threat_indicators}")
    print(f"Penalty:        +{evidence.sandbox_risk_penalty} pts")
    if evidence.screenshot_path:
        print(f"Snapshot Saved: {evidence.screenshot_path}")