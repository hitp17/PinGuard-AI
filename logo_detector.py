import io
import os
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import cv2
import numpy as np
from PIL import Image
import requests
import tldextract


@dataclass
class BrandDetectionResult:
    brand_detected: Optional[str]
    confidence_score: float  # 0.0 to 1.0
    bounding_box: Optional[Tuple[int, int, int, int]]  # (x, y, w, h)
    is_impersonation: bool
    risk_score_penalty: float  # 0.0 to 100.0
    evidence_description: str


class BrandLogoDetector:
    # Authoritative primary domains for high-target brands
    TRUSTED_BRAND_DOMAINS: Dict[str, List[str]] = {
        "paypal": ["paypal.com", "paypal-communication.com"],
        "amazon": ["amazon.com", "amzn.to", "amazon.co.uk", "amazon.de"],
        "cashapp": ["cash.app"],
        "shein": ["shein.com", "shein.top"],
        "pinterest": ["pinterest.com", "pin.it"],
        "netflix": ["netflix.com"],
    }

    def __init__(self, templates_dir: str = "brand_templates"):
        self.templates_dir = templates_dir
        self.templates: Dict[str, np.ndarray] = {}
        self._load_or_generate_templates()

    def _load_or_generate_templates(self):
        """
        Loads reference grayscale templates from disk. Generates placeholder
        synthetic templates if the folder is empty so the pipeline runs out-of-the-box.
        """
        os.makedirs(self.templates_dir, exist_ok=True)
        template_files = [
            f for f in os.listdir(self.templates_dir)
            if f.lower().endswith((".png", ".jpg", ".jpeg"))
        ]

        if not template_files:
            print(f"[*] No reference logos found in '{self.templates_dir}'. Generating bootstrap reference logos...")
            self._generate_bootstrap_templates()

        for filename in os.listdir(self.templates_dir):
            if filename.lower().endswith((".png", ".jpg", ".jpeg")):
                brand_name = os.path.splitext(filename)[0].lower()
                filepath = os.path.join(self.templates_dir, filename)
                img = cv2.imread(filepath, cv2.IMREAD_GRAYSCALE)
                if img is not None:
                    self.templates[brand_name] = img

        print(f"[+] Loaded {len(self.templates)} brand reference logos: {list(self.templates.keys())}")

    def _generate_bootstrap_templates(self):
        """Creates basic text-based visual templates for PayPal, Amazon, and CashApp."""
        brands = ["paypal", "amazon", "cashapp", "shein"]
        for brand in brands:
            canvas = np.full((60, 180), 255, dtype=np.uint8)
            cv2.putText(
                canvas,
                brand.upper(),
                (10, 42),
                cv2.FONT_HERSHEY_SIMPLEX,
                1.0,
                0,
                2,
                cv2.LINE_AA,
            )
            cv2.imwrite(os.path.join(self.templates_dir, f"{brand}.png"), canvas)

    def _download_image(self, image_url: str) -> Optional[np.ndarray]:
        """Fetches the Pin image and converts it into a OpenCV BGR numpy array."""
        try:
            resp = requests.get(image_url, timeout=10)
            resp.raise_for_status()
            image = Image.open(io.BytesIO(resp.content)).convert("RGB")
            cv_img = cv2.cvtColor(np.array(image), cv2.COLOR_RGB2BGR)
            return cv_img
        except Exception as e:
            print(f"[-] Failed to fetch image for logo analysis: {e}")
            return None

    def _match_template_multiscale(
        self, gray_target: np.ndarray, template: np.ndarray, threshold: float = 0.75
    ) -> Tuple[float, Optional[Tuple[int, int, int, int]]]:
        """
        Scans across multiple scales (from 40% to 140% scale) using normalized
        cross-correlation to handle responsive pins and varied resolutions.
        """
        best_val = -1.0
        best_box = None
        t_h, t_w = template.shape[:2]

        for scale in np.linspace(0.4, 1.4, 11):
            resized_w = int(t_w * scale)
            resized_h = int(t_h * scale)

            if resized_h >= gray_target.shape[0] or resized_w >= gray_target.shape[1]:
                continue

            scaled_template = cv2.resize(
                template, (resized_w, resized_h), interpolation=cv2.INTER_AREA
            )
            res = cv2.matchTemplate(gray_target, scaled_template, cv2.TM_CCOEFF_NORMED)
            _, max_val, _, max_loc = cv2.minMaxLoc(res)

            if max_val > best_val:
                best_val = max_val
                best_box = (max_loc[0], max_loc[1], resized_w, resized_h)

        if best_val >= threshold:
            return float(best_val), best_box
        return float(best_val), None

    def analyze(self, image_url: str, destination_url: Optional[str]) -> BrandDetectionResult:
        """
        Executes logo localization and evaluates domain authorization.
        """
        if not image_url:
            return BrandDetectionResult(
                brand_detected=None,
                confidence_score=0.0,
                bounding_box=None,
                is_impersonation=False,
                risk_score_penalty=0.0,
                evidence_description="No image URL supplied for visual brand verification."
            )

        cv_img = self._download_image(image_url)
        if cv_img is None:
            return BrandDetectionResult(
                brand_detected=None,
                confidence_score=0.0,
                bounding_box=None,
                is_impersonation=False,
                risk_score_penalty=0.0,
                evidence_description="Image unreachable or decoding failed."
            )

        gray_scene = cv2.cvtColor(cv_img, cv2.COLOR_BGR2GRAY)

        highest_conf = 0.0
        flagged_brand = None
        detected_bbox = None

        for brand_name, tpl in self.templates.items():
            conf, bbox = self._match_template_multiscale(gray_scene, tpl, threshold=0.72)
            if bbox and conf > highest_conf:
                highest_conf = conf
                flagged_brand = brand_name
                detected_bbox = bbox

        if not flagged_brand:
            return BrandDetectionResult(
                brand_detected=None,
                confidence_score=round(highest_conf, 3),
                bounding_box=None,
                is_impersonation=False,
                risk_score_penalty=0.0,
                evidence_description="No known protected commercial trademarks detected in media."
            )

        # Normalize canonical destination domain
        dest_domain = ""
        if destination_url:
            ext = tldextract.extract(destination_url)
            dest_domain = f"{ext.domain}.{ext.suffix}".lower().strip(".")

        authorized_domains = self.TRUSTED_BRAND_DOMAINS.get(flagged_brand, [])
        is_authorized = any(dest_domain == auth or dest_domain.endswith("." + auth) for auth in authorized_domains)

        if not destination_url:
            return BrandDetectionResult(
                brand_detected=flagged_brand,
                confidence_score=round(highest_conf, 3),
                bounding_box=detected_bbox,
                is_impersonation=False,
                risk_score_penalty=0.0,
                evidence_description=f"Identified {flagged_brand.upper()} logo without external outbound link."
            )

        if is_authorized:
            return BrandDetectionResult(
                brand_detected=flagged_brand,
                confidence_score=round(highest_conf, 3),
                bounding_box=detected_bbox,
                is_impersonation=False,
                risk_score_penalty=-10.0,  # Authorized domains reduce risk
                evidence_description=f"Verified: {flagged_brand.upper()} visual mark matches legitimate destination ({dest_domain})."
            )

        # Mismatch detected: Visual Masquerading / Phishing
        penalty = round(min(highest_conf * 45.0, 45.0), 1)
        evidence = (
            f"Visual Masquerading Detected: Protected trademark '{flagged_brand.upper()}' "
            f"rendered in image (confidence: {round(highest_conf, 2)}), but routes to untrusted domain '{dest_domain}'."
        )

        return BrandDetectionResult(
            brand_detected=flagged_brand,
            confidence_score=round(highest_conf, 3),
            bounding_box=detected_bbox,
            is_impersonation=True,
            risk_score_penalty=penalty,
            evidence_description=evidence
        )


if __name__ == "__main__":
    detector = BrandLogoDetector()

    # Create synthetic test canvas with PAYPAL logo
    test_canvas = np.full((300, 400, 3), 245, dtype=np.uint8)
    cv2.putText(test_canvas, "PAYPAL", (80, 150), cv2.FONT_HERSHEY_SIMPLEX, 1.4, (20, 20, 20), 3)
    cv2.imwrite("test_pin.png", test_canvas)

    # Convert local test image to data URL format
    import base64
    with open("test_pin.png", "rb") as f:
        data_uri = "data:image/png;base64," + base64.b64encode(f.read()).decode()

    # Case 1: Logo present, but points to scam domain
    res_spoof = detector.analyze("test_pin.png", destination_url="http://claim-my-giftcards.top/verify")
    print("\n--- TEST: SPOOF DOMAIN ---")
    print(f"Brand:         {res_spoof.brand_detected}")
    print(f"Impersonation: {res_spoof.is_impersonation}")
    print(f"Penalty:       +{res_spoof.risk_score_penalty} pts")
    print(f"Evidence:      {res_spoof.evidence_description}")

    # Case 2: Logo matches authorized destination
    res_legit = detector.analyze("test_pin.png", destination_url="https://www.paypal.com/checkout")
    print("\n--- TEST: LEGIT DOMAIN ---")
    print(f"Brand:         {res_legit.brand_detected}")
    print(f"Impersonation: {res_legit.is_impersonation}")
    print(f"Penalty:       {res_legit.risk_score_penalty} pts")
    print(f"Evidence:      {res_legit.evidence_description}")

    # Cleanup artifacts
    for f in ["test_pin.png"]:
        if os.path.exists(f):
            os.remove(f)