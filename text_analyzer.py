import re
from dataclasses import dataclass
from typing import List, Dict, Any
from transformers import pipeline


@dataclass
class TextAnalysisResult:
    scam_risk_score: float  # 0 to 100
    classification_label: str
    confidence: float
    matched_heuristics: List[str]
    analyzed_text: str


class PinTextAnalyzer:
    def __init__(self, model_name: str = "eduardocastellon/roberta-phishing-email-detector"):
        """
        Initializes the NLP classifier with a RoBERTa model fine-tuned
        for phishing/scam detection.
        """
        print(f"[*] Loading NLP model: {model_name}...")
        self.classifier = pipeline(
            "text-classification",
            model=model_name,
            truncation=True,
            max_length=512
        )

        # High-risk social engineering triggers common on Pinterest scams
        self.scam_patterns = {
            "GIVEAWAY_REWARD": r"(free gift card|claim your prize|winner|reward points|cash app giveaway|\$500 gift|claim now)",
            "FALSE_URGENCY": r"(act fast|expires today|limited time offer|urgent|immediately|last chance)",
            "SECURITY_SPOOF": r"(account suspended|verify your identity|unauthorized access|password reset|security alert)",
            "CRYPTO_SCAM": r"(crypto investment|guaranteed returns|bitcoin doubling|passive income bot|web3 air drop)"
        }

    def _check_heuristic_patterns(self, text: str) -> List[str]:
        """Identifies suspicious trigger phrases using regex patterns."""
        matches = []
        lower_text = text.lower()
        for category, pattern in self.scam_patterns.items():
            if re.search(pattern, lower_text):
                matches.append(category)
        return matches

    def analyze(self, title: str = "", description: str = "", ocr_text: str = "") -> TextAnalysisResult:
        """
        Aggregates all text channels from the Pin, calculates model confidence,
        and factors in matched heuristics to produce a score.
        """
        # Combine visible text with higher priority given to text hidden in the graphic
        combined_text = f"{title or ''}. {description or ''}. {ocr_text or ''}".strip()
        
        if not combined_text:
            return TextAnalysisResult(
                scam_risk_score=0.0,
                classification_label="BENIGN",
                confidence=0.0,
                matched_heuristics=[],
                analyzed_text=""
            )

        # 1. Neural model inference
        prediction = self.classifier(combined_text)[0]
        label = prediction["label"].upper()
        confidence = float(prediction["score"])

        # 2. Rule-based heuristic verification
        matched_flags = self._check_heuristic_patterns(combined_text)

        # 3. Base score calculation
        # If the model marks it as phishing/spam, base score scales with confidence
        if "PHISHING" in label or "SPAM" in label or "LABEL_1" in label:
            base_score = confidence * 70
        else:
            base_score = (1.0 - confidence) * 30

        # 4. Add weight for active heuristic violations
        heuristic_penalty = len(matched_flags) * 15.0
        final_risk_score = min(round(base_score + heuristic_penalty, 2), 100.0)

        return TextAnalysisResult(
            scam_risk_score=final_risk_score,
            classification_label=label,
            confidence=round(confidence, 4),
            matched_heuristics=matched_flags,
            analyzed_text=combined_text
        )


if __name__ == "__main__":
    analyzer = PinTextAnalyzer()

    # Test Case 1: Scam Pin with lure text in description & OCR
    sample_title = "Shein $750 Gift Card Available Today!"
    sample_desc = "Get your exclusive promotional voucher. Limited time offer."
    sample_ocr = "CLICK THE LINK BELOW TO CLAIM NOW. ENTER YOUR EMAIL FOR VERIFICATION."

    result = analyzer.analyze(sample_title, sample_desc, sample_ocr)
    
    print("\n--- ANALYSIS RESULT ---")
    print(f"Scam Risk Score:     {result.scam_risk_score}/100")
    print(f"Model Label:         {result.classification_label} (Confidence: {result.confidence})")
    print(f"Flagged Patterns:    {result.matched_heuristics}")
    print(f"Analyzed Content:    {result.analyzed_text}")