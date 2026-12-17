import json
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional
import lightgbm as lgb
import numpy as np
import pandas as pd
import shap
import os
from pathlib import Path

PERSISTENT_MODEL_PATH = Path("pinguard_lgbm_model.txt")
@dataclass
class RiskFactorExplanation:
    feature_name: str
    feature_value: Any
    risk_impact_points: float
    description: str


@dataclass
class SecurityVerdict:
    risk_score: float
    risk_level: str
    verdict: str
    base_expected_score: float
    top_explanations: List[RiskFactorExplanation]
    raw_feature_vector: Dict[str, Any]


class PinGuardScoringEngine:
    FEATURE_COLUMNS = [
        "nlp_scam_score",
        "heuristic_flag_count",
        "has_urgency",
        "has_reward_lure",
        "has_security_spoof",
        "domain_age_days",
        "is_newly_registered",
        "ssl_valid",
        "vt_malicious_count",
        "vt_suspicious_count",
        "redirect_hops_count",
        "is_brand_impersonation",
        "has_credential_harvesting",
        "has_credit_card_harvesting",
    ]

    def __init__(self):
        self.model = self._bootstrap_or_load_model()
        self.explainer = shap.TreeExplainer(self.model)

    def _bootstrap_or_load_model(self) -> lgb.LGBMRegressor:
        np.random.seed(42)
        n_samples = 500

        nlp_scam = np.random.uniform(0, 100, n_samples)
        heuristics = np.random.poisson(lam=1.0, size=n_samples)
        urgency = np.random.binomial(1, 0.3, n_samples)
        reward = np.random.binomial(1, 0.3, n_samples)
        spoof = np.random.binomial(1, 0.2, n_samples)
        age = np.random.exponential(scale=300, size=n_samples)
        newly_reg = (age < 30).astype(int)
        ssl = np.random.binomial(1, 0.85, n_samples)
        vt_mal = np.random.poisson(lam=0.4, size=n_samples)
        vt_susp = np.random.poisson(lam=0.5, size=n_samples)
        hops = np.random.geometric(p=0.6, size=n_samples)
        brand_impersonation = np.random.binomial(1, 0.15, n_samples)
        cred_harvest = np.random.binomial(1, 0.12, n_samples)
        cc_harvest = np.random.binomial(1, 0.08, n_samples)

        X = pd.DataFrame(
            {
                "nlp_scam_score": nlp_scam,
                "heuristic_flag_count": heuristics,
                "has_urgency": urgency,
                "has_reward_lure": reward,
                "has_security_spoof": spoof,
                "domain_age_days": age,
                "is_newly_registered": newly_reg,
                "ssl_valid": ssl,
                "vt_malicious_count": vt_mal,
                "vt_suspicious_count": vt_susp,
                "redirect_hops_count": hops,
                "is_brand_impersonation": brand_impersonation,
                "has_credential_harvesting": cred_harvest,
                "has_credit_card_harvesting": cc_harvest,
            }
        )

        y = (
            (X["nlp_scam_score"] * 0.20)
            + (X["heuristic_flag_count"] * 4.0)
            + (X["is_newly_registered"] * 18.0)
            + ((1 - X["ssl_valid"]) * 15.0)
            + (np.clip(X["vt_malicious_count"], 0, 5) * 10.0)
            + (np.clip(X["vt_suspicious_count"], 0, 5) * 5.0)
            + (np.clip(X["redirect_hops_count"] - 1, 0, 5) * 3.0)
            + (X["is_brand_impersonation"] * 30.0)
            + (X["has_credential_harvesting"] * 35.0)
            + (X["has_credit_card_harvesting"] * 45.0)
        )
        y = np.clip(y + np.random.normal(0, 2, n_samples), 0, 100)

        regressor = lgb.LGBMRegressor(
            n_estimators=70,
            learning_rate=0.07,
            max_depth=5,
            num_leaves=20,
            random_state=42,
            verbosity=-1,
        )

        # Check if an offline retrained model exists on disk
        if PERSISTENT_MODEL_PATH.exists():
            print(f"[+] PinGuardScoringEngine: Loading trained weights from '{PERSISTENT_MODEL_PATH}'")
            booster = lgb.Booster(model_file=str(PERSISTENT_MODEL_PATH))
            regressor._Booster = booster
            regressor.fitted_ = True
            return regressor

        print("[*] PinGuardScoringEngine: No saved weights file found. Initializing bootstrap weights...")
        # ... (synthetic generation code stays here) ...
        regressor.fit(X, y)
        
        # Save initial bootstrap weights so future retraining has a file to update
        regressor.booster_.save_model(str(PERSISTENT_MODEL_PATH))
        return regressor

    def extract_feature_vector(
        self,
        nlp_result: Dict[str, Any],
        url_report: Dict[str, Any],
        redirect_chain: List[str],
        brand_report: Optional[Dict[str, Any]] = None,
        sandbox_report: Optional[Dict[str, Any]] = None,
    ) -> pd.DataFrame:
        matched = nlp_result.get("matched_heuristics", [])
        age = url_report.get("domain_age_days")
        clean_age = float(age) if age is not None else 365.0

        is_impersonating = 1 if brand_report and brand_report.get("is_impersonation") else 0
        has_cred = 1 if sandbox_report and sandbox_report.get("has_password_field") else 0
        has_cc = 1 if sandbox_report and sandbox_report.get("has_credit_card_field") else 0

        row = {
            "nlp_scam_score": float(nlp_result.get("scam_risk_score", 0.0)),
            "heuristic_flag_count": int(len(matched)),
            "has_urgency": int(1 if "FALSE_URGENCY" in matched else 0),
            "has_reward_lure": int(1 if "GIVEAWAY_REWARD" in matched else 0),
            "has_security_spoof": int(1 if "SECURITY_SPOOF" in matched else 0),
            "domain_age_days": float(clean_age),
            "is_newly_registered": int(1 if url_report.get("is_newly_registered") else 0),
            "ssl_valid": int(1 if url_report.get("ssl_valid") else 0),
            "vt_malicious_count": int(url_report.get("vt_malicious_count", 0)),
            "vt_suspicious_count": int(url_report.get("vt_suspicious_count", 0)),
            "redirect_hops_count": int(max(len(redirect_chain), 1)),
            "is_brand_impersonation": int(is_impersonating),
            "has_credential_harvesting": int(has_cred),
            "has_credit_card_harvesting": int(has_cc),
        }
        return pd.DataFrame([row], columns=self.FEATURE_COLUMNS)

    def _get_human_description(
        self, feature_name: str, feature_value: Any, impact: float
    ) -> str:
        direction = "increased" if impact > 0 else "reduced"
        abs_impact = abs(round(impact, 1))

        narratives = {
            "has_credit_card_harvesting": (
                f"Live credit card or payment capture fields detected on landing page ({direction} risk by {abs_impact} pts)"
                if feature_value == 1 else ""
            ),
            "has_credential_harvesting": (
                f"Password or credential input fields detected on landing page ({direction} risk by {abs_impact} pts)"
                if feature_value == 1 else ""
            ),
            "is_brand_impersonation": (
                f"Visual brand trademark mismatch detected ({direction} risk by {abs_impact} pts)"
                if feature_value == 1 else ""
            ),
            "nlp_scam_score": f"Text content scored {feature_value}/100 for phishing cues ({direction} risk by {abs_impact} pts)",
            "is_newly_registered": (
                f"Domain is under 30 days old ({direction} risk by {abs_impact} pts)"
                if feature_value == 1 else ""
            ),
            "vt_malicious_count": f"{feature_value} security vendors flagged domain as malicious ({direction} risk by {abs_impact} pts)",
            "vt_suspicious_count": f"{feature_value} vendors flagged domain as suspicious ({direction} risk by {abs_impact} pts)",
            "ssl_valid": (
                f"Missing or untrusted SSL certificate ({direction} risk by {abs_impact} pts)"
                if feature_value == 0 else ""
            ),
            "has_reward_lure": f"Pin promises prizes or financial rewards ({direction} risk by {abs_impact} pts)",
            "has_urgency": f"Pin uses artificial time pressure tactics ({direction} risk by {abs_impact} pts)",
            "redirect_hops_count": f"Link traversed {feature_value} redirect hops ({direction} risk by {abs_impact} pts)",
        }
        return narratives.get(
            feature_name,
            f"Feature {feature_name} = {feature_value} ({direction} risk by {abs_impact} pts)",
        )

    def evaluate(
        self,
        nlp_result: Dict[str, Any],
        url_report: Dict[str, Any],
        redirect_chain: Optional[List[str]] = None,
        brand_report: Optional[Dict[str, Any]] = None,
        sandbox_report: Optional[Dict[str, Any]] = None,
    ) -> SecurityVerdict:
        chain = redirect_chain or []
        df_features = self.extract_feature_vector(
            nlp_result, url_report, chain, brand_report, sandbox_report
        )

        pred_raw = self.model.predict(df_features)[0]
        final_score = float(np.clip(round(float(pred_raw), 1), 0.0, 100.0))

        shap_values = self.explainer.shap_values(df_features)
        if isinstance(shap_values, list):
            sv = shap_values[0][0]
        elif len(shap_values.shape) == 2:
            sv = shap_values[0]
        else:
            sv = shap_values

        base_val = (
            float(self.explainer.expected_value[0])
            if isinstance(self.explainer.expected_value, (list, np.ndarray))
            else float(self.explainer.expected_value)
        )

        explanations = []
        for feat_name, impact in zip(self.FEATURE_COLUMNS, sv):
            raw_val = df_features[feat_name].iloc[0]
            py_val = raw_val.item() if hasattr(raw_val, "item") else raw_val

            if abs(float(impact)) >= 0.8:
                desc = self._get_human_description(feat_name, py_val, float(impact))
                if desc:
                    explanations.append(
                        RiskFactorExplanation(
                            feature_name=str(feat_name),
                            feature_value=py_val,
                            risk_impact_points=round(float(impact), 2),
                            description=desc,
                        )
                    )

        explanations.sort(key=lambda x: abs(x.risk_impact_points), reverse=True)

        if final_score >= 80.0:
            level, verdict = "CRITICAL", "MALICIOUS"
        elif final_score >= 60.0:
            level, verdict = "HIGH", "MALICIOUS"
        elif final_score >= 35.0:
            level, verdict = "MEDIUM", "SUSPICIOUS"
        else:
            level, verdict = "LOW", "BENIGN"

        raw_features = {
            k: (v.item() if hasattr(v, "item") else v)
            for k, v in df_features.iloc[0].to_dict().items()
        }

        return SecurityVerdict(
            risk_score=final_score,
            risk_level=level,
            verdict=verdict,
            base_expected_score=round(base_val, 1),
            top_explanations=explanations,
            raw_feature_vector=raw_features,
        )