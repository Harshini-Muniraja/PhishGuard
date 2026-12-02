
import joblib
from pathlib import Path
from url_analysis import analyze_email_urls

# Load trained machine-learning files
PROJECT_DIR = Path(__file__).resolve().parent.parent

model = joblib.load(PROJECT_DIR / "models" / "phishing_model.pkl")
vectorizer = joblib.load(PROJECT_DIR / "models" / "tfidf_vectorizer.pkl")


SUSPICIOUS_PHRASES = [
    "verify your account",
    "click here immediately",
    "your account will be suspended",
    "update your password",
    "confirm your identity",
    "claim your prize",
    "urgent action required",
    "you have won",
    "limited time offer",
    "send your bank details",
    "unusual login activity",
    "your account has been compromised",
    "payment information required",
    "your account will be closed",
    "click the link below",
    "reset your password immediately",
    "verify your identity now",
    "congratulations you have been selected",
    "your payment has failed",
    "avoid account suspension"
]


def detect_email(email_text):

    if not isinstance(email_text, str) or not email_text.strip():
        return {
            "classification": "Invalid",
            "risk_score": 0,
            "ml_probability": 0,
            "reasons": ["No email text provided"],
            "urls": []
        }

    # Machine-learning prediction
    email_features = vectorizer.transform([email_text])
    prediction = int(model.predict(email_features)[0])

    probabilities = model.predict_proba(email_features)[0]
    class_index = list(model.classes_).index(1)
    phishing_probability = float(probabilities[class_index])

    # Rule-based analysis
    text = email_text.lower()
    risk_score = 0
    reasons = []

    for phrase in SUSPICIOUS_PHRASES:
        if phrase in text:
            risk_score += 5
            reasons.append(f"Suspicious phrase found: {phrase}")

    url_results = analyze_email_urls(email_text)

    for result in url_results:
        risk_score += result["risk_score"] * 5

        for warning in result["warnings"]:
            reasons.append(f"URL warning: {warning}")

    risk_score = min(risk_score, 100)

    if prediction == 1:
        classification = "Phishing / Spam"
        reasons.insert(0, "Machine-learning model detected phishing/spam patterns")
    else:
        classification = "Likely Legitimate"
        reasons.insert(0, "Machine-learning model classified this email as legitimate")

    if not reasons:
        reasons.append("No suspicious patterns detected by the current rules")

    return {
        "classification": classification,
        "risk_score": risk_score,
        "ml_probability": round(phishing_probability * 100, 2),
        "reasons": reasons,
        "urls": url_results
    }
