from flask import Flask, render_template, request
from pathlib import Path
from urllib.parse import urlparse
import sqlite3
import joblib
import re

# ==========================================
# 1. APPLICATION CONFIGURATION
# ==========================================

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "model" / "scam_model.pkl"
DATABASE_PATH = BASE_DIR / "scamshield.db"

model = joblib.load(MODEL_PATH)

# Compatibility workaround for a LogisticRegression model loaded with
# scikit-learn versions where the multi_class attribute is no longer set.
# This adds the missing legacy attribute without changing the trained model.
try:
    classifier = model.named_steps.get("classifier")
    if classifier is not None and not hasattr(classifier, "multi_class"):
        classifier.multi_class = "auto"
except (AttributeError, KeyError, TypeError):
    pass


# ==========================================
# 2. SUSPICIOUS INDICATORS
# ==========================================

SUSPICIOUS_PATTERNS = {
    "Urgent language": [
        "urgent", "immediately", "act now",
        "within 24 hours", "limited time"
    ],
    "Account threats": [
        "account blocked", "account suspended",
        "will be blocked", "will be suspended",
        "kyc expired", "account locked"
    ],
    "Credential requests": [
        "share your otp", "enter your otp",
        "password", "bank details",
        "verify your account", "verify your otp",
        "pin number"
    ],
    "Prize and reward claims": [
        "lottery", "you have won", "won a prize",
        "free gift", "claim now", "cash prize"
    ],
    "Payment pressure": [
        "send money", "double your money",
        "pay immediately", "transfer money"
    ]
}


# ==========================================
# 3. DATABASE
# ==========================================

def get_db():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with get_db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                prediction TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                indicators_count INTEGER NOT NULL,
                urls_count INTEGER NOT NULL,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)


init_db()


# ==========================================
# 4. URL EXTRACTION
# ==========================================

def extract_urls(message):
    pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'

    found_urls = re.findall(
        pattern, message, flags=re.IGNORECASE
    )

    return [
        url.rstrip(".,!?;:)")
        for url in found_urls
    ]


# ==========================================
# 5. URL PATTERN ANALYSIS
# ==========================================

def analyze_url(url):
    reasons = []
    candidate = url

    if candidate.lower().startswith("www."):
        candidate = "http://" + candidate

    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname or ""
    except ValueError:
        return ["URL format could not be parsed."]

    lower_url = url.lower()

    if parsed.scheme.lower() == "http":
        reasons.append(
            "Uses HTTP instead of encrypted HTTPS."
        )

    if re.fullmatch(
        r"\d{1,3}(?:\.\d{1,3}){3}", hostname
    ):
        reasons.append(
            "Uses an IP address instead of a domain name."
        )

    if "@" in parsed.netloc:
        reasons.append(
            "Contains an @ symbol in the URL authority."
        )

    shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly"
    ]

    if hostname.lower() in shorteners:
        reasons.append(
            "Uses a URL shortener; the destination is hidden."
        )

    suspicious_url_words = [
        "verify", "login", "claim",
        "update-account", "free-prize"
    ]

    if any(word in lower_url for word in suspicious_url_words):
        reasons.append(
            "Contains a keyword commonly used in suspicious links."
        )

    return reasons


# ==========================================
# 6. MESSAGE ANALYSIS
# ==========================================

def analyze_message(message):

    prediction = model.predict([message])[0]

    probabilities = model.predict_proba([message])[0]
    classes = list(model.classes_)

    scam_probability = float(
        probabilities[classes.index("scam")]
    )

    lower_message = message.lower()
    indicators = []

    for category, phrases in SUSPICIOUS_PATTERNS.items():
        matched_phrases = [
            phrase for phrase in phrases
            if phrase in lower_message
        ]

        if matched_phrases:
            indicators.append({
                "category": category,
                "matches": matched_phrases
            })

    urls = extract_urls(message)
    url_findings = []

    for url in urls:
        url_findings.append({
            "url": url,
            "reasons": analyze_url(url)
        })

    # Prototype heuristic score, not a calibrated probability
    model_component = scam_probability * 60
    indicator_component = min(len(indicators) * 8, 24)

    url_component = min(
        sum(len(item["reasons"]) for item in url_findings) * 8,
        24
    )

    risk_score = round(min(
        model_component + indicator_component + url_component,
        100
    ))

    if risk_score < 25:
        risk_level = "Low"
    elif risk_score < 50:
        risk_level = "Medium"
    elif risk_score < 75:
        risk_level = "High"
    else:
        risk_level = "Critical"

    if (
        prediction == "scam"
        or risk_score >= 50
        or len(indicators) >= 2
        or any(item["reasons"] for item in url_findings)
    ):
        result = "Potential Scam Detected"
        status = "scam"

        recommendation = [
            "Do not click suspicious links.",
            "Never share OTPs, passwords or banking PINs.",
            "Verify the sender using an official contact method.",
            "Do not transfer money under pressure."
        ]
    else:
        result = "No Strong Scam Signals Detected"
        status = "safe"

        recommendation = [
            "Stay alert when receiving unexpected messages.",
            "Never share OTPs or passwords.",
            "Verify unusual payment requests independently."
        ]

    return {
        "prediction": status,
        "result": result,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "urls": urls,
        "url_findings": url_findings,
        "recommendation": recommendation
    }


# ==========================================
# 7. SAVE SCAN HISTORY
# ==========================================

def save_scan(analysis):
    with get_db() as connection:
        connection.execute("""
            INSERT INTO scan_history (
                prediction,
                risk_score,
                risk_level,
                indicators_count,
                urls_count
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            analysis["prediction"],
            analysis["risk_score"],
            analysis["risk_level"],
            len(analysis["indicators"]),
            len(analysis["urls"])
        ))


# ==========================================
# 8. DASHBOARD + ANALYTICS DATA
# ==========================================

@app.route("/", methods=["GET", "POST"])
def home():

    analysis = None
    message = ""

    if request.method == "POST":
        message = request.form.get("message", "").strip()

        if message:
            message = message[:5000]
            analysis = analyze_message(message)
            save_scan(analysis)

    with get_db() as connection:

        stats = connection.execute("""
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN prediction = 'scam'
                    THEN 1 ELSE 0 END) AS scam_count,
                SUM(CASE WHEN prediction = 'safe'
                    THEN 1 ELSE 0 END) AS safe_count,
                ROUND(AVG(risk_score), 1) AS average_risk
            FROM scan_history
        """).fetchone()

        history = connection.execute("""
            SELECT id, prediction, risk_score,
                   risk_level, scanned_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

        # Risk-level distribution across all saved scans
        risk_rows = connection.execute("""
            SELECT risk_level, COUNT(*) AS total
            FROM scan_history
            GROUP BY risk_level
        """).fetchall()

    dashboard_stats = {
        "total_scans": stats["total_scans"] or 0,
        "scam_count": stats["scam_count"] or 0,
        "safe_count": stats["safe_count"] or 0,
        "average_risk": stats["average_risk"] or 0
    }

    # Data passed to the frontend charts
    risk_counts = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Critical": 0
    }

    for row in risk_rows:
        if row["risk_level"] in risk_counts:
            risk_counts[row["risk_level"]] = row["total"]

    classification_chart = [
        dashboard_stats["scam_count"],
        dashboard_stats["safe_count"]
    ]

    risk_chart = [
        risk_counts["Low"],
        risk_counts["Medium"],
        risk_counts["High"],
        risk_counts["Critical"]
    ]

    return render_template(
        "index.html",
        analysis=analysis,
        message=message,
        stats=dashboard_stats,
        history=history,
        classification_chart=classification_chart,
        risk_chart=risk_chart
    )


# ==========================================
# 9. CLEAR SCAN HISTORY
# ==========================================

@app.route("/clear-history", methods=["POST"])
def clear_history():
    with get_db() as connection:
        connection.execute("DELETE FROM scan_history")

    return render_template("clear_history.html")

# ==========================================
# 10. ANDROID APP API
# ==========================================

@app.route("/api/analyze", methods=["POST"])
def android_analyze():
    data = request.get_json(silent=True) or {}
    message = data.get("message", "")

    if not isinstance(message, str):
        return {
            "success": False,
            "error": "Message must be text."
        }, 400

    message = message.strip()[:5000]

    if not message:
        return {
            "success": False,
            "error": "Please enter a message to analyze."
        }, 400

    try:
        analysis = analyze_message(message)
        save_scan(analysis)

        return {
            "success": True,
            "message": message,
            "analysis": analysis
        }, 200

    except Exception as e:
        app.logger.exception("Android API analysis failed")
        return {
            "success": False,
            "error": str(e)
        }, 500


# ==========================================
# 11. ANDROID DASHBOARD + SCAN HISTORY API
# ==========================================

@app.route("/api/dashboard", methods=["GET"])
def android_dashboard():
    try:
        with get_db() as connection:
            stats = connection.execute("""
                SELECT
                    COUNT(*) AS total_scans,
                    SUM(CASE WHEN prediction = 'scam' THEN 1 ELSE 0 END) AS scam_count,
                    SUM(CASE WHEN prediction = 'safe' THEN 1 ELSE 0 END) AS safe_count,
                    ROUND(AVG(risk_score), 1) AS average_risk
                FROM scan_history
            """).fetchone()

            risk_rows = connection.execute("""
                SELECT risk_level, COUNT(*) AS total
                FROM scan_history
                GROUP BY risk_level
            """).fetchall()

            history_rows = connection.execute("""
                SELECT id, prediction, risk_score, risk_level, scanned_at
                FROM scan_history
                ORDER BY id DESC
                LIMIT 100
            """).fetchall()

        risk_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        for row in risk_rows:
            level = str(row["risk_level"]).capitalize()
            if level in risk_counts:
                risk_counts[level] = row["total"]

        return {
            "success": True,
            "stats": {
                "total_scans": stats["total_scans"] or 0,
                "scam_count": stats["scam_count"] or 0,
                "safe_count": stats["safe_count"] or 0,
                "average_risk": stats["average_risk"] or 0
            },
            "risk_counts": risk_counts,
            "history": [dict(row) for row in history_rows]
        }, 200

    except Exception:
        app.logger.exception("Android dashboard API failed")
        return {
            "success": False,
            "error": "Unable to load dashboard and scan history."
        }, 500


# ==========================================
# 12. RUN APPLICATION
# ==========================================

if __name__ == "__main__":
    # Allow the Android emulator/phone to reach Flask over the network.
    app.run(host="0.0.0.0", port=5000, debug=True)
