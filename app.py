from flask import Flask, request, jsonify, send_from_directory
import re
import os

app = Flask(__name__, static_folder='.')

# ── Spam detection logic ──────────────────────────────────────────────────────

SPAM_KEYWORDS = [
    "free", "winner", "won", "prize", "congratulations", "click here",
    "urgent", "act now", "limited time", "offer expires", "exclusive deal",
    "make money", "earn cash", "work from home", "guaranteed", "no risk",
    "100% free", "credit card", "debt", "loan", "mortgage", "refinance",
    "viagra", "cialis", "pharmacy", "cheap meds", "prescription",
    "nigerian prince", "transfer funds", "inheritance", "lottery",
    "you have been selected", "dear friend", "unsubscribe", "opt out",
    "buy now", "order now", "special promotion", "discount", "sale",
    "cash bonus", "double your income", "extra income", "passive income",
    "investment opportunity", "stock alert", "penny stocks",
    "verify your account", "confirm your identity", "unusual activity",
    "suspended account", "reset password", "security alert",
    "you are a winner", "claim your prize", "gift card",
]

SPAM_PATTERNS = [
    r'\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b',        # Phone numbers
    r'\$[\d,]+(\.\d{2})?',                          # Dollar amounts
    r'\b(https?://\S+)\b',                           # URLs
    r'[A-Z]{5,}',                                    # Excessive caps
    r'!{2,}',                                         # Multiple exclamation marks
    r'\b(FREE|WINNER|URGENT|GUARANTEED)\b',          # All-caps spam words
]

def analyze_email(subject: str, body: str, sender: str) -> dict:
    text = f"{subject} {body} {sender}".lower()
    full_text = f"{subject} {body} {sender}"

    score = 0
    flags = []

    # ── Keyword matching ──
    keyword_hits = []
    for kw in SPAM_KEYWORDS:
        if kw in text:
            keyword_hits.append(kw)
            score += 8
    if keyword_hits:
        flags.append({
            "category": "Spam Keywords",
            "detail": f"Found {len(keyword_hits)} spam keyword(s): {', '.join(keyword_hits[:5])}{'...' if len(keyword_hits) > 5 else ''}",
            "severity": "high" if len(keyword_hits) > 3 else "medium"
        })

    # ── Pattern matching ──
    for pattern in SPAM_PATTERNS:
        matches = re.findall(pattern, full_text)
        if matches:
            if r'\$' in pattern:
                score += 10
                flags.append({"category": "Suspicious Amounts", "detail": f"Contains dollar amounts: {', '.join(matches[:3])}", "severity": "medium"})
            elif r'[A-Z]{5,}' in pattern:
                score += 5
                flags.append({"category": "Excessive Caps", "detail": "Message uses excessive capital letters", "severity": "low"})
            elif r'!{2,}' in pattern:
                score += 5
                flags.append({"category": "Punctuation Abuse", "detail": "Multiple exclamation marks detected", "severity": "low"})
            elif r'https?' in pattern:
                score += 6
                flags.append({"category": "Suspicious Links", "detail": f"Contains {len(matches)} URL(s)", "severity": "medium"})

    # ── Sender checks ──
    if sender:
        if not re.search(r'@[\w.-]+\.\w+', sender):
            score += 15
            flags.append({"category": "Invalid Sender", "detail": "Sender email address appears malformed", "severity": "high"})
        suspicious_domains = ['tempmail', 'mailinator', 'guerrillamail', 'throwaway', 'disposable', 'yopmail']
        for domain in suspicious_domains:
            if domain in sender.lower():
                score += 20
                flags.append({"category": "Disposable Email", "detail": f"Sender uses a known temporary email service", "severity": "high"})
                break

    # ── Subject line checks ──
    if subject:
        if subject == subject.upper() and len(subject) > 5:
            score += 10
            flags.append({"category": "All-Caps Subject", "detail": "Subject line is entirely in capitals", "severity": "medium"})
        if re.search(r'[£€$¥]{2,}|[!?]{3,}', subject):
            score += 8
            flags.append({"category": "Suspicious Subject", "detail": "Subject contains excessive special characters or currency symbols", "severity": "medium"})

    # ── Body length check ──
    if len(body.strip()) < 20 and len(body.strip()) > 0:
        score += 5
        flags.append({"category": "Very Short Body", "detail": "Unusually brief email body", "severity": "low"})

    # ── Determine verdict ──
    score = min(score, 100)
    if score >= 60:
        verdict = "SPAM"
        confidence = "High" if score >= 80 else "Medium"
    elif score >= 30:
        verdict = "SUSPICIOUS"
        confidence = "Medium"
    else:
        verdict = "SAFE"
        confidence = "High" if score < 15 else "Medium"

    return {
        "score": score,
        "verdict": verdict,
        "confidence": confidence,
        "flags": flags,
        "summary": _build_summary(verdict, score, flags)
    }

def _build_summary(verdict: str, score: int, flags: list) -> str:
    if verdict == "SPAM":
        return f"This email exhibits strong spam characteristics with a risk score of {score}/100. Do not interact with it."
    elif verdict == "SUSPICIOUS":
        return f"This email shows some suspicious traits (score: {score}/100). Proceed with caution."
    else:
        return f"This email appears legitimate (score: {score}/100). No major red flags detected."


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return send_from_directory('.', 'index.html')

@app.route('/style.css')
def css():
    return send_from_directory('.', 'style.css')

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400

    subject = data.get('subject', '').strip()
    body    = data.get('body', '').strip()
    sender  = data.get('sender', '').strip()

    if not subject and not body and not sender:
        return jsonify({"error": "Please provide at least one field"}), 400

    result = analyze_email(subject, body, sender)
    return jsonify(result)


if __name__ == '__main__':
    print("🛡️  Spam Email Detector running at http://localhost:5000")
    app.run(debug=True, port=5000)