#!/usr/bin/env python3
"""
Web Attack ML Classifier
Uses TF-IDF + LogisticRegression to classify HTTP requests:
Normal, SQL Injection, XSS, Path Traversal, Command Injection
"""

import json
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report

TRAINING_DATA = [
    # Normal
    ("GET /index.html", "Normal"),
    ("GET /products?id=12", "Normal"),
    ("POST /login user=analyst", "Normal"),
    ("GET /images/logo.png", "Normal"),
    ("GET /search?q=shoes", "Normal"),
    ("GET /about-us", "Normal"),
    ("POST /contact email=test@example.com", "Normal"),

    # SQL Injection
    ("GET /product.php?id=1' OR '1'='1'--", "SQL Injection"),
    ("GET /product.php?id=1 UNION SELECT username,password FROM users", "SQL Injection"),
    ("GET /item?id=1 AND SLEEP(5)", "SQL Injection"),
    ("GET /login?user=admin'--&pass=x", "SQL Injection"),
    ("GET /news?id=1' OR 1=1#", "SQL Injection"),
    ("GET /user?id=1; DROP TABLE users--", "SQL Injection"),

    # XSS
    ("GET /search?q=<script>alert(1)</script>", "XSS"),
    ("GET /profile?name=<img src=x onerror=alert(1)>", "XSS"),
    ("GET /page?next=javascript:alert(document.cookie)", "XSS"),
    ("GET /comment?text=<svg/onload=alert(1)>", "XSS"),
    ("GET /welcome?u=%3Cscript%3Ealert(1)%3C/script%3E", "XSS"),

    # Path Traversal
    ("GET /../../etc/passwd", "Path Traversal"),
    ("GET /download?file=../../../boot.ini", "Path Traversal"),
    ("GET /view?page=%2e%2e%2f%2e%2e%2fetc%2fshadow", "Path Traversal"),
    ("GET /files/..%2f..%2fwindows%2fwin.ini", "Path Traversal"),

    # Command Injection
    ("GET /admin.php?cmd=;whoami", "Command Injection"),
    ("GET /ping?host=127.0.0.1|id", "Command Injection"),
    ("GET /check?ip=127.0.0.1;cat /etc/passwd", "Command Injection"),
    ("GET /dns?name=$(uname -a)", "Command Injection"),
    ("GET /test?x=`whoami`", "Command Injection"),
]

TEST_DATA = [
    ("GET /product.php?id=1' OR '1'='1'--", "SQL Injection"),
    ("GET /search?q=<script>alert(1)</script>", "XSS"),
    ("GET /../../etc/passwd", "Path Traversal"),
    ("GET /admin.php?cmd=;whoami", "Command Injection"),
    ("GET /index.html", "Normal"),
]


def train_model():
    X_train = [text for text, _ in TRAINING_DATA]
    y_train = [label for _, label in TRAINING_DATA]

    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(token_pattern=r"(?u)\b\w+\b|[^\s\w]")),
        ("clf", LogisticRegression(max_iter=1000))
    ])
    pipeline.fit(X_train, y_train)
    return pipeline


def evaluate_model(model):
    X_test = [text for text, _ in TEST_DATA]
    y_test = [label for _, label in TEST_DATA]
    preds = model.predict(X_test)

    print("=" * 60)
    print(" ML Classifier Evaluation")
    print("=" * 60)
    for (text, actual), pred in zip(TEST_DATA, preds):
        status = "OK" if actual == pred else "MISMATCH"
        print(f"[{status}] {text}")
        print(f"    Actual: {actual} | Predicted: {pred}")
    print("-" * 60)
    print(classification_report(y_test, preds, zero_division=0))


def classify_request(model, request_text):
    pred = model.predict([request_text])[0]
    probs = model.predict_proba([request_text])[0]
    conf = float(max(probs))
    return pred, round(conf, 3)


if __name__ == "__main__":
    model = train_model()
    evaluate_model(model)

    print("=" * 60)
    print(" Interactive ML Classification")
    print("=" * 60)

    sample = "GET /product.php?id=1 UNION SELECT username,password FROM users"
    label, confidence = classify_request(model, sample)
    print(f"Sample request : {sample}")
    print(f"Predicted label: {label} (confidence={confidence})")

    summary = {
        "sample_request": sample,
        "predicted_label": label,
        "confidence": confidence,
        "model": "TF-IDF + LogisticRegression"
    }
    with open("ml_result.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print("[+] Saved ml_result.json")