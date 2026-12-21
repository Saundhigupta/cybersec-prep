#!/usr/bin/env python3
"""Train a lightweight TF-IDF + Logistic Regression phishing text classifier."""

from __future__ import annotations

from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

# Small starter dataset (label: 1 = phishing/lure, 0 = benign)
SAMPLES: list[tuple[str, int]] = [
    ("URGENT: Your account has been suspended. Verify your password immediately within 24 hours.", 1),
    ("Unusual sign-in activity detected. Click here to confirm your identity or lose access.", 1),
    ("Cancel your order immediately by logging in at this link if you did not authorize it.", 1),
    ("Track your package now. Delivery failed due to unpaid customs fee. Pay via link.", 1),
    ("Action required: Your mailbox quota is full. Re-authenticate now to keep receiving email.", 1),
    ("Hi, are you at your desk? I need you to urgently purchase 5 gift cards for a client.", 1),
    ("Updated invoice attached. Please process the wire transfer to the new bank account today.", 1),
    ("Dear customer, we locked your billing profile. Update card details immediately.", 1),
    ("Security alert: password expires today. Keep your current password using the portal link.", 1),
    ("You have a pending payroll document. Sign in with your work credentials to download.", 1),
    ("A third-party OAuth application has been added to your GitHub account. Review settings if needed.", 0),
    ("Hi team, attached are the meeting notes from today's standup and action items for Friday.", 0),
    ("Reminder: Your dentist appointment is scheduled for Thursday at 10:30 AM.", 0),
    ("Thanks for submitting your pull request. I left two minor comments on the parser module.", 0),
    ("Your monthly library newsletter is here with upcoming workshops and new book arrivals.", 0),
    ("Here is the draft agenda for next week's project sync. Let me know if you want to add topics.", 0),
    ("Receipt for your coffee order #4821. No action is required on your part.", 0),
    ("Campus announcement: semester exam timetable has been published on the student portal.", 0),
    ("Hey, are we still on for the group practice session tomorrow evening at 6?", 0),
    ("Weekly digest: 3 new issues were opened in your repository this week.", 0),
]

MODEL_PATH = Path(__file__).parent / "model.joblib"


def main() -> None:
    texts = [t for t, _ in SAMPLES]
    labels = [y for _, y in SAMPLES]

    x_train, x_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.3, random_state=42, stratify=labels
    )

    pipeline = Pipeline(
        [
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, stop_words="english")),
            ("clf", LogisticRegression(C=2.0, max_iter=1000)),
        ]
    )

    pipeline.fit(x_train, y_train)
    preds = pipeline.predict(x_test)
    print("Holdout evaluation (starter corpus):")
    print(classification_report(y_test, preds, target_names=["benign", "phish"]))

    # Fit on full starter corpus before saving
    pipeline.fit(texts, labels)
    joblib.dump(pipeline, MODEL_PATH)
    print(f"Saved model to: {MODEL_PATH}")

    # Show top weighted features for interpretability
    vec = pipeline.named_steps["tfidf"]
    clf = pipeline.named_steps["clf"]
    feature_names = vec.get_feature_names_out()
    coefs = clf.coef_[0]
    top_phish = sorted(zip(coefs, feature_names), reverse=True)[:8]
    print("Top phishing-weighted terms:", ", ".join(f"{term} ({w:.2f})" for w, term in top_phish))


if __name__ == "__main__":
    main()
