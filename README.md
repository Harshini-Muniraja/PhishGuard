# PhishGuard – Intelligent Phishing Email Detection Platform

PhishGuard is a machine-learning-based cybersecurity application designed to identify potentially malicious phishing and spam emails through email content analysis, URL intelligence, and sender email analysis.

## Features

- **Machine Learning Classification:** Uses Logistic Regression and TF-IDF to classify emails.
- **Suspicious Phrase Detection:** Identifies common phishing-related phrases.
- **URL Intelligence:** Analyses URLs for suspicious characteristics.
- **URL Shortener Detection:** Flags shortened URLs that may hide their destinations.
- **Lookalike Domain Detection:** Identifies domains that may impersonate trusted brands.
- **Sender Intelligence:** Analyses sender addresses and suspicious keywords.
- **Sender Impersonation Detection:** Detects possible brand impersonation in sender domains.
- **Interactive Dashboard:** Displays classification results, risk scores, warnings, and model performance.

## Technologies Used

- Python
- Scikit-learn
- Pandas
- Streamlit
- Joblib
- Regular Expressions

## Machine Learning Model

PhishGuard uses:
- TF-IDF for text feature extraction.
- Logistic Regression for email classification.
- An 80/20 stratified train-test split.

### Model Performance

| Metric | Result |
|---|---:|
| Accuracy | 98.41% |
| Precision | 98% |
| Recall | 99% |
| F1-Score | 98% |

*These metrics are based on a held-out test dataset and do not guarantee the same performance on real-world emails.*

## Project Structure

```text
PhishGuard/
├── data/
│   ├── raw/
│   └── processed/
├── models/
│   ├── phishing_model.pkl
│   └── tfidf_vectorizer.pkl
├── notebooks/
├── src/
│   ├── preprocessing.py
│   ├── url_analysis.py
│   ├── sender_analysis.py
│   ├── detection.py
│   ├── train_model.py
│   └── evaluate_model.py
├── app.py
├── requirements.txt
└── README.md
```

## Run Locally

1. Clone the repository:

```bash
git clone https://github.com/Harshini-Muniraja/PhishGuard.git
```

2. Navigate into the project:

```bash
cd PhishGuard
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Run the application:

```bash
streamlit run app.py
```

## Live Demo

[Open PhishGuard](https://phishguard-msr4ybkswx9x8ehsed6jah.streamlit.app/)

## Limitations

- Detection rules are heuristic and may produce false positives.
- Shortened URLs are flagged but their final destinations are not automatically verified.
- Brand-domain checks use a limited list of trusted domains.
- Model performance may vary on emails from unseen sources.

## Disclaimer

PhishGuard is an academic cybersecurity project intended for educational and demonstration purposes. It should not be used as the sole method for deciding whether an email is safe.

---

**Developed as a Cybersecurity Portfolio Project.**
