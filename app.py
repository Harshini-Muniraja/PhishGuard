
import streamlit as st
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent / "src"))

from detection import detect_email
from sender_analysis import analyze_sender

st.set_page_config(
    page_title="PhishGuard | Email Security",
    page_icon="🛡️",
    layout="wide"
)

# Custom styling
st.markdown("""
<style>
.stApp {
    background: #0b1220;
    color: #e5edf8;
}
.block-container {
    max-width: 1150px;
    padding-top: 2rem;
}
h1, h2, h3, p, label {
    color: #e5edf8 !important;
}
.hero {
    background: linear-gradient(120deg, #142b50, #102039);
    padding: 30px;
    border-radius: 16px;
    border: 1px solid #29466f;
    margin-bottom: 25px;
}
.hero h1 {
    color: #60a5fa !important;
    font-size: 34px;
}
.hero p {
    color: #b9cce5 !important;
}
.metric-card {
    background: #142238;
    border: 1px solid #29466f;
    border-radius: 12px;
    padding: 20px;
    min-height: 120px;
}
.metric-label {
    color: #9db2cc;
    font-size: 14px;
}
.metric-value {
    color: #60a5fa;
    font-size: 28px;
    font-weight: 700;
    margin-top: 8px;
}
.section-card {
    background: #111e31;
    border: 1px solid #263c5a;
    padding: 22px;
    border-radius: 14px;
    margin-top: 20px;
}
.stTextArea textarea {
    background: #111e31 !important;
    color: white !important;
    border: 1px solid #345477 !important;
    border-radius: 10px !important;
}
.stButton button {
    background: #2563eb;
    color: white;
    border: none;
    border-radius: 9px;
    padding: 10px 25px;
    font-weight: 600;
}
.stButton button:hover {
    background: #1d4ed8;
    color: white;
}
footer {
    visibility: hidden;
}
</style>
""", unsafe_allow_html=True)

# Header
st.markdown("""
<div class="hero">
    <h1>🛡️ PhishGuard</h1>
    <p>Intelligent Phishing Email Detection Platform</p>
    <p>Machine Learning • URL Intelligence • Threat Analysis</p>
</div>
""", unsafe_allow_html=True)

# Input section
st.markdown("### Email Threat Scanner")
st.write("Paste an email below to analyse its security risk.")

sender_email = st.text_input(
    "Sender Email Address",
    placeholder="example@company.com"
)

email_text = st.text_area(
    "Email content",
    height=220,
    placeholder="Paste the complete email message here..."
)

analyse = st.button("🔍 Analyse Email", use_container_width=True)

# Analysis section
if analyse:
    if email_text.strip():

        with st.spinner("Scanning email for threats..."):
            result = detect_email(email_text)
            sender_result = analyze_sender(sender_email)

        # Sender Intelligence
        st.markdown("## Sender Intelligence")

        if sender_email.strip():
            st.write("**Sender:**", sender_result["sender"])
            st.write("**Domain:**", sender_result["domain"])
            st.write(
                "**Sender Risk Score:**",
                sender_result["risk_score"],
                "/10"
            )

            if sender_result["warnings"]:
                for warning in sender_result["warnings"]:
                    st.warning(warning)
            else:
                st.success("No suspicious sender indicators detected")
        else:
            st.info("No sender email address provided.")

        # Analysis Report
        st.markdown("## Analysis Report")

        col1, col2, col3 = st.columns(3)

        with col1:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">ML Classification</div>
                <div class="metric-value">{result['classification']}</div>
            </div>
            """, unsafe_allow_html=True)

        with col2:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">Phishing Probability</div>
                <div class="metric-value">{result['ml_probability']}%</div>
            </div>
            """, unsafe_allow_html=True)

        with col3:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">Rule-Based Risk</div>
                <div class="metric-value">{result['risk_score']}/100</div>
            </div>
            """, unsafe_allow_html=True)

        st.progress(result["ml_probability"] / 100)

        if result["classification"] == "Phishing / Spam":
            st.error("⚠️ Potential phishing or spam detected")
        else:
            st.success("✓ Likely legitimate email")

        # Threat Intelligence Report
        st.markdown("""
        <div class="section-card">
            <h3>Threat Intelligence Report</h3>
        </div>
        """, unsafe_allow_html=True)

        for reason in result["reasons"]:
            st.write("•", reason)

        # URL Intelligence
        st.markdown("### URL Intelligence")

        if result["urls"]:
            for url in result["urls"]:
                with st.container(border=True):
                    st.write("**URL:**", url["url"])
                    st.write("**Domain:**", url["domain"])
                    st.write("**URL Risk Score:**", url["risk_score"])

                    if url["warnings"]:
                        for warning in url["warnings"]:
                            st.warning(warning)
                    else:
                        st.success("No suspicious URL indicators detected")
        else:
            st.info("No URLs were found in this email.")

    else:
        st.warning("Please enter an email before scanning.")

# Model Performance Dashboard
st.markdown("---")
st.markdown("## Model Performance")

st.write(
    "Performance metrics measured on the held-out test dataset."
)

col1, col2, col3, col4 = st.columns(4)

col1.metric("Accuracy", "98.41%")
col2.metric("Precision", "98%")
col3.metric("Recall", "99%")
col4.metric("F1-Score", "98%")

st.markdown("### Confusion Matrix")

matrix_path = Path(__file__).parent / "models" / "confusion_matrix.png"

if matrix_path.exists():
    col1, col2, col3 = st.columns([1, 2, 1])

    with col2:
        st.image(
            str(matrix_path),
            caption="PhishGuard Model Evaluation",
            width=420
        )
else:
    st.info("Run the model evaluation script to generate the confusion matrix.")

st.caption(
    "Metrics are based on an 80/20 stratified train-test split. "
    "Results may differ on emails from unseen sources."
)

# Footer
st.markdown("---")
st.caption(
    "PhishGuard | Academic Cybersecurity Project | "
    "Machine Learning and Email Threat Analysis"
)
