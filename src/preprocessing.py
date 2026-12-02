
import re
import pandas as pd


def clean_email_text(text):
    """
    Clean email text before machine learning analysis.
    """

    if pd.isna(text):
        return ""

    text = str(text).lower()

    # Remove HTML tags
    text = re.sub(r"<[^>]+>", " ", text)

    # Remove URLs
    text = re.sub(r"http\S+|www\.\S+", " ", text)

    # Remove email addresses
    text = re.sub(r"\S+@\S+", " ", text)

    # Remove special characters and numbers
    text = re.sub(r"[^a-z\s]", " ", text)

    # Remove extra spaces
    text = re.sub(r"\s+", " ", text).strip()

    return text


def preprocess_dataset(file_path):
    """
    Load and clean the phishing email dataset.
    """

    df = pd.read_csv(file_path)

    # Check required columns
    if "text_combined" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset must contain text_combined and label columns")

    df = df.dropna(subset=["text_combined", "label"]).copy()

    df["cleaned_text"] = df["text_combined"].apply(clean_email_text)

    return df
