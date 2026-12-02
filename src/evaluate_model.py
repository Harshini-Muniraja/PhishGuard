
import pandas as pd
import joblib
import matplotlib.pyplot as plt

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    confusion_matrix,
    ConfusionMatrixDisplay,
    classification_report,
    accuracy_score
)

PROJECT_DIR = Path(__file__).resolve().parent.parent

# Load dataset
df = pd.read_csv(PROJECT_DIR / "data" / "raw" / "phishing_email.csv")
df = df.dropna(subset=["text_combined", "label"])

X = df["text_combined"].astype(str)
y = df["label"].astype(int)

# Recreate the same test split used during training
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# Load trained model and vectorizer
model = joblib.load(PROJECT_DIR / "models" / "phishing_model.pkl")
vectorizer = joblib.load(PROJECT_DIR / "models" / "tfidf_vectorizer.pkl")

# Make predictions
X_test_features = vectorizer.transform(X_test)
predictions = model.predict(X_test_features)

# Evaluation
print("Accuracy:", accuracy_score(y_test, predictions))
print("\nClassification Report:")
print(classification_report(y_test, predictions))

# Confusion matrix
cm = confusion_matrix(y_test, predictions)

print("\nConfusion Matrix:")
print(cm)

display = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=["Legitimate", "Phishing/Spam"]
)

display.plot(cmap="Blues", values_format="d")
plt.title("PhishGuard - Confusion Matrix")
plt.tight_layout()

# Save chart
plt.savefig(PROJECT_DIR / "models" / "confusion_matrix.png")
plt.show()

print("\nConfusion matrix saved successfully!")
