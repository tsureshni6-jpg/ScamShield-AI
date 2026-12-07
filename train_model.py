import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, classification_report

# Find project folder
BASE_DIR = Path(__file__).resolve().parent.parent

# Dataset path
DATA_FILE = BASE_DIR / "data" / "scam_messages.csv"

# Model output path
MODEL_FILE = BASE_DIR / "model" / "scam_model.pkl"

# Load dataset
print("Loading dataset...")

data = pd.read_csv(DATA_FILE)

# Validate dataset
if not {"message", "label"}.issubset(data.columns):
    raise ValueError("CSV must contain message and label columns.")

data = data.dropna(subset=["message", "label"])
data["label"] = data["label"].str.strip().str.lower()

if not {"scam", "safe"}.issubset(set(data["label"])):
    raise ValueError("Dataset must contain both scam and safe labels.")

if data["label"].value_counts().min() < 2:
    raise ValueError("Add at least two examples for each label.")

print(f"Loaded {len(data)} messages.")
print("Training AI model...")

# Split data into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(
    data["message"],
    data["label"],
    test_size=0.2,
    random_state=42,
    stratify=data["label"]
)

# Create text classification pipeline
model = Pipeline([
    ("tfidf", TfidfVectorizer(
        lowercase=True,
        ngram_range=(1, 2)
    )),
    ("classifier", LogisticRegression(
        max_iter=1000,
        class_weight="balanced"
    ))
])

# Train
model.fit(X_train, y_train)

# Evaluate
predictions = model.predict(X_test)

print("\nTest Accuracy:", round(
    accuracy_score(y_test, predictions) * 100, 2
), "%")

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    zero_division=0
))

# Save model
joblib.dump(model, MODEL_FILE)

print("\nAI model saved successfully!")
print(f"Location: {MODEL_FILE}")