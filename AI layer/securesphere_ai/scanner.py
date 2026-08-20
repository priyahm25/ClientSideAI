import os
import sys
import time
import joblib
import pandas as pd

# ----------------------------------------------------
# Project Path
# ----------------------------------------------------

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, PROJECT_ROOT)

# ----------------------------------------------------
# Import Feature Extractors
# ----------------------------------------------------

from src.feature_extraction.extract_word import extract_word_features
from src.feature_extraction.extract_excel import extract_excel_features
from src.feature_extraction.extract_html import extract_features_from_bin_file

# PDF extractor will be added later
# from src.feature_extraction.extract_pdf import extract_pdf_features


# ----------------------------------------------------
# Load Models
# ----------------------------------------------------

MODELS = {
    ".doc": joblib.load("models/word_model.pkl"),
    ".docx": joblib.load("models/word_model.pkl"),

    ".xls": joblib.load("models/excel_model.pkl"),
    ".xlsx": joblib.load("models/excel_model.pkl"),

    ".html": joblib.load("models/html_model.pkl"),
    ".htm": joblib.load("models/html_model.pkl"),

    # ".pdf": joblib.load("models/pdf_model.pkl")
}


# ----------------------------------------------------
# Main Scanner
# ----------------------------------------------------

def scan_file(file_path):

    start = time.time()

    extension = os.path.splitext(file_path)[1].lower()

    if extension not in MODELS:

        return {
            "status": "Unsupported File",
            "filename": os.path.basename(file_path),
            "file_type": extension
        }

    # ------------------------------------------
    # Feature Extraction
    # ------------------------------------------

    if extension in [".doc", ".docx"]:

        features = extract_word_features(file_path)

    elif extension in [".xls", ".xlsx"]:

        features = extract_excel_features(file_path)

    elif extension in [".html", ".htm"]:

        features = extract_features_from_bin_file(file_path)

    # elif extension == ".pdf":
    #     features = extract_pdf_features(file_path)

    else:

        return {
            "status": "Extractor Missing"
        }

    # ------------------------------------------
    # Convert Features
    # ------------------------------------------

    df = pd.DataFrame([features])

    # Remove filename columns
    for col in ["file_path", "File name", "filename"]:
        if col in df.columns:
            df.drop(columns=[col], inplace=True)

    # Keep only numeric columns
    df = df.select_dtypes(include=["number", "bool"])

   feature_file = {
    ".doc": "models/word_features.pkl",
    ".docx": "models/word_features.pkl",
    ".xls": "models/excel_features.pkl",
    ".xlsx": "models/excel_features.pkl",
    ".html": "models/html_features.pkl",
    ".htm": "models/html_features.pkl",
    # ".pdf": "models/pdf_features.pkl",
}

expected_columns = joblib.load(feature_file[extension])

# Rename extracted columns first
df.columns = [f"feature_{i}" for i in range(len(df.columns))]

# Verify feature count
if len(df.columns) != len(expected_columns):
    raise ValueError(
        f"Feature count mismatch. "
        f"Expected {len(expected_columns)}, got {len(df.columns)}"
    )

# Apply the saved training feature names
df.columns = expected_columns

    # ------------------------------------------
    # Predict
    # ------------------------------------------

    model = MODELS[extension]

    prediction = model.predict(df)[0]

    probability = model.predict_proba(df)[0]

    confidence = round(max(probability) * 100, 2)

    elapsed = round((time.time() - start) * 1000, 2)

    if prediction == 1:
        status = "Malicious"
        risk = "High"
    else:
        status = "Safe"
        risk = "Low"

    return {

        "filename": os.path.basename(file_path),

        "file_type": extension,

        "prediction": status,

        "risk_level": risk,

        "confidence": confidence,

        "scan_time_ms": elapsed,

        "model_used": extension.upper() + " LightGBM"

    }


# ----------------------------------------------------
# Testing
# ----------------------------------------------------

if __name__ == "__main__":

    file = input("Enter file path: ")

    result = scan_file(file)

    print("\n==============================")
    print("SecureSphere AI Scan")
    print("==============================")

    for key, value in result.items():
        print(f"{key:15}: {value}")

    print("==============================")