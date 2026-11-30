"""
Model Training & Explainability Pipeline (train_model.py)
Loads harmonized email dataset from data/master_emails.csv,
vectorizes text with TfidfVectorizer, trains an XGBoost classifier,
evaluates performance metrics, initializes a SHAP TreeExplainer for live inference,
and saves artifacts to the models/ directory using joblib.
"""

import argparse
import json
import logging
import os
from pathlib import Path
import sys
import time

# Ensure clean UTF-8 console output on Windows
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

import joblib

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
import xgboost as xgb
import shap

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("ModelTrainer")


def train_phishing_model(
    data_path: str = "data/master_emails.csv",
    output_dir: str = "models",
    max_features: int = 8000,
    test_size: float = 0.20,
    random_state: int = 42,
    n_estimators: int = 150,
    max_depth: int = 6,
    learning_rate: float = 0.1,
) -> dict:
    """
    Executes end-to-end model training, evaluation, and serialization.
    """
    start_time = time.time()
    data_file = Path(data_path).resolve()
    models_dir = Path(output_dir).resolve()
    models_dir.mkdir(parents=True, exist_ok=True)

    logger.info("=" * 65)
    logger.info("STARTING PHISHING MODEL TRAINING PIPELINE")
    logger.info(f"Dataset Path:       {data_file}")
    logger.info(f"Output Directory:   {models_dir}")
    logger.info(f"Max TF-IDF Features:{max_features}")
    logger.info(f"Train/Test Split:   {int((1 - test_size) * 100)}% / {int(test_size * 100)}% (Stratified)")
    logger.info("=" * 65)

    # 1. Load Dataset
    if not data_file.exists():
        raise FileNotFoundError(
            f"Dataset not found at {data_file}. Please run services/prep_data.py first."
        )

    logger.info("Loading harmonized email dataset...")
    df = pd.read_csv(data_file, low_memory=False)
    logger.info(f"Loaded {len(df):,} total records.")

    # Clean any unexpected nulls or invalid types
    df = df.dropna(subset=["text", "label"])
    df["text"] = df["text"].astype(str)
    df["label"] = df["label"].astype(int)

    X = df["text"]
    y = df["label"].values

    total_samples = len(df)
    ham_total = int((y == 0).sum())
    spam_total = int((y == 1).sum())
    logger.info(
        f"Class Distribution: {ham_total:,} Ham (0) [{(ham_total/total_samples)*100:.1f}%] vs "
        f"{spam_total:,} Spam/Phish (1) [{(spam_total/total_samples)*100:.1f}%]"
    )

    # 2. Stratified Train / Test Split
    logger.info("Splitting dataset into train (80%) and test (20%) with stratification...")
    X_train_raw, X_test_raw, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )
    logger.info(f"Training set: {len(X_train_raw):,} samples | Test set: {len(X_test_raw):,} samples")

    # 3. TF-IDF Feature Vectorization
    logger.info(f"Vectorizing email text with TfidfVectorizer (max_features={max_features})...")
    vectorizer = TfidfVectorizer(
        max_features=max_features,
        ngram_range=(1, 1),
        min_df=3,
        stop_words="english",
        sublinear_tf=True,
        dtype=np.float32,
    )

    vec_start = time.time()
    X_train = vectorizer.fit_transform(X_train_raw)
    X_test = vectorizer.transform(X_test_raw)
    vec_elapsed = time.time() - vec_start
    logger.info(f"Vectorization completed in {vec_elapsed:.2f}s. Vocabulary size: {len(vectorizer.vocabulary_):,}")

    # 4. Train XGBoost Classifier
    logger.info("Training XGBoost Classifier (xgb.XGBClassifier)...")
    clf = xgb.XGBClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        learning_rate=learning_rate,
        subsample=0.8,
        colsample_bytree=0.8,
        tree_method="hist",
        eval_metric="logloss",
        random_state=random_state,
        n_jobs=-1,
    )

    train_start = time.time()
    clf.fit(X_train, y_train)
    train_elapsed = time.time() - train_start
    logger.info(f"XGBoost training completed in {train_elapsed:.2f}s.")

    # 5. Evaluate Model on Test Set
    logger.info("Evaluating model on test set...")
    y_pred = clf.predict(X_test)
    y_pred_proba = clf.predict_proba(X_test)[:, 1]

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, zero_division=0))
    rec = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    cm = confusion_matrix(y_test, y_pred).tolist()
    report = classification_report(y_test, y_pred, target_names=["Safe (0)", "Phishing/Spam (1)"])

    print("\n" + "=" * 65)
    print("[RESULTS] MODEL EVALUATION RESULTS ON TEST SET")
    print("=" * 65)
    print(f"Accuracy:        {acc:.4f} ({acc * 100:.2f}%)")
    print(f"Precision:       {prec:.4f} ({prec * 100:.2f}%)")
    print(f"Recall:          {rec:.4f} ({rec * 100:.2f}%)")
    print(f"F1-Score:        {f1:.4f} ({f1 * 100:.2f}%)")
    print("-" * 65)
    print("Confusion Matrix:")
    print(f"  [TN={cm[0][0]:<6}  FP={cm[0][1]:<6}]")
    print(f"  [FN={cm[1][0]:<6}  TP={cm[1][1]:<6}]")
    print("-" * 65)
    print("Detailed Classification Report:\n")
    print(report)
    print("=" * 65 + "\n")

    # 6. Initialize SHAP TreeExplainer
    logger.info("Initializing shap.TreeExplainer on trained XGBoost model...")
    explainer_start = time.time()
    explainer = shap.TreeExplainer(clf)
    explainer_elapsed = time.time() - explainer_start
    logger.info(f"SHAP TreeExplainer initialized in {explainer_elapsed:.2f}s.")

    # Demonstration of live inference feature contributions
    try:
        sample_vec = X_test[:1]
        sample_shap = explainer(sample_vec)
        logger.info(f"Verified live SHAP explanation computation on sample (values shape: {sample_shap.values.shape}).")
    except Exception as e:
        logger.warning(f"Note on SHAP sample verification: {e}")

    # 7. Save Model Artifacts
    logger.info("Serializing model artifacts using joblib...")
    model_path = models_dir / "model.joblib"
    vectorizer_path = models_dir / "vectorizer.joblib"
    explainer_path = models_dir / "explainer.joblib"
    metadata_path = models_dir / "model_metadata.json"

    joblib.dump(clf, model_path, compress=3)
    joblib.dump(vectorizer, vectorizer_path, compress=3)
    joblib.dump(explainer, explainer_path, compress=3)

    metadata = {
        "model_type": "xgboost.XGBClassifier",
        "vectorizer_type": "sklearn.feature_extraction.text.TfidfVectorizer",
        "max_features": max_features,
        "ngram_range": [1, 1],
        "training_samples": int(len(X_train_raw)),
        "test_samples": int(len(X_test_raw)),
        "metrics": {
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "confusion_matrix": cm,
        },
        "artifacts": {
            "model": str(model_path.name),
            "vectorizer": str(vectorizer_path.name),
            "explainer": str(explainer_path.name),
        },
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    with open(metadata_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    total_elapsed = time.time() - start_time
    logger.info("=" * 65)
    logger.info("TRAINING PIPELINE COMPLETED SUCCESSFULLY")
    logger.info(f"Artifacts Saved in: {models_dir}")
    logger.info(f"  - Model:      {model_path} ({model_path.stat().st_size / (1024*1024):.2f} MB)")
    logger.info(f"  - Vectorizer: {vectorizer_path} ({vectorizer_path.stat().st_size / (1024*1024):.2f} MB)")
    logger.info(f"  - Explainer:  {explainer_path} ({explainer_path.stat().st_size / (1024*1024):.2f} MB)")
    logger.info(f"  - Metadata:   {metadata_path}")
    logger.info(f"Total Pipeline Runtime: {total_elapsed:.2f}s")
    logger.info("=" * 65)

    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train XGBoost Phishing Email Classifier")
    parser.add_argument("--data", default="data/master_emails.csv", help="Path to harmonized CSV")
    parser.add_argument("--output", default="models", help="Output directory for model artifacts")
    parser.add_argument("--max-features", type=int, default=8000, help="Max TF-IDF vocabulary features")
    parser.add_argument("--estimators", type=int, default=150, help="Number of XGBoost boosting trees")
    parser.add_argument("--max-depth", type=int, default=6, help="Maximum tree depth")
    args = parser.parse_args()

    train_phishing_model(
        data_path=args.data,
        output_dir=args.output,
        max_features=args.max_features,
        n_estimators=args.estimators,
        max_depth=args.max_depth,
    )
