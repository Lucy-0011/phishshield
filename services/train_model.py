"""
Root proxy for model training script
Enables: python services/train_model.py
"""
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services.train_model import train_phishing_model

if __name__ == "__main__":
    import argparse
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
