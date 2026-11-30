"""
Data Harmonization Service (prep_data.py)
Reads and parses raw email text files from easy_ham, hard_ham, and spam_2 folders,
reads and normalizes multiple heterogeneous CSV email datasets, and merges them into
a single clean master pandas DataFrame saved to data/master_emails.csv.
"""

import email
from email import policy
import glob
import logging
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import pandas as pd

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("DataHarmonizer")


# Standard label normalization dictionary
LABEL_MAP = {
    # Ham / Safe mappings -> 0
    "0": 0,
    "0.0": 0,
    0: 0,
    0.0: 0,
    "ham": 0,
    "safe": 0,
    "legitimate": 0,
    "normal": 0,
    "safe email": 0,
    "clean": 0,
    "false": 0,
    False: 0,
    # Spam / Phishing / Fraud mappings -> 1
    "1": 1,
    "1.0": 1,
    1: 1,
    1.0: 1,
    "spam": 1,
    "phishing": 1,
    "phishing email": 1,
    "fraud": 1,
    "malicious": 1,
    "scam": 1,
    "true": 1,
    True: 1,
}


def parse_raw_email_file(file_path: Path) -> Optional[str]:
    """
    Parses a single raw email RFC 822 file into a cleaned 'Subject + Body' string.
    """
    try:
        with open(file_path, "rb") as f:
            raw_bytes = f.read()

        if not raw_bytes or len(raw_bytes.strip()) < 5:
            return None

        # Attempt parsing with standard policy
        try:
            msg = email.message_from_bytes(raw_bytes, policy=policy.default)
            subject = str(msg.get("Subject", "") or "").strip()

            body_text = ""
            body_part = msg.get_body(preferencelist=("plain", "html"))
            if body_part:
                try:
                    body_text = body_part.get_content()
                except Exception:
                    body_text = str(body_part.get_payload() or "")

            if not body_text:
                # Walk parts if get_body didn't locate content
                parts = []
                for part in msg.walk():
                    if part.get_content_type() in ["text/plain", "text/html"]:
                        try:
                            payload = part.get_payload(decode=True)
                            charset = part.get_content_charset() or "utf-8"
                            if payload:
                                parts.append(payload.decode(charset, errors="replace"))
                        except Exception:
                            pass
                body_text = "\n".join(parts)
        except Exception:
            # Fallback to direct text decoding
            subject = ""
            body_text = raw_bytes.decode("utf-8", errors="replace")

        # Format final text
        if subject and body_text:
            text = f"Subject: {subject}\n\n{body_text}".strip()
        else:
            text = (body_text or subject).strip()

        return text if len(text) > 10 else None

    except Exception as e:
        logger.debug(f"Error parsing raw email {file_path}: {e}")
        return None


def read_raw_email_folders(data_dir: Path) -> pd.DataFrame:
    """
    Recursively scans and parses raw email files from:
      - easy_ham -> label 0 (ham)
      - hard_ham -> label 0 (ham)
      - spam_2   -> label 1 (spam/malicious)
    """
    target_folders = {
        "easy_ham": 0,
        "hard_ham": 0,
        "spam_2": 1,
    }

    records: List[Dict[str, Any]] = []
    seen_paths: Set[str] = set()

    for folder_name, label in target_folders.items():
        matched_files: List[Path] = []

        # Recursively search for directories matching folder_name
        for root, dirs, files in os.walk(data_dir):
            # Skip macOS resource fork directories and hidden paths
            if "__MACOSX" in root or ".git" in root or ".venv" in root:
                continue

            current_basename = os.path.basename(root)
            if current_basename == folder_name:
                for f in files:
                    # Skip metadata, zip, or command files
                    if f.startswith(".") or f == "cmds" or f.endswith(".zip"):
                        continue
                    full_p = Path(root) / f
                    canonical = str(full_p.resolve())
                    if canonical not in seen_paths:
                        seen_paths.add(canonical)
                        matched_files.append(full_p)

        logger.info(f"Processing folder '{folder_name}' ({len(matched_files)} files found)...")
        parsed_count = 0

        for file_path in matched_files:
            text = parse_raw_email_file(file_path)
            if text:
                records.append({
                    "text": text,
                    "label": label,
                    "source": folder_name,
                })
                parsed_count += 1

        logger.info(f"Successfully extracted {parsed_count} valid emails from '{folder_name}'.")

    return pd.DataFrame(records)


def detect_csv_columns(df: pd.DataFrame) -> Tuple[Optional[str], Optional[str]]:
    """
    Inspects DataFrame columns to detect the text/body and label/type columns.
    Returns (text_column_description, label_column_name).
    """
    cols = df.columns.tolist()
    cols_lower = [c.lower() for c in cols]

    # 1. Detect Text column
    text_col = None
    if "subject" in cols_lower and "body" in cols_lower:
        s_col = next(c for c in cols if c.lower() == "subject")
        b_col = next(c for c in cols if c.lower() == "body")
        text_col = f"COMBINE:{s_col}+{b_col}"
    else:
        text_priorities = [
            "text_combined", "text", "body", "message", "content",
            "email_text", "email", "clean_text", "mail",
        ]
        for candidate in text_priorities:
            match = next((c for c in cols if c.lower() == candidate), None)
            if match:
                text_col = match
                break

        # Fallback: choose object/string column with highest mean string length
        if text_col is None:
            obj_cols = [c for c in cols if df[c].dtype == object]
            if obj_cols:
                text_col = max(obj_cols, key=lambda c: df[c].astype(str).str.len().mean())

    # 2. Detect Label column
    label_priorities = [
        "label", "label_num", "type", "class", "category",
        "status", "is_spam", "spam", "target", "verdict",
    ]
    label_col = None
    for candidate in label_priorities:
        match = next((c for c in cols if c.lower() == candidate), None)
        if match:
            label_col = match
            break

    return text_col, label_col


def normalize_label(val: Any) -> Optional[int]:
    """Converts diverse label values into standard binary integer 0 or 1."""
    if pd.isna(val):
        return None

    if isinstance(val, (int, float)):
        int_val = int(val)
        return int_val if int_val in (0, 1) else None

    # Handle string labels
    s_val = str(val).strip().lower()
    if s_val in LABEL_MAP:
        return LABEL_MAP[s_val]

    # Try numeric conversion
    try:
        num = int(float(s_val))
        return num if num in (0, 1) else None
    except ValueError:
        return None


def read_all_csv_files(data_dir: Path) -> pd.DataFrame:
    """
    Finds and processes all CSV files in data_dir, harmonizing text and labels.
    """
    csv_files = sorted(glob.glob(str(data_dir / "*.csv")))
    all_frames: List[pd.DataFrame] = []

    for csv_path_str in csv_files:
        csv_path = Path(csv_path_str)
        # Never ingest the target output file if it already exists
        if csv_path.name == "master_emails.csv":
            continue

        logger.info(f"Inspecting CSV: '{csv_path.name}'...")
        try:
            # Read first few rows to determine columns
            sample_df = pd.read_csv(csv_path, nrows=50)
            text_desc, label_col = detect_csv_columns(sample_df)

            if not text_desc or not label_col:
                logger.warning(f"Skipping '{csv_path.name}': Unable to identify text or label column.")
                continue

            # Load full dataframe
            df = pd.read_csv(csv_path, low_memory=False)

            # Extract text series
            if text_desc.startswith("COMBINE:"):
                s_col, b_col = text_desc.replace("COMBINE:", "").split("+")
                text_series = (
                    df[s_col].fillna("").astype(str).str.strip()
                    + "\n\n"
                    + df[b_col].fillna("").astype(str).str.strip()
                ).str.strip()
            else:
                text_series = df[text_desc].fillna("").astype(str).str.strip()

            # Normalize labels
            labels_series = df[label_col].apply(normalize_label)

            clean_df = pd.DataFrame({
                "text": text_series,
                "label": labels_series,
                "source": csv_path.name,
            })

            # Drop missing labels or degenerate text
            clean_df = clean_df.dropna(subset=["label"])
            clean_df["label"] = clean_df["label"].astype(int)
            clean_df = clean_df[clean_df["text"].str.len() > 10]

            logger.info(
                f"Loaded '{csv_path.name}': {len(clean_df)} records "
                f"(Ham: {(clean_df['label'] == 0).sum()}, Spam/Phish: {(clean_df['label'] == 1).sum()})"
            )
            all_frames.append(clean_df)

        except Exception as e:
            logger.error(f"Error processing CSV '{csv_path.name}': {e}")

    if all_frames:
        return pd.concat(all_frames, ignore_index=True)
    return pd.DataFrame(columns=["text", "label", "source"])


def harmonize_dataset(
    data_dir: str = "data",
    output_path: str = "data/master_emails.csv",
) -> pd.DataFrame:
    """
    Main orchestration function:
      1. Parses raw email folders (easy_ham, hard_ham, spam_2).
      2. Ingests all CSV datasets.
      3. Merges into unified DataFrame.
      4. Cleans missing values and removes duplicate emails.
      5. Saves output to data/master_emails.csv.
    """
    data_path = Path(data_dir).resolve()
    out_file = Path(output_path).resolve()

    logger.info("=" * 65)
    logger.info("STARTING EMAIL DATASET HARMONIZATION")
    logger.info(f"Source Directory: {data_path}")
    logger.info(f"Target Output:    {out_file}")
    logger.info("=" * 65)

    # 1. Process raw email folders
    raw_df = read_raw_email_folders(data_path)
    logger.info(f"Raw email folders parsed: {len(raw_df)} records.")

    # 2. Process all CSV datasets
    csv_df = read_all_csv_files(data_path)
    logger.info(f"CSV datasets parsed: {len(csv_df)} records.")

    # 3. Merge all records
    combined_df = pd.concat([raw_df, csv_df], ignore_index=True)
    total_raw = len(combined_df)
    logger.info(f"Total raw merged records: {total_raw}")

    # 4. Cleaning & Deduplication
    # Clean text values
    combined_df["text"] = combined_df["text"].astype(str).str.strip()
    valid_mask = (combined_df["text"].str.len() > 10) & (~combined_df["label"].isna())
    clean_df = combined_df[valid_mask].copy()
    dropped_empty = total_raw - len(clean_df)

    # Remove duplicates
    before_dedup = len(clean_df)
    clean_df = clean_df.drop_duplicates(subset=["text"]).copy()
    dropped_duplicates = before_dedup - len(clean_df)

    # Ensure integer label
    clean_df["label"] = clean_df["label"].astype(int)

    # Reset index
    clean_df.reset_index(drop=True, inplace=True)

    # 5. Save to destination
    out_file.parent.mkdir(parents=True, exist_ok=True)
    clean_df.to_csv(out_file, index=False, encoding="utf-8")
    file_size_mb = out_file.stat().st_size / (1024 * 1024)

    # 6. Summary Statistics
    ham_count = int((clean_df["label"] == 0).sum())
    spam_count = int((clean_df["label"] == 1).sum())
    total_final = len(clean_df)

    ham_pct = (ham_count / total_final * 100) if total_final > 0 else 0
    spam_pct = (spam_count / total_final * 100) if total_final > 0 else 0

    logger.info("=" * 65)
    logger.info("HARMONIZATION COMPLETE")
    logger.info(f"Total Raw Records Ingested:   {total_raw:,}")
    logger.info(f"Empty/Invalid Texts Dropped:  {dropped_empty:,}")
    logger.info(f"Duplicate Emails Removed:     {dropped_duplicates:,}")
    logger.info(f"Final Harmonized Records:     {total_final:,}")
    logger.info(f"  - Safe / Ham (0):           {ham_count:,} ({ham_pct:.1f}%)")
    logger.info(f"  - Spam / Phishing / Fraud (1): {spam_count:,} ({spam_pct:.1f}%)")
    logger.info(f"Output File:                  {out_file} ({file_size_mb:.2f} MB)")
    logger.info("=" * 65)

    return clean_df


if __name__ == "__main__":
    harmonize_dataset()
