import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services.prep_data import harmonize_dataset, read_raw_email_folders, read_all_csv_files


if __name__ == "__main__":
    harmonize_dataset()
