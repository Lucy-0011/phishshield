"""
PhishGuard Streamlit Dashboard Entrypoint
Runs app.py
Can be executed via:
    streamlit run app.py
or
    streamlit run streamlit_app.py
"""
from pathlib import Path
import runpy

app_file = Path(__file__).resolve().parent / "app.py"
runpy.run_path(str(app_file), run_name="__main__")
