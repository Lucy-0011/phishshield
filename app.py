"""
🛡️ PhishGuard - Cybersecurity Phishing Detection & Threat Analysis Dashboard
Streamlit Application (app.py)

Features:
- Multi-tab email ingestion: .eml upload, raw RFC 822/text, and one-click real-world threat scenarios.
- Email Overview & Review Panel: RFC headers, domain mismatch alerts, SPF/DKIM/DMARC auth badges.
- AI Verdict & Confidence Gauge: Phishing vs Safe with probability distribution.
- SHAP Explainability Engine: Human-readable Red Flags and token attribution drivers.
- Attachments & On-Demand Docker Sandbox: Dedicated 'Run in Sandbox' execution, live terminal logs, and SHA-256 cryptographic verification.
"""

import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st
import pandas as pd

# Import our backend services
from services.analyzer import EmailAnalysisService
from services.sandbox import DockerSandboxRunner, run_sandbox_analysis, run_url_sandbox

# Page Configuration
st.set_page_config(
    page_title="PhishGuard SOC - Phishing Threat Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom High-End Cyber SOC Styling
st.markdown(
    """
    <style>
    /* Global cybersecurity dark aesthetics */
    .main {
        background-color: #0d1117;
    }
    
    /* Metric cards */
    .soc-card {
        background: linear-gradient(135deg, rgba(22, 27, 34, 0.85) 0%, rgba(13, 17, 23, 0.95) 100%);
        border: 1px solid #30363d;
        border-radius: 10px;
        padding: 16px 20px;
        box-shadow: 0 4px 15px rgba(0, 0, 0, 0.35);
        margin-bottom: 14px;
        backdrop-filter: blur(8px);
    }
    
    .verdict-banner-phish {
        background: linear-gradient(135deg, rgba(218, 54, 51, 0.22) 0%, rgba(139, 0, 0, 0.35) 100%);
        border: 2px solid #f85149;
        border-radius: 12px;
        padding: 20px 24px;
        margin-bottom: 20px;
        box-shadow: 0 0 25px rgba(248, 81, 73, 0.25);
    }
    
    .verdict-banner-safe {
        background: linear-gradient(135deg, rgba(46, 160, 67, 0.22) 0%, rgba(20, 80, 40, 0.35) 100%);
        border: 2px solid #3fb950;
        border-radius: 12px;
        padding: 20px 24px;
        margin-bottom: 20px;
        box-shadow: 0 0 25px rgba(63, 185, 80, 0.25);
    }
    
    /* Red Flag Pill */
    .badge-critical {
        background-color: #f85149;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 0.75rem;
        letter-spacing: 0.05em;
        text-transform: uppercase;
        display: inline-block;
    }
    
    .badge-high {
        background-color: #da3633;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.75rem;
        display: inline-block;
    }
    
    .badge-medium {
        background-color: #d29922;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.75rem;
        display: inline-block;
    }
    
    .badge-low {
        background-color: #58a6ff;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.75rem;
        display: inline-block;
    }
    
    .badge-clean {
        background-color: #238636;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.75rem;
        display: inline-block;
    }

    /* Terminal logs styling */
    .terminal-window {
        background-color: #010409;
        border: 1px solid #21262d;
        border-radius: 8px;
        padding: 14px 18px;
        font-family: 'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace;
        font-size: 0.84rem;
        color: #39d353;
        max-height: 420px;
        overflow-y: auto;
        white-space: pre-wrap;
        line-height: 1.5;
        box-shadow: inset 0 2px 8px rgba(0, 0, 0, 0.7);
    }
    
    .hash-code {
        background-color: #161b22;
        border: 1px solid #30363d;
        color: #79c0ff;
        padding: 6px 12px;
        border-radius: 6px;
        font-family: monospace;
        font-size: 0.88rem;
        word-break: break-all;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Initialize Session State
if "analysis_result" not in st.session_state:
    st.session_state.analysis_result = None
if "selected_scenario" not in st.session_state:
    st.session_state.selected_scenario = None
if "sandbox_results" not in st.session_state:
    st.session_state.sandbox_results = {}
if "active_sandbox_att" not in st.session_state:
    st.session_state.active_sandbox_att = None
if "url_sandbox_results" not in st.session_state:
    st.session_state.url_sandbox_results = {}
if "active_url_sandbox" not in st.session_state:
    st.session_state.active_url_sandbox = None

# Preloaded Realistic Threat Scenarios for 1-Click Evaluation
PRELOADED_SCENARIOS = {
    "bank_phish": {
        "title": "🚨 Chase Bank Account Suspension (Urgent Phish)",
        "badge": "Critical Phishing",
        "sender": "Chase Security Alert <security-alerts@chase-secure-account.xyz>",
        "subject": "URGENT: Your Chase Online Access Has Been Temporarily Suspended!",
        "reply_to": "verification@chase-support-desk.top",
        "attachments": ["account_verification_form.pdf.exe"],
        "body": """Dear Valued Customer,

We detected multiple unauthorized login attempts from an unverified IP address (194.26.29.112) on your Chase Online Banking profile. For your immediate protection, your online access has been temporarily suspended.

You must verify your identity within 24 hours to prevent permanent account suspension and asset lock:
👉 Confirm your credentials now: http://194.26.29.112/chase/login.php

Please have your password, debit card number, and social security number ready to confirm your identity.

Alternatively, review and complete the attached secure identity verification form.

Thank you,
Chase Fraud Prevention & Security Department
""",
    },
    "tracker_probe": {
        "title": "🕵️ IP Logger & Telemetry Tracker (Grabify Probe)",
        "badge": "Stealth Telemetry",
        "sender": "Global Express Courier <alerts@express-shipping-notice.top>",
        "subject": "URGENT: Confirm Package Delivery Address within 12 Hours",
        "reply_to": "support@express-tracking-desk.club",
        "attachments": [],
        "body": """Dear Customer,

Your parcel #EXP-90821 is currently held at our regional dispatch facility due to an incomplete delivery address route code.

Confirm your delivery location coordinates immediately using your direct tracking URL:
https://grabify.link/EXP90821

Failure to verify destination within 12 hours will result in automatic parcel return to sender.

Global Express Courier Logistics
""",
    },
    "ceo_bec": {
        "title": "💼 CEO Confidential Wire Transfer (BEC Scam)",
        "badge": "High Risk BEC",
        "sender": "John Doe - Chief Executive Officer <john.ceo@exec-mail-office.click>",
        "subject": "Confidential: Immediate Wire Transfer Required for Asset Acquisition",
        "reply_to": "confidential-acquisitions@mail-direct.icu",
        "attachments": ["acquisition_contract.xlsm"],
        "body": """Hi,

Are you at your desk right now?

We are finalizing a time-sensitive confidential asset acquisition today. I need you to initiate an urgent wire transfer of $48,500 immediately to our outside escrow partner.

Due to strict NDAs, do NOT discuss this with anyone in the office or call me on the phone as I am locked in confidential board meetings all afternoon. 

Review the attached acquisition invoice spreadsheet and reply directly to this email for the bank routing numbers.

Regards,
John Doe
Chief Executive Officer
""",
    },
    "dhl_scam": {
        "title": "📦 DHL Express Courier Notice (Fake Delivery)",
        "badge": "Malware Dropper",
        "sender": "DHL Express Tracking <express-service@gmail.com>",
        "subject": "ACTION REQUIRED: Delivery Exception for Parcel #DHL-984210",
        "reply_to": "dhl-delivery@express-post.club",
        "attachments": ["shipping_label_984210.pdf.scr"],
        "body": """Dear Customer,

Your parcel #DHL-984210 could not be delivered on October 21 due to an incomplete delivery address and an unpaid customs handling fee of $2.99.

Your shipment is currently held at our regional sorting hub and will be returned to sender within 12 hours if unverified.

Track and update your delivery address here:
https://bit.ly/dhl-express-reschedule-delivery

Download and execute your updated shipping label and customs invoice attached.

DHL Logistics International
""",
    },
    "safe_github": {
        "title": "✅ Legitimate GitHub Pull Request Notification",
        "badge": "Verified Safe",
        "sender": "GitHub Notifications <notifications@github.com>",
        "subject": "[GitHub] Pull Request #42 opened: Security patches for Linux kernel modules",
        "reply_to": "reply+AB12CD34@reply.github.com",
        "attachments": ["patch_diff.patch"],
        "body": """Hi developer,

A new pull request has been opened by contributor 'dev-linux' in repository torvalds/linux:

#42: Update network driver buffer handling routines to prevent memory leakage.

You can review the changes, leave comments, and view continuous integration test results here:
https://github.com/torvalds/linux/pull/42

---
To change your notification preferences, visit your GitHub account settings.
""",
    },
}


# ==============================================================================
# Dedicated Sandbox Modal / Drawer Dialog
# ==============================================================================
@st.dialog("🔬 Docker Sandbox Detonation Console", width="large")
def show_sandbox_modal(att_info: Dict[str, Any]):
    """Renders the interactive Docker Sandbox detonation drawer / modal."""
    filename = att_info.get("filename", "unknown_attachment")
    raw_bytes = att_info.get("raw_bytes")

    st.markdown(f"### 🧪 Isolated Detonation Environment: `{filename}`")
    st.markdown(
        "Executing on-demand containerized inspection inside an ephemeral, network-isolated "
        "sandbox (`--network=none`, `--cap-drop=ALL`, `--read-only`, `--memory=128m`)."
    )

    # Check or trigger detonation
    if filename not in st.session_state.sandbox_results:
        with st.spinner(f"Spawning isolated sandbox container for {filename}..."):
            # Trigger DockerSandboxRunner
            time.sleep(0.3)
            result = run_sandbox_analysis(filename, raw_bytes)
            st.session_state.sandbox_results[filename] = result
    else:
        result = st.session_state.sandbox_results[filename]

    # Metrics row
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Verdict", result["verdict"])
    with col2:
        st.metric("Threat Level", result["threat_level"])
    with col3:
        st.metric("Risk Score", f"{result['risk_score']}/100")
    with col4:
        st.metric("Entropy", f"{result['entropy']}/8.0")

    # Cryptographic Hashes section
    st.markdown("#### 🔑 Cryptographic File Hashes")
    st.markdown(f"**SHA-256:**")
    st.code(result["sha256"], language="text")

    hash_c1, hash_c2 = st.columns(2)
    with hash_c1:
        st.markdown(f"**SHA-1:** `{result['sha1']}`")
    with hash_c2:
        st.markdown(f"**MD5:** `{result['md5']}`")

    # Identified IOCs
    st.markdown("#### 🚨 Sandboxed Behavioral Indicators")
    if result.get("is_double_extension"):
        st.error("⚠️ **Double Extension Masquerading:** File conceals an executable file behind a fake document extension.")
    if result.get("is_dangerous_extension"):
        st.warning("⚡ **High-Risk Executable Extension:** Extension is known for malicious weaponization.")
    if result.get("matched_indicators"):
        for ind in result["matched_indicators"]:
            st.markdown(f"- 🔴 **Malicious API / Script Signature:** `{ind}`")
    if result.get("embedded_urls"):
        for u in result["embedded_urls"]:
            st.markdown(f"- 🌐 **Extracted C2 / Callback URL:** `{u}` *(Outbound socket intercepted & blocked)*")
    if not (result.get("is_double_extension") or result.get("matched_indicators") or result.get("is_dangerous_extension")):
        st.success("✅ No suspicious API hooks, shell spawning, or persistence mechanisms detected during sandbox execution.")

    # Execution Logs Terminal
    st.markdown("#### 📜 Container Detonation Logs")
    st.caption(f"Engine: {result['engine']} | Container ID: {result.get('container_id', 'N/A')}")
    
    log_content = "\n".join(result.get("logs", []))
    st.markdown(f'<div class="terminal-window">{log_content}</div>', unsafe_allow_html=True)

    # Re-run button
    if st.button("🔄 Re-run Sandbox Detonation", key=f"rerun_{filename}"):
        with st.spinner("Re-detonating in fresh disposable container..."):
            st.session_state.sandbox_results[filename] = run_sandbox_analysis(filename, raw_bytes)
            st.rerun()


@st.dialog("🌐 URL Sandbox Detonation Console", width="large")
def show_url_sandbox_modal(url_target: str):
    """Renders the interactive URL Sandbox detonation modal."""
    st.markdown(f"### 🌐 Isolated URL Detonation: `{url_target}`")
    st.markdown(
        "Tracing redirect hops, capturing response headers, and verifying telemetry/tracking "
        "services inside an ephemeral, network-isolated container environment without host payload execution."
    )

    if url_target not in st.session_state.url_sandbox_results:
        with st.spinner(f"Spawning isolated URL sandbox container for {url_target}..."):
            time.sleep(0.3)
            result = run_url_sandbox(url_target)
            st.session_state.url_sandbox_results[url_target] = result
    else:
        result = st.session_state.url_sandbox_results[url_target]

    # Metrics row
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Verdict", result["verdict"])
    with col2:
        st.metric("Threat Level", result["threat_level"])
    with col3:
        st.metric("Risk Score", f"{result['risk_score']}/100")
    with col4:
        st.metric("Status Code", result["status_code"] or "N/A")

    # Destination & Redirect Chain
    st.markdown("#### 🔗 Redirection Analysis")
    st.markdown(f"- **Initial URL:** `{result['target_url']}`")
    st.markdown(f"- **Final Destination:** `{result['final_url']}`")
    if result.get("is_redirected"):
        st.warning(f"🔄 URL redirected across {len(result.get('redirect_hops', []))} hop(s).")
    else:
        st.caption("Direct destination (no redirection hops detected).")

    if result.get("redirect_hops"):
        st.markdown("**Hop-by-Hop Trace:**")
        hops_df = pd.DataFrame(result["redirect_hops"])
        st.dataframe(hops_df, use_container_width=True)

    # Behavioral Indicators
    if result.get("matched_indicators"):
        st.markdown("#### 🚨 Detected Threat Indicators")
        for ind in result["matched_indicators"]:
            st.markdown(f"- ⚠️ **{ind}**")
    else:
        st.success("✅ No known IP logger, URL shortener, or credential harvesting indicators identified.")

    # Container Logs Terminal
    st.markdown("#### 📜 Container Detonation Logs")
    st.caption(f"Engine: {result['engine']} | Container ID: {result.get('container_id', 'N/A')} | Runtime: {result.get('execution_time_sec', 0)}s")
    log_content = "\n".join(result.get("logs", []))
    st.markdown(f'<div class="terminal-window">{log_content}</div>', unsafe_allow_html=True)

    # Response headers
    if result.get("headers"):
        with st.expander("📋 View Captured Response Headers", expanded=False):
            st.json(result["headers"])

    # Re-run button
    if st.button("🔄 Re-run URL Sandbox Detonation", key=f"rerun_url_{url_target}"):
        with st.spinner("Re-detonating URL in fresh container..."):
            st.session_state.url_sandbox_results[url_target] = run_url_sandbox(url_target)
            st.rerun()


# ==============================================================================
# Sidebar Layout
# ==============================================================================
with st.sidebar:
    st.markdown("## 🛡️ **PhishGuard SOC**")
    st.markdown("*Intelligent Email Threat Detection & Dynamic Sandboxing*")
    st.divider()

    # System Diagnostics
    st.markdown("### ⚙️ **System Diagnostics**")
    
    # ML Engine Status
    is_loaded = EmailAnalysisService.load_artifacts()
    if is_loaded:
        st.success("🤖 **ML Engine:** XGBoost + SHAP (Active)")
    else:
        st.warning("⚠️ **ML Engine:** Artifacts not loaded")

    # Docker Engine Status
    docker_ok, docker_msg = DockerSandboxRunner.is_docker_installed()
    if docker_ok:
        st.success("🐳 **Docker Sandbox:** Daemon Operational")
    else:
        st.info("📦 **Sandbox Mode:** Hardened Kernel Isolation Engine")

    st.caption(f"Status Note: {docker_msg}")
    st.divider()

    # Threat Intelligence Highlights
    st.markdown("### 📊 **Detection Capabilities**")
    st.markdown("- 🔍 **SHAP Attribution:** Live feature drivers")
    st.markdown("- 🏷️ **Header Spoofing:** From vs Reply-To validation")
    st.markdown("- 🔐 **Authentication:** SPF, DKIM, DMARC")
    st.markdown("- 🌐 **URL Reputation:** Raw IP & deceptive anchors")
    st.markdown("- 📦 **On-Demand Sandbox:** Ephemeral Docker detonation")
    st.markdown("- 🔗 **URL Redirect Sandbox:** Grabify / IP Logger unmasking")
    st.divider()

    # URL Sandbox Quick Detonator
    st.markdown("### 🌐 **URL Sandbox Detonator**")
    st.caption("Detonate any short link, Grabify URL, or IP logger in isolated sandbox:")
    quick_url = st.text_input("Enter Target URL", placeholder="https://grabify.link/EXP90821", key="quick_url_input")
    if st.button("⚡ Detonate URL in Sandbox", key="quick_url_btn", use_container_width=True):
        if quick_url.strip():
            u_clean = quick_url.strip()
            if not u_clean.startswith(("http://", "https://")):
                u_clean = "https://" + u_clean
            with st.spinner("Spawning container & resolving redirects..."):
                q_res = run_url_sandbox(u_clean)
                st.session_state.url_sandbox_results[u_clean] = q_res
                st.session_state.active_url_sandbox = u_clean
            st.rerun()
        else:
            st.warning("Please provide a valid URL to detonate.")

    if st.session_state.active_url_sandbox:
        last_u = st.session_state.active_url_sandbox
        if last_u in st.session_state.url_sandbox_results:
            last_res = st.session_state.url_sandbox_results[last_u]
            u_color = "#f85149" if last_res["verdict"] == "Malicious" else ("#d29922" if last_res["verdict"] == "Suspicious" else "#3fb950")
            st.markdown(
                f"<div style='border: 1px solid #30363d; border-radius: 8px; padding: 10px; margin: 8px 0; background: #161b22;'>"
                f"<div style='font-size: 0.75rem; color: #8b949e;'>DETONATED TARGET:</div>"
                f"<div style='font-size: 0.82rem; word-break: break-all; color: #79c0ff; font-family: monospace;'>{last_u}</div>"
                f"<div style='margin-top: 5px; font-weight: bold; color: {u_color}; font-size: 0.85rem;'>Verdict: {last_res['verdict']} ({last_res['threat_level']})</div>"
                f"</div>",
                unsafe_allow_html=True,
            )
            if st.button("📜 View Detonation Logs", key="sidebar_log_view_btn", use_container_width=True):
                show_url_sandbox_modal(last_u)

    st.divider()

    if st.session_state.analysis_result is not None:
        if st.button("🧹 Clear Analysis", use_container_width=True):
            st.session_state.analysis_result = None
            st.session_state.sandbox_results = {}
            st.session_state.url_sandbox_results = {}
            st.session_state.active_url_sandbox = None
            st.rerun()



# ==============================================================================
# Main Dashboard Layout
# ==============================================================================
st.title("🛡️ Cybersecurity Phishing Detection SOC Dashboard")
st.markdown(
    "Automated deep email security triage combining **XGBoost machine learning**, "
    "**SHAP explainable AI attribution**, multi-vector heuristic rules, and "
    "**on-demand isolated Docker sandboxing**."
)

# Ingestion Multi-Tab Section
tab_eml, tab_raw, tab_scenarios = st.tabs([
    "📁 Upload .EML File",
    "✍️ Raw Text / RFC 822 Input",
    "🧪 One-Click Threat Scenarios",
])

# ------------------------------------------------------------------------------
# Tab 1: .EML File Upload
# ------------------------------------------------------------------------------
with tab_eml:
    st.markdown("Upload raw `.eml` or `.msg` email files extracted from mail clients (Thunderbird, Outlook, Gmail):")
    uploaded_file = st.file_uploader(
        "Choose an .eml email file",
        type=["eml", "msg", "txt"],
        help="Upload raw MIME/RFC 822 formatted email files.",
    )

    if uploaded_file is not None:
        col_btn, col_info = st.columns([1, 3])
        with col_btn:
            if st.button("🚀 Analyze Uploaded EML", type="primary", use_container_width=True):
                with st.spinner("Parsing MIME structure, executing XGBoost & calculating SHAP attributions..."):
                    raw_bytes = uploaded_file.getvalue()
                    res = EmailAnalysisService.analyze_eml_bytes(raw_bytes, file_name=uploaded_file.name)
                    st.session_state.analysis_result = res
                    st.session_state.sandbox_results = {}
                    st.success(f"Analysis completed for **{uploaded_file.name}**!")
        with col_info:
            st.caption(f"Selected file: **{uploaded_file.name}** ({len(uploaded_file.getvalue()):,} bytes)")

# ------------------------------------------------------------------------------
# Tab 2: Raw Text / RFC 822 Input
# ------------------------------------------------------------------------------
with tab_raw:
    st.markdown("Paste raw email text, RFC 822 headers + body, or enter parameters manually:")
    
    col_hdr1, col_hdr2 = st.columns(2)
    with col_hdr1:
        raw_sender = st.text_input("Sender ('From' Header)", placeholder="e.g., Security Team <alert@chase-support.xyz>")
        raw_reply_to = st.text_input("Reply-To Header (Optional)", placeholder="e.g., reply@malicious.com")
    with col_hdr2:
        raw_subject = st.text_input("Subject Line", placeholder="e.g., URGENT: Account Suspended within 24 Hours!")
        raw_attachments = st.text_input("Attachments (comma-separated)", placeholder="e.g., invoice.pdf.exe, update.scr")

    raw_body = st.text_area(
        "Email Content / RFC 822 Raw Stream",
        height=200,
        placeholder="Paste full raw email message or message body here...",
    )

    if st.button("🚀 Analyze Raw Email", type="primary"):
        if not raw_body.strip() and not raw_subject.strip():
            st.error("Please enter email body content or subject.")
        else:
            with st.spinner("Analyzing email threat vectors & calculating SHAP values..."):
                att_list = [a.strip() for a in raw_attachments.split(",") if a.strip()]
                res = EmailAnalysisService.analyze_custom_email(
                    body=raw_body,
                    sender=raw_sender,
                    subject=raw_subject,
                    reply_to=raw_reply_to,
                    attachment_names=att_list,
                    file_name="pasted_email.txt",
                )
                st.session_state.analysis_result = res
                st.session_state.sandbox_results = {}
                st.success("Analysis completed for custom email input!")

# ------------------------------------------------------------------------------
# Tab 3: One-Click Threat Scenarios
# ------------------------------------------------------------------------------
with tab_scenarios:
    st.markdown("Test the dashboard instantly using curated real-world cybersecurity scenarios:")
    num_cols = 3
    sc_cols = st.columns(num_cols)

    for idx, (sc_id, sc_data) in enumerate(PRELOADED_SCENARIOS.items()):
        with sc_cols[idx % num_cols]:
            with st.container(border=True):
                st.markdown(f"**{sc_data['title']}**")
                st.caption(f"Category: `{sc_data['badge']}`")
                if sc_data["attachments"]:
                    st.caption(f"Attachment: `{sc_data['attachments'][0]}`")
                else:
                    st.caption("No attachments")
                
                if st.button(f"Load & Analyze", key=f"btn_sc_{sc_id}", use_container_width=True):
                    with st.spinner(f"Evaluating {sc_data['title']}..."):
                        res = EmailAnalysisService.analyze_custom_email(
                            body=sc_data["body"],
                            sender=sc_data["sender"],
                            subject=sc_data["subject"],
                            reply_to=sc_data.get("reply_to", ""),
                            attachment_names=sc_data["attachments"],
                            file_name=f"{sc_id}.eml",
                        )
                        st.session_state.analysis_result = res
                        st.session_state.sandbox_results = {}
                        st.session_state.url_sandbox_results = {}
                        st.session_state.active_url_sandbox = None
                        st.rerun()

st.divider()

# ==============================================================================
# Email Overview & Review Panel
# ==============================================================================
res = st.session_state.analysis_result

if res is None:
    st.info(
        "👆 **Awaiting Email Input**: Upload an `.eml` file, paste raw text, or select one of the "
        "preloaded threat scenarios above to begin threat analysis."
    )
else:
    # --------------------------------------------------------------------------
    # 1. Clear Verdict Banner
    # --------------------------------------------------------------------------
    is_phish = res.get("is_phishing", False)
    confidence = res.get("confidence_score", 0.0)
    verdict = res.get("verdict", "Unknown")

    if is_phish:
        st.markdown(
            f"""
            <div class="verdict-banner-phish">
                <div style="display: flex; align-items: center; justify-content: space-between;">
                    <div>
                        <h2 style="color: #f85149; margin: 0; font-size: 1.8rem; font-weight: 800;">
                            🚨 VERDICT: PHISHING / MALICIOUS THREAT DETECTED
                        </h2>
                        <p style="color: #ff7b72; margin: 5px 0 0 0; font-size: 1.05rem;">
                            High-risk threat indicators and machine learning attribution classify this email as dangerous.
                        </p>
                    </div>
                    <div style="text-align: right;">
                        <span style="font-size: 2.2rem; font-weight: 800; color: #f85149;">
                            {confidence:.1f}%
                        </span>
                        <div style="color: #8b949e; font-size: 0.85rem; text-transform: uppercase;">Confidence Score</div>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f"""
            <div class="verdict-banner-safe">
                <div style="display: flex; align-items: center; justify-content: space-between;">
                    <div>
                        <h2 style="color: #3fb950; margin: 0; font-size: 1.8rem; font-weight: 800;">
                            🛡️ VERDICT: SAFE / LEGITIMATE EMAIL
                        </h2>
                        <p style="color: #56d364; margin: 5px 0 0 0; font-size: 1.05rem;">
                            No severe malicious indicators or anomalous phishing patterns were detected.
                        </p>
                    </div>
                    <div style="text-align: right;">
                        <span style="font-size: 2.2rem; font-weight: 800; color: #3fb950;">
                            {confidence:.1f}%
                        </span>
                        <div style="color: #8b949e; font-size: 0.85rem; text-transform: uppercase;">Confidence Score</div>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # --------------------------------------------------------------------------
    # 2. Executive Metrics Summary
    # --------------------------------------------------------------------------
    m1, m2, m3, m4, m5 = st.columns(5)
    ml_details = res.get("ml_details", {})
    phish_prob = ml_details.get("phishing_probability", 0.0)
    safe_prob = ml_details.get("safe_probability", 0.0)

    with m1:
        st.metric("Phishing Probability", f"{phish_prob * 100:.1f}%")
    with m2:
        st.metric("Legitimate Probability", f"{safe_prob * 100:.1f}%")
    with m3:
        st.metric("Identified Red Flags", f"{res.get('total_red_flags', 0)}")
    with m4:
        st.metric("Extracted URLs", f"{len(res.get('urls', []))}")
    with m5:
        st.metric("Attachments Found", f"{len(res.get('attachments', []))}")

    # --------------------------------------------------------------------------
    # 3. Email Headers & Origin Inspection Panel
    # --------------------------------------------------------------------------
    metadata = res.get("metadata", {})
    auth = res.get("authentication", {})

    st.markdown("### 📋 Email Headers & Authentication Overview")
    with st.container():
        h_col1, h_col2 = st.columns([2, 1])

        with h_col1:
            st.markdown(f"**Subject:** `{metadata.get('subject') or 'No Subject Specified'}`")
            st.markdown(f"**From:** `{metadata.get('from') or 'N/A'}`")
            
            to_addrs = metadata.get("to", [])
            st.markdown(f"**To:** `{', '.join(to_addrs) if to_addrs else 'N/A'}`")
            
            reply_to = metadata.get("reply_to")
            from_addr = metadata.get("from_address")
            if reply_to:
                if from_addr and (reply_to.lower() not in from_addr.lower() and from_addr.lower() not in reply_to.lower()):
                    st.markdown(f"**Reply-To:** <span style='color: #f85149; font-weight: bold;'>⚠️ {reply_to} (Mismatched Destination!)</span>", unsafe_allow_html=True)
                else:
                    st.markdown(f"**Reply-To:** `{reply_to}`")

            if metadata.get("date"):
                st.caption(f"Date: {metadata.get('date')}")

        with h_col2:
            st.markdown("**Authentication Status:**")
            
            # SPF Pill
            spf_status = auth.get("spf", {}).get("status", "none").upper()
            spf_color = "#3fb950" if spf_status == "PASS" else ("#f85149" if spf_status == "FAIL" else "#8b949e")
            st.markdown(f"- **SPF Record:** <span style='color: {spf_color}; font-weight: bold;'>{spf_status}</span>", unsafe_allow_html=True)

            # DKIM Pill
            dkim_status = auth.get("dkim", {}).get("status", "none").upper()
            dkim_color = "#3fb950" if dkim_status == "PASS" else ("#f85149" if dkim_status == "FAIL" else "#8b949e")
            st.markdown(f"- **DKIM Signature:** <span style='color: {dkim_color}; font-weight: bold;'>{dkim_status}</span>", unsafe_allow_html=True)

            # DMARC Pill
            dmarc_status = auth.get("dmarc", {}).get("status", "none").upper()
            dmarc_color = "#3fb950" if dmarc_status == "PASS" else ("#f85149" if dmarc_status == "FAIL" else "#8b949e")
            st.markdown(f"- **DMARC Policy:** <span style='color: {dmarc_color}; font-weight: bold;'>{dmarc_status}</span>", unsafe_allow_html=True)

    st.divider()

    # --------------------------------------------------------------------------
    # 4. Human-Readable Red Flags & SHAP Attribution
    # --------------------------------------------------------------------------
    rf_col, shap_col = st.columns([1, 1])

    with rf_col:
        st.markdown("### 🚩 Human-Readable Red Flags")
        red_flags = res.get("red_flags", [])

        if red_flags:
            for rf in red_flags:
                sev = rf.get("severity", "Low")
                badge_class = f"badge-{sev.lower()}"
                st.markdown(
                    f"""
                    <div class="soc-card">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                            <span style="font-weight: 700; font-size: 0.95rem; color: #e6edf3;">
                                {rf.get('flag_name')}
                            </span>
                            <span class="{badge_class}">{sev}</span>
                        </div>
                        <div style="font-size: 0.88rem; color: #8b949e; line-height: 1.45;">
                            {rf.get('description')}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.success("✅ No critical red flags or heuristic anomalies were triggered.")

    with shap_col:
        st.markdown("### 🧠 SHAP Model Explainability")
        st.markdown(
            "Feature contributions calculated by our **TreeExplainer**. "
            "Keywords with positive impact strongly influenced the model's phishing decision:"
        )

        top_shap = ml_details.get("top_shap_features", [])
        if top_shap:
            shap_data = []
            for item in top_shap[:8]:
                shap_data.append({
                    "Keyword Token": item["feature"],
                    "SHAP Impact Weight": float(item["contribution"]),
                })
            shap_df = pd.DataFrame(shap_data)

            # Display SHAP bar chart
            st.bar_chart(
                shap_df.set_index("Keyword Token"),
                color="#f85149" if is_phish else "#3fb950",
            )

            # Tabular breakdown
            st.caption("Top Word Contributions:")
            for item in top_shap[:5]:
                st.markdown(f"- Keyword **`{item['feature']}`**: SHAP weight `+{item['contribution']:.4f}`")
        else:
            st.info("No dominant single-word token drivers exceeded the attribution threshold.")

    st.divider()

    # --------------------------------------------------------------------------
    # 5. Email Attachments & On-Demand Docker Sandbox
    # --------------------------------------------------------------------------
    st.markdown("### 📦 Email Attachments & On-Demand Sandbox Detonation")
    attachments = res.get("attachments", [])

    if not attachments:
        st.info("ℹ️ No attachments were detected in this email.")
    else:
        st.markdown(
            "Each detected attachment can be submitted to our **isolated on-demand Docker sandbox** "
            "for deep static analysis, behavioral inspection, and cryptographic verification:"
        )

        for i, att in enumerate(attachments):
            fname = att.get("filename", f"attachment_{i+1}")
            ext = att.get("extension", "")
            size_bytes = att.get("size_bytes", 0)
            is_danger = att.get("is_dangerous_extension", False)
            content_type = att.get("content_type", "application/octet-stream")

            # Check if this sample was detonated
            has_detonated = fname in st.session_state.sandbox_results
            sand_res = st.session_state.sandbox_results.get(fname)

            with st.container():
                att_c1, att_c2, att_c3, att_c4 = st.columns([3, 2, 2, 2])
                
                with att_c1:
                    icon = "⚠️" if is_danger else "📄"
                    st.markdown(f"**{icon} `{fname}`**")
                    if size_bytes > 0:
                        st.caption(f"Size: {size_bytes / 1024:.1f} KB | MIME: `{content_type}`")
                    else:
                        st.caption(f"MIME: `{content_type}`")

                with att_c2:
                    if is_danger:
                        st.markdown("<span class='badge-critical'>High-Risk Extension</span>", unsafe_allow_html=True)
                    else:
                        st.markdown("<span class='badge-clean'>Standard File</span>", unsafe_allow_html=True)

                with att_c3:
                    if has_detonated:
                        verdict_color = "#f85149" if sand_res["verdict"] == "Malicious" else "#3fb950"
                        st.markdown(
                            f"<span style='color: {verdict_color}; font-weight: bold;'>Detonated: {sand_res['verdict']}</span>",
                            unsafe_allow_html=True,
                        )
                        st.caption(f"SHA-256: `{sand_res['sha256'][:12]}...`")
                    else:
                        st.caption("Awaiting detonation")

                with att_c4:
                    button_label = "🔬 View Sandbox Logs" if has_detonated else "▶ Run in Sandbox"
                    if st.button(button_label, key=f"sand_btn_{i}_{fname}", type="primary" if is_danger else "secondary", use_container_width=True):
                        st.session_state.active_sandbox_att = att
                        show_sandbox_modal(att)

        # Interactive Drawer fallback for quick inspection
        if st.session_state.active_sandbox_att is not None:
            active_name = st.session_state.active_sandbox_att.get("filename")
            if active_name in st.session_state.sandbox_results:
                active_res = st.session_state.sandbox_results[active_name]
                with st.expander(f"🔍 Interactive Sandbox Terminal Drawer — `{active_name}`", expanded=True):
                    st.markdown(f"**Engine:** `{active_res['engine']}` | **Verdict:** `{active_res['verdict']}` | **SHA-256:** `{active_res['sha256']}`")
                    st.code("\n".join(active_res["logs"]), language="bash")

    st.divider()

    # --------------------------------------------------------------------------
    # 6. URL Sandbox & Link Inspector
    # --------------------------------------------------------------------------
    st.markdown("### 🌐 URL Sandbox & Link Inspector")
    urls = res.get("urls", [])

    tracker_count = sum(1 for u in urls if u.get("is_tracker", False))
    shortener_count = sum(1 for u in urls if u.get("is_shortener", False))
    ip_url_count = sum(1 for u in urls if u.get("is_ip_address", False))

    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    with kpi1:
        st.metric("Total Links Extracted", len(urls))
    with kpi2:
        st.metric("IP Loggers / Trackers", tracker_count, delta="High Risk" if tracker_count > 0 else "Clean", delta_color="inverse")
    with kpi3:
        st.metric("Obfuscated Shorteners", shortener_count, delta="Concealed" if shortener_count > 0 else "None", delta_color="inverse")
    with kpi4:
        st.metric("Raw IP Links", ip_url_count, delta="Direct IP" if ip_url_count > 0 else "DNS Validated", delta_color="inverse")

    st.markdown(
        "Inspect hyperlinks extracted from this email or trace arbitrary URLs. "
        "Detonation executes inside an ephemeral, network-isolated container to trace redirect hops, "
        "unmask final destinations, and capture HTTP response headers without running malicious payloads on the host."
    )

    if urls:
        # Build selectable options
        url_options = [u.get("url", "") for u in urls if u.get("url")]
        url_options.append("➕ Enter Custom URL...")

        sel_col1, sel_col2 = st.columns([3, 1])
        with sel_col1:
            selected_url = st.selectbox(
                "Select an extracted hyperlink to inspect or detonate:",
                options=url_options,
                key="url_inspector_select",
            )
            if selected_url == "➕ Enter Custom URL...":
                custom_url_input = st.text_input(
                    "Enter URL to Sandbox Detonate:",
                    placeholder="https://grabify.link/EXP90821",
                    key="custom_url_input_review",
                )
                target_url_to_run = custom_url_input.strip()
            else:
                target_url_to_run = selected_url

        with sel_col2:
            st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
            detonate_btn = st.button(
                "🚀 Detonate/Trace URL in Sandbox",
                type="primary",
                use_container_width=True,
                key="detonate_url_btn",
            )

        # Trigger Detonation
        if detonate_btn and target_url_to_run:
            if not target_url_to_run.startswith(("http://", "https://")):
                target_url_to_run = "https://" + target_url_to_run
            with st.spinner(f"Spawning isolated container & tracing hops for {target_url_to_run}..."):
                url_sandbox_res = run_url_sandbox(target_url_to_run)
                st.session_state.url_sandbox_results[target_url_to_run] = url_sandbox_res
                st.session_state.active_url_sandbox = target_url_to_run
            st.success(f"URL Sandbox Detonation complete for: {target_url_to_run}")

        # Active Detonation Results Display
        active_u = st.session_state.active_url_sandbox or (target_url_to_run if target_url_to_run in st.session_state.url_sandbox_results else None)
        if active_u and active_u in st.session_state.url_sandbox_results:
            u_res = st.session_state.url_sandbox_results[active_u]
            with st.expander(f"🔬 Live URL Sandbox Inspection Drawer — `{active_u}`", expanded=True):
                m_c1, m_c2, m_c3, m_c4 = st.columns(4)
                with m_c1:
                    v_color = "#f85149" if u_res["verdict"] == "Malicious" else ("#d29922" if u_res["verdict"] == "Suspicious" else "#3fb950")
                    st.markdown(f"**Verdict:** <span style='color: {v_color}; font-weight: bold;'>{u_res['verdict']}</span>", unsafe_allow_html=True)
                with m_c2:
                    st.markdown(f"**Threat Level:** `{u_res['threat_level']}`")
                with m_c3:
                    st.markdown(f"**Risk Score:** `{u_res['risk_score']}/100`")
                with m_c4:
                    st.markdown(f"**Status Code:** `{u_res['status_code'] or 'N/A'}`")

                # Destination trace
                st.markdown("#### 🔗 Redirect Hop Tracing")
                st.markdown(f"- **Submitted URL:** `{u_res['target_url']}`")
                st.markdown(f"- **Final Resolved Destination:** `{u_res['final_url']}`")
                if u_res.get("is_redirected"):
                    st.warning(f"⚠️ Traced {len(u_res.get('redirect_hops', []))} redirection hop(s) concealing real destination.")
                else:
                    st.caption("Direct destination: no redirects encountered.")

                if u_res.get("redirect_hops"):
                    st.caption("Redirect Chain:")
                    chain_data = []
                    for h in u_res["redirect_hops"]:
                        chain_data.append({
                            "Hop #": h.get("hop"),
                            "HTTP Status": f"HTTP {h.get('status_code')}",
                            "Redirect Target URL": h.get("url"),
                        })
                    st.dataframe(pd.DataFrame(chain_data), use_container_width=True)

                if u_res.get("matched_indicators"):
                    st.markdown("#### 🚨 Behavioral Threat Indicators")
                    for ind in u_res["matched_indicators"]:
                        st.markdown(f"- 🔴 **{ind}**")

                # Real-time Terminal Log Window
                st.markdown("#### 📜 Container Detonation Logs")
                st.caption(f"Engine: {u_res['engine']} | Container ID: {u_res.get('container_id', 'N/A')} | Runtime: {u_res.get('execution_time_sec', 0)}s")
                log_text = "\n".join(u_res.get("logs", []))
                st.markdown(f'<div class="terminal-window">{log_text}</div>', unsafe_allow_html=True)

                if u_res.get("headers"):
                    with st.container(border=True):
                        st.markdown("📋 **Captured Response Headers**")
                        st.json(u_res["headers"])

        # Extracted URLs Master Table
        with st.expander(f"📋 Extracted Hyperlinks Master Table ({len(urls)})", expanded=False):
            url_rows = []
            for u in urls:
                status_tag = "Normal"
                if u.get("is_tracker"):
                    status_tag = "🚨 IP LOGGER"
                elif u.get("is_shortener"):
                    status_tag = "⚠️ SHORTENER"
                elif u.get("is_ip_address"):
                    status_tag = "⚠️ NUMERIC IP"

                url_rows.append({
                    "Original URL": u.get("url"),
                    "Domain": u.get("domain"),
                    "Final Destination URL": u.get("final_url", u.get("url")),
                    "Threat Classification": status_tag,
                    "Redirected?": "YES" if u.get("is_redirected") else "No",
                    "HTTP Status": u.get("status_code") or "N/A",
                    "Anchor Mismatch?": "⚠️ YES" if u.get("is_deceptive_anchor") else "No",
                })
            st.dataframe(pd.DataFrame(url_rows), use_container_width=True)
    else:
        st.info("No hyperlinks were extracted from this email. You can detonate any arbitrary link below:")
        col_m1, col_m2 = st.columns([3, 1])
        with col_m1:
            manual_url = st.text_input("Enter URL to Sandbox Detonate:", placeholder="https://grabify.link/EXP90821", key="manual_url_no_email")
        with col_m2:
            st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
            man_detonate_btn = st.button("🚀 Detonate URL in Sandbox", key="manual_detonate_btn", type="primary", use_container_width=True)

        if man_detonate_btn and manual_url.strip():
            t_url = manual_url.strip()
            if not t_url.startswith(("http://", "https://")):
                t_url = "https://" + t_url
            with st.spinner("Spawning isolated sandbox container..."):
                res_m = run_url_sandbox(t_url)
                st.session_state.url_sandbox_results[t_url] = res_m
                st.session_state.active_url_sandbox = t_url
            st.rerun()

        if st.session_state.active_url_sandbox and st.session_state.active_url_sandbox in st.session_state.url_sandbox_results:
            u_res = st.session_state.url_sandbox_results[st.session_state.active_url_sandbox]
            with st.expander(f"🔬 Live URL Sandbox Inspection Drawer — `{st.session_state.active_url_sandbox}`", expanded=True):
                m_c1, m_c2, m_c3, m_c4 = st.columns(4)
                with m_c1:
                    v_color = "#f85149" if u_res["verdict"] == "Malicious" else ("#d29922" if u_res["verdict"] == "Suspicious" else "#3fb950")
                    st.markdown(f"**Verdict:** <span style='color: {v_color}; font-weight: bold;'>{u_res['verdict']}</span>", unsafe_allow_html=True)
                with m_c2:
                    st.markdown(f"**Threat Level:** `{u_res['threat_level']}`")
                with m_c3:
                    st.markdown(f"**Risk Score:** `{u_res['risk_score']}/100`")
                with m_c4:
                    st.markdown(f"**Status Code:** `{u_res['status_code'] or 'N/A'}`")
                log_text = "\n".join(u_res.get("logs", []))
                st.markdown(f'<div class="terminal-window">{log_text}</div>', unsafe_allow_html=True)

    # --------------------------------------------------------------------------
    # 7. Raw Email Message Preview
    # --------------------------------------------------------------------------
    with st.expander("📄 View Parsed Email Body Content", expanded=False):
        parsed_body = ""
        # Try finding body in request or result
        if hasattr(uploaded_file, "getvalue"):
            pass
        st.text_area(
            "Parsed Plain-Text Body",
            value=res.get("body", {}).get("plain_text", "") or "No plain-text body content extracted.",
            height=150,
            disabled=True,
        )

st.markdown("---")
st.caption(
    "🛡️ PhishGuard SOC Dashboard | Linux / Python Project (Sem 3) | "
    "Powered by FastAPI, Streamlit, XGBoost, SHAP & Docker."
)
