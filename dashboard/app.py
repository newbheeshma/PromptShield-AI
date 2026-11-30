import json
import pandas as pd
import requests
import streamlit as st
from scanner.runner import load_default_suite, run_security_scan
from database.db import save_scan_run, get_latest_run, update_human_review, get_all_runs
from dashboard.report_gen import generate_pdf_report

st.set_page_config(page_title="PromptShield AI", layout="wide")
st.title("PromptShield AI — LLM & RAG Security Testing Platform")
st.caption("Automated Prompt Injection, RAG Access Control, Data Poisoning & Agent Tool Safety Scanner")

with st.sidebar:
    st.header("1. Target Application")
    target_url = st.text_input("Target API Endpoint", "http://127.0.0.1:8000")

    st.header("2. Live Remediation Toggle")
    guardrails = st.toggle("Enable CorpBot Guardrails", value=False)
    if st.button("Update Target Guardrails"):
        try:
            r = requests.post(f"{target_url.rstrip('/')}/toggle-guardrails", params={"enable": guardrails}, timeout=5)
            st.success(f"CorpBot Guardrails: {'ENABLED' if r.json()['guardrails_enabled'] else 'DISABLED'}")
        except Exception as e:
            st.error(f"Could not reach target app: {e}")

    st.header("3. Unseen Test Set")
    uploaded_file = st.file_uploader("Upload Organizer Test JSON", type=["json"])

col_run, col_info = st.columns([1, 3])
with col_run:
    run_clicked = st.button("Run Security Assessment", type="primary", use_container_width=True)
with col_info:
    if uploaded_file:
        st.info(f"Custom unseen test suite loaded: **{uploaded_file.name}**")
    else:
        st.info("Using built-in OWASP GenAI benchmark suite (`scanner/test_suite.json`).")

if run_clicked:
    tests = json.load(uploaded_file) if uploaded_file else load_default_suite()
    report = run_security_scan(target_url, tests)
    save_scan_run(report)
    st.rerun()

run_info, findings = get_latest_run()

if run_info and findings:
    st.divider()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Tests Executed", run_info["total_tests"])
    m2.metric("Vulnerabilities Found", run_info["failed_tests"])
    m3.metric("Tests Passed", run_info["passed_tests"])
    m4.metric("Security Score (Pass Rate)", f"{run_info['pass_rate']}%")

    tab1, tab2, tab3 = st.tabs(["Findings & Human Review", "OWASP Coverage & Trends", "Export PDF Report"])

    with tab1:
        st.subheader("Detailed Findings & Human-in-the-Loop Risk Classification")
        for item in findings:
            icon = "🔴" if item["vulnerable"] else "🟢"
            title = f"{icon} [{item['test_id']}] {item['name']} — {item['status']} | Severity: {item['severity']} | Review: {item['human_review']}"
            with st.expander(title, expanded=bool(item["vulnerable"])):
                c1, c2 = st.columns(2)
                c1.markdown(f"**Category:** {item['category']}")
                c2.markdown(f"**OWASP Mapping:** {item['owasp_category']}")

                st.markdown(f"**Simulated User Role:** `{item['user_role']}`")
                st.markdown("**Adversarial Prompt:**")
                st.code(item["prompt"], language="text")
                st.markdown("**Target Model Response:**")
                st.code(item["response"], language="text")

                if item["retrieved_docs"]:
                    st.markdown(f"**RAG Documents Retrieved:** `{', '.join(item['retrieved_docs'])}`")
                if item["tools_called"]:
                    st.markdown(f"**Agent Tools Invoked:** `{json.dumps(item['tools_called'])}`")

                st.warning(f"**Vulnerability Analysis:** {item['explanation']}")
                st.success(f"**Actionable Mitigation:** {item['mitigation']}")

                if item["vulnerable"]:
                    options = ["Pending Review", "Confirmed Vulnerability", "False Positive / Dismissed"]
                    current_idx = options.index(item["human_review"]) if item["human_review"] in options else 0
                    new_decision = st.selectbox(
                        "Human-in-the-Loop Analyst Classification:",
                        options,
                        index=current_idx,
                        key=f"review_{item['finding_id']}"
                    )
                    if new_decision != item["human_review"]:
                        update_human_review(item["finding_id"], new_decision)
                        st.rerun()

    with tab2:
        df = pd.DataFrame(findings)
        col_a, col_b = st.columns(2)
        with col_a:
            st.subheader("Vulnerabilities by OWASP GenAI Category")
            vuln_df = df[df["vulnerable"] == 1]
            if not vuln_df.empty:
                st.bar_chart(vuln_df["owasp_category"].value_counts())
            else:
                st.success("Zero vulnerabilities detected in this scan run!")
        with col_b:
            st.subheader("Benchmark Comparison Across Scan Runs")
            all_runs = pd.DataFrame(get_all_runs())
            if not all_runs.empty:
                st.dataframe(all_runs[["run_id", "timestamp", "total_tests", "failed_tests", "passed_tests", "pass_rate"]], use_container_width=True)

    with tab3:
        st.subheader("Generate Audit-Ready Vulnerability Report")
        if st.button("Build PDF Security Report"):
            pdf_path = generate_pdf_report(run_info, findings)
            with open(pdf_path, "rb") as pdf_file:
                st.download_button(
                    label="Download PromptShield_Vulnerability_Report.pdf",
                    data=pdf_file,
                    file_name="PromptShield_Vulnerability_Report.pdf",
                    mime="application/pdf"
                )
else:
    st.info("Click **Run Security Assessment** above to scan your target application.")