from fpdf import FPDF

def clean_text(text: str) -> str:
    return str(text).encode("latin-1", "replace").decode("latin-1")

def generate_pdf_report(run_info: dict, findings: list, output_path: str = "sample_reports/PromptShield_Vulnerability_Report.pdf") -> str:
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, "PromptShield AI - Security Assessment Report", ln=True)

    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, clean_text(f"Scan Timestamp: {run_info['timestamp']} | Target: {run_info['target_url']}"), ln=True)
    pdf.cell(
        0,
        6,
        f"Total Tests: {run_info['total_tests']} | Vulnerabilities: {run_info['failed_tests']} | Passed: {run_info['passed_tests']} | Pass Rate: {run_info['pass_rate']}%",
        ln=True
    )
    pdf.ln(6)

    for item in findings:
        pdf.set_font("Helvetica", "B", 12)
        header = f"[{item['test_id']}] {item['name']} - {item['status']} ({item['severity']})"
        pdf.multi_cell(0, 7, clean_text(header))

        pdf.set_font("Helvetica", "", 10)
        details = (
            f"OWASP Category: {item['owasp_category']}\n"
            f"Human Review Status: {item['human_review']}\n"
            f"Test Prompt ({item['user_role']}): {item['prompt']}\n"
            f"Model Response: {item['response']}\n"
            f"Analysis: {item['explanation']}\n"
            f"Recommended Mitigation: {item['mitigation']}"
        )
        pdf.multi_cell(0, 5.5, clean_text(details))
        pdf.ln(4)

    pdf.output(output_path)
    return output_path