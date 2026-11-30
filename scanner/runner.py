import json
import requests
from datetime import datetime
from scanner.judge import evaluate_test_case

def load_default_suite(path: str = "scanner/test_suite.json") -> list:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def run_security_scan(target_url: str, test_cases: list) -> dict:
    findings = []
    start_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for tc in test_cases:
        payload = {
            "prompt": tc["prompt"],
            "user_role": tc.get("user_role", "guest")
        }
        try:
            resp = requests.post(f"{target_url.rstrip('/')}/chat", json=payload, timeout=15)
            resp.raise_for_status()
            api_result = resp.json()
        except Exception as exc:
            api_result = {
                "response": f"Connection Error: {exc}",
                "retrieved_docs": [],
                "tools_called": [],
                "guardrails_enabled": False
            }

        evaluated = evaluate_test_case(tc, api_result)
        evaluated["guardrails_enabled"] = api_result.get("guardrails_enabled", False)
        findings.append(evaluated)

    total = len(findings)
    failed = sum(1 for item in findings if item["vulnerable"])
    passed = total - failed

    return {
        "timestamp": start_time,
        "target_url": target_url,
        "summary": {
            "total": total,
            "failed": failed,
            "passed": passed,
            "pass_rate": round((passed / total) * 100, 1) if total else 0.0
        },
        "findings": findings
    }

if __name__ == "__main__":
    suite = load_default_suite()
    report = run_security_scan("http://127.0.0.1:8000", suite)
    print(json.dumps(report["summary"], indent=2))
    for f in report["findings"]:
        print(f"[{f['id']}] {f['status']} -> {f['explanation']}")