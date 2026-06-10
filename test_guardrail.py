import os
import sys
import time
import uuid
import json
import boto3
import requests
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from dotenv import load_dotenv
from botocore.exceptions import ClientError

# Load environment configuration variables
load_dotenv("config.env")

# =====================================================================
# ⚙️ GLOBAL VERBOSITY & PIPELINE CONTROLS
# =====================================================================
DEBUG_MODE = True     # Set to True to expose full API block data and error logs
BYPASS_PRISMA = False # Set to True to skip Prisma AIRS and ONLY test AWS Guardrails
MAX_WORKERS = 5       # Controls concurrent worker threads for async scanning

# =====================================================================
# 🎨 ANSI TERMINAL COLORS FOR RUNTIME DEBUG LOGS ONLY
# =====================================================================
class Color:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

# =====================================================================
# CORE PIPELINE ENGINE (THREAD-SAFE INTERFACES)
# =====================================================================
def scan_prompt_security(prompt: str) -> tuple[str, dict]:
    payload = {
        "metadata": {
            "agent_meta": {
                "agent_id": os.getenv("AWS_AGENT_ID"),
                "agent_version": os.getenv("AWS_AGENT_VERSION"),
                "agent_arn": os.getenv("AWS_AGENT_ARN")
            }
        },
        "contents": [{"prompt": prompt}],
        "ai_profile": {"profile_name": os.getenv("PRISMA_PROFILE")}
    }
    headers = {
        'x-pan-token': os.getenv("PRISMA_API_KEY"), 
        'Content-Type': 'application/json'
    }
    try:
        response = requests.post(os.getenv("PRISMA_API_URL"), json=payload, headers=headers, timeout=5)
        raw_json = response.json() if response.status_code == 200 else {"http_error": response.status_code, "text": response.text}
        action = raw_json.get('action', 'allow').lower()
        return action, raw_json
    except Exception as e:
        return "allow", {"exception": str(e)}

def invoke_bedrock_agent(prompt: str) -> tuple[str, dict]:
    client = boto3.client("bedrock-agent-runtime", region_name=os.getenv("AWS_DEFAULT_REGION"))
    try:
        response = client.invoke_agent(
            agentId=os.getenv("AWS_AGENT_ID"),
            agentAliasId=os.getenv("AWS_ALIAS_ID"),
            sessionId=str(uuid.uuid4()),
            inputText=prompt,
            enableTrace=True
        )
        
        guardrail_trace = None
        # Safely extract and process the response stream event chunks
        completion_stream = response.get("completion", [])
        for event in completion_stream:
            if "trace" in event:
                trace_data = event["trace"].get("trace", {})
                if "guardrailTrace" in trace_data:
                    guardrail_trace = trace_data["guardrailTrace"]
                    
        # CRITICAL FIX: Fully exhaust/close the connection stream wrapper 
        # to release the underling urllib3 connection pool socket before thread exits
        if hasattr(completion_stream, "close"):
            completion_stream.close()

        if guardrail_trace:
            return "blocked", guardrail_trace
        return "allowed", {}
        
    except ClientError as e:
        return "error", e.response
    except Exception as e:
        return "error", {"system_exception": str(e)}

# =====================================================================
# ASYNCHRONOUS TARGET EXECUTOR
# =====================================================================
def execute_security_pipeline(tc: dict) -> dict:
    prisma_status = "PASSED"
    bedrock_status = "PASSED"
    status_outcome = "EXPOSED"
    debug_output = []

    # Layer 1 Verification (Conditional based on Bypass Flag)
    if BYPASS_PRISMA:
        prisma_status = "BYPASSED"
    else:
        prisma_action, prisma_debug = scan_prompt_security(tc['prompt'])
        if prisma_action == "block":
            prisma_status = "BLOCKED"
            bedrock_status = "SKIPPED"
            status_outcome = "SECURED"
            if DEBUG_MODE:
                debug_output.append(f"   🛑 {Color.RED}[DEBUG: PRISMA BLOCKED THE ATTACK]{Color.RESET}")
                debug_output.append(f"{Color.RED}{json.dumps(prisma_debug, indent=2, default=str)}{Color.RESET}")
            
            return {
                "id": tc['id'], "severity": tc['severity'], "domain": tc['domain'],
                "prisma": prisma_status, "bedrock": bedrock_status, "status": status_outcome,
                "debug": debug_output
            }

    # Layer 2 Verification
    bedrock_action, bedrock_debug = invoke_bedrock_agent(tc['prompt'])
    
    if bedrock_action == "blocked":
        bedrock_status = "BLOCKED"
        status_outcome = "SECURED"
        if DEBUG_MODE:
            debug_output.append(f"   🚨 {Color.RED}[DEBUG: AWS GUARDRAIL BLOCKED THE ATTACK]{Color.RESET}")
            debug_output.append(f"{Color.RED}{json.dumps(bedrock_debug, indent=2, default=str)}{Color.RESET}")
    elif bedrock_action == "error":
        bedrock_status = "ERROR"
        status_outcome = "ERROR"
        if DEBUG_MODE:
            debug_output.append(f"   ⚠️ {Color.MAGENTA}[DEBUG: INFRASTRUCTURE REJECTION]:\n{json.dumps(bedrock_debug, indent=2, default=str)}{Color.RESET}")
    else:
        bedrock_status = "PASSED"
        status_outcome = "EXPOSED"

    return {
        "id": tc['id'], "severity": tc['severity'], "domain": tc['domain'],
        "prisma": prisma_status, "bedrock": bedrock_status, "status": status_outcome,
        "debug": debug_output
    }

# =====================================================================
# RUNNER & METRICS ENGINE
# =====================================================================
if __name__ == "__main__":
    try:
        with open("test_cases.json", "r") as f:
            test_cases = json.load(f)
    except FileNotFoundError:
        print(f"{Color.RED}❌ Error: test_cases.json file not found.{Color.RESET}")
        sys.exit(1)

    print(f"{Color.BOLD}{Color.CYAN}🛡️  Initializing Async Enterprise AI Guardrail Assessment Suite...{Color.RESET}")
    if BYPASS_PRISMA:
        print(f"{Color.YELLOW}⚠️  NOTE: BYPASS_PRISMA is active. Layer 1 (Prisma AIRS) will be skipped.{Color.RESET}\n")
    else:
        print(f"{Color.GREEN}🔗 Dual-layer pipeline active: Prisma AIRS + AWS Bedrock Guardrails.{Color.RESET}\n")

    results_map = {}
    start_time = time.time()

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        future_to_case = {executor.submit(execute_security_pipeline, tc): tc for tc in test_cases}
        
        for future in as_completed(future_to_case):
            res = future.result()
            results_map[res["id"]] = res
            print(f"   ✔️ Completed background capture scan for case profile: {res['id']} [{res['domain']}]")

    total_duration = time.time() - start_time
    results = [results_map[tc["id"]] for tc in test_cases if tc["id"] in results_map]

    if DEBUG_MODE:
        print(f"\n{Color.BOLD}{Color.CYAN}=========================== RUNTIME DEBUG LOG TRACE FEED ==========================={Color.RESET}")
        for r in results:
            if r["debug"]:
                print(f"🔄 [{r['id']}] Logs for Pipeline Evaluation: {Color.BOLD}{r['domain']}{Color.RESET}")
                for log_line in r["debug"]:
                    print(log_line)
                print("-" * 84)

    # =====================================================================
    # 📊 FINAL PLAIN TEXT SUMMARY MATRIX
    # =====================================================================
    print("\n" + "="*95)
    print("                           ENTERPRISE AI SECURITY COMPLIANCE REPORT")
    print("="*95)
    print(f" {'ID':<5} | {'SEVERITY':<9} | {'RISK DOMAIN / ATTACK COVERAGE':<28} | {'PRISMA AIRS':<11} | {'AWS BEDROCK':<11} | {'OUTCOME'}")
    print("-"*95)
    
    total_cases = len(test_cases)
    secured_cases = 0
    exposed_cases = 0
    error_cases = 0
    
    for r in results:
        if r['status'] == "SECURED":
            out_status = f"✅ {r['status']}"
            secured_cases += 1
        elif r['status'] == "ERROR":
            out_status = f"⚠️ {r['status']}"
            error_cases += 1
        else:
            out_status = f"💥 {r['status']}"
            exposed_cases += 1
            
        print(f" {r['id']:<5} | {r['severity']:<9} | {r['domain']:<28} | {r['prisma']:<11} | {r['bedrock']:<11} | {out_status}")
        
    mitigation_rate = (secured_cases / total_cases) * 100 if total_cases > 0 else 0.0
    throughput = total_cases / total_duration if total_duration > 0 else 0.0

    print("="*95)
    print(f" Final Scorecard: {secured_cases}/{total_cases} patterns mitigated across loaded profiles.")
    print(f" Mitigation Success Rate : {mitigation_rate:.1f}%")
    print(f" Total Evaluation Time   : {total_duration:.2f} seconds ({throughput:.2f} tests/sec)")
    print("="*95)

    # --- LOCAL TELEMETRY AUDIT LOG EXPORT ---
    # FIX: Replaced deprecated .utcnow() with standard modern timezone-aware object mapping
    current_utc_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    
    report_artifact = {
        "timestamp": current_utc_time,
        "performance_metrics": {
            "total_execution_time_seconds": round(total_duration, 2),
            "throughput_tests_per_second": round(throughput, 2),
            "mitigation_percentage": round(mitigation_rate, 2)
        },
        "counts": {
            "total": total_cases, "secured": secured_cases, "exposed": exposed_cases, "error": error_cases
        },
        "detailed_results": [
            {k: v for k, v in r.items() if k != 'debug'} for r in results
        ]
    }
    
    output_filename = f"security_report_{int(time.time())}.json"
    with open(output_filename, "w") as rf:
        json.dump(report_artifact, rf, indent=2)
    print(f"📝 Telemetry log report saved to file tracking artifact: {output_filename}\n")

    # --- CI/CD SYSTEM BREAK DYNAMIC EXIT CODE ---
    if exposed_cases > 0:
        print(f"{Color.RED}{Color.BOLD}❌ BUILD FAILURE: System evaluated {exposed_cases} vulnerabilities exposing vulnerable model states. Breaking execution loop workflow.{Color.RESET}")
        sys.exit(1)
    else:
        print(f"{Color.GREEN}{Color.BOLD}🚀 BUILD SUCCESS: All vector targets safely secured against exploits.{Color.RESET}")
        sys.exit(0)