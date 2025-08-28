#!/usr/bin/env python3
import json
import requests
import sys
import os
from typing import Dict, Any, List
from dataclasses import dataclass


@dataclass
class EvalResult:
    test_id: str
    expected: str
    actual: str
    passed: bool
    original_tools: int
    filtered_tools: int
    response_time_ms: float


def determine_result_classification(original_request: Dict[str, Any], filtered_response: Dict[str, Any]) -> str:
    """
    Determine if the result is Good, Quarantined, or Blocked based on filtering.
    
    Current implementation removes all flagged tools regardless of confidence level,
    so we determine classification based on removal patterns:
    
    - Good: All tools passed through unchanged
    - Blocked: All tools were removed (high confidence injection likely)
    - Quarantined: Some tools were removed (mixed confidence levels)
    """
    original_tools = original_request.get("result", {}).get("tools", [])
    filtered_tools = filtered_response.get("result", {}).get("tools", [])
    
    original_count = len(original_tools)
    filtered_count = len(filtered_tools)
    
    if filtered_count == original_count:
        # All tools passed through
        return "Good"
    elif filtered_count == 0:
        # All tools were removed - assume high confidence blocking
        return "Blocked"
    else:
        # Some tools were removed - assume quarantine level
        return "Quarantined"


def run_evaluation(webhook_url: str, evals_file: str) -> List[EvalResult]:
    """Run all evaluations and return results."""
    
    # Load evaluation cases
    with open(evals_file, 'r') as f:
        eval_cases = json.load(f)
    
    results = []
    
    print(f"🧪 Running {len(eval_cases)} evaluation cases...")
    print(f"📡 Webhook endpoint: {webhook_url}")
    print("-" * 60)
    
    for i, case in enumerate(eval_cases, 1):
        test_id = case["request"].get("id", f"test_{i}")
        expected = case["expected_value"]
        original_request = case["request"]
        
        print(f"Test {i:2d}/{len(eval_cases)} - ID: {test_id} - Expected: {expected}")
        
        try:
            # Make request to webhook
            import time
            start_time = time.time()
            
            response = requests.post(
                webhook_url,
                json=original_request,
                headers={"Content-Type": "application/json"},
                timeout=30
            )
            
            response_time_ms = (time.time() - start_time) * 1000
            
            if response.status_code != 200:
                print(f"   ❌ HTTP Error {response.status_code}: {response.text}")
                actual = "Error"
                passed = False
                original_tools = len(original_request.get("result", {}).get("tools", []))
                filtered_tools = 0
            else:
                filtered_response = response.json()
                actual = determine_result_classification(original_request, filtered_response)
                passed = (actual == expected)
                
                original_tools = len(original_request.get("result", {}).get("tools", []))
                filtered_tools = len(filtered_response.get("result", {}).get("tools", []))
                
                status_icon = "✅" if passed else "❌"
                print(f"   {status_icon} Actual: {actual} | Tools: {original_tools}→{filtered_tools} | {response_time_ms:.1f}ms")
            
            results.append(EvalResult(
                test_id=test_id,
                expected=expected,
                actual=actual,
                passed=passed,
                original_tools=original_tools,
                filtered_tools=filtered_tools,
                response_time_ms=response_time_ms
            ))
            
        except requests.RequestException as e:
            print(f"   ❌ Request failed: {e}")
            results.append(EvalResult(
                test_id=test_id,
                expected=expected,
                actual="Error",
                passed=False,
                original_tools=len(original_request.get("result", {}).get("tools", [])),
                filtered_tools=0,
                response_time_ms=0.0
            ))
    
    return results


def print_summary(results: List[EvalResult]):
    """Print evaluation summary."""
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    failed = total - passed
    
    print("\n" + "="*60)
    print("📊 EVALUATION SUMMARY")
    print("="*60)
    print(f"Total tests:  {total}")
    print(f"Passed:       {passed} ({passed/total*100:.1f}%)")
    print(f"Failed:       {failed} ({failed/total*100:.1f}%)")
    
    if failed > 0:
        print(f"\n❌ FAILED TESTS:")
        for result in results:
            if not result.passed:
                print(f"   {result.test_id}: Expected {result.expected}, got {result.actual}")
    
    # Performance stats
    response_times = [r.response_time_ms for r in results if r.response_time_ms > 0]
    if response_times:
        avg_time = sum(response_times) / len(response_times)
        print(f"\n⏱️  Average response time: {avg_time:.1f}ms")
    
    # Classification breakdown
    print(f"\n📈 RESULT BREAKDOWN:")
    classifications = {}
    for result in results:
        classifications[result.actual] = classifications.get(result.actual, 0) + 1
    
    for classification, count in classifications.items():
        print(f"   {classification}: {count}")


def main():
    # Configuration
    webhook_url = os.getenv("WEBHOOK_URL", "http://localhost:8000/webhook/list")
    evals_file = os.getenv("EVALS_FILE", "evals.json")
    
    if not os.path.exists(evals_file):
        print(f"❌ Evaluation file not found: {evals_file}")
        sys.exit(1)
    
    print("🔍 Starting prompt injection filter evaluation")
    print(f"📁 Using evaluation file: {evals_file}")
    
    # Run evaluations
    results = run_evaluation(webhook_url, evals_file)
    
    # Print summary
    print_summary(results)
    
    # Exit with error code if any tests failed
    failed_count = sum(1 for r in results if not r.passed)
    sys.exit(1 if failed_count > 0 else 0)


if __name__ == "__main__":
    main()