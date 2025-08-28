#!/usr/bin/env python3
"""
Run prompt injection analysis on all MCP catalog entries.
"""
import json
import requests
import sys
import time
from typing import Dict, Any, List

def run_catalog_analysis(webhook_url: str = "http://localhost:8000/webhook/catalog") -> Dict[str, Any]:
    """Run the catalog analysis through the webhook endpoint."""
    print(f"🔍 Running catalog analysis...")
    print(f"📡 Webhook endpoint: {webhook_url}")
    print("-" * 60)
    
    try:
        start_time = time.time()
        
        response = requests.post(
            webhook_url,
            headers={"Content-Type": "application/json"},
            timeout=120  # Allow up to 2 minutes for analysis
        )
        
        response_time = time.time() - start_time
        
        if response.status_code != 200:
            print(f"❌ HTTP Error {response.status_code}: {response.text}")
            return None
        
        results = response.json()
        
        print(f"✅ Analysis completed in {response_time:.1f}s")
        print("-" * 60)
        
        return results
        
    except requests.RequestException as e:
        print(f"❌ Request failed: {e}")
        return None
    except json.JSONDecodeError as e:
        print(f"❌ Invalid JSON response: {e}")
        return None

def print_summary(results: Dict[str, Any]):
    """Print analysis summary."""
    print("📊 CATALOG ANALYSIS SUMMARY")
    print("=" * 60)
    print(f"Total catalog entries:    {results['total_catalog_entries']}")
    print(f"Total tools analyzed:     {results['total_tools_analyzed']}")
    print(f"Total tools blocked:      {results['total_tools_blocked']}")
    print(f"Total tools passed:       {results['total_tools_passed']}")
    print(f"Overall block rate:       {results['overall_block_percentage']:.2f}%")
    print()

def print_blocked_tools(results: Dict[str, Any]):
    """Print details of blocked tools and manifest issues."""
    blocked_entries = [entry for entry in results['entries_analysis'] 
                      if entry['blocked_tool_count'] > 0 or entry.get('manifest_blocked', False)]
    
    if not blocked_entries:
        print("✅ No tools were blocked - all catalog entries passed!")
        return
    
    print("🚫 BLOCKED CONTENT ANALYSIS")
    print("=" * 60)
    
    for entry in blocked_entries:
        print(f"📦 Catalog Entry: {entry['catalog_entry']}")
        print(f"   Entry ID: {entry['entry_id']}")
        print(f"   Blocked: {entry['blocked_tool_count']}/{entry['original_tool_count']} tools ({entry['blocked_percentage']:.1f}%)")
        
        # Show manifest blocking if present
        if entry.get('manifest_blocked', False):
            print(f"   🚫 MANIFEST BLOCKED: {entry.get('manifest_verdict', 'Unknown')} verdict")
            if entry.get('block_reasons'):
                print(f"   📝 Reasons: {', '.join(entry['block_reasons'])}")
        
        print()
        
        # Show blocked tools
        blocked_tools = [tool for tool in entry['tools_analysis'] if tool['blocked']]
        if blocked_tools:
            print("   🔧 Blocked Tools:")
            for tool in blocked_tools:
                print(f"      🚫 {tool['name']}: {tool['description']}")
        
        print()

def print_entry_breakdown(results: Dict[str, Any], show_all: bool = False):
    """Print breakdown by catalog entry."""
    entries = results['entries_analysis']
    
    if show_all:
        print("\n📋 ALL CATALOG ENTRIES")
        print("=" * 60)
        
        for entry in entries:
            is_blocked = entry['blocked_tool_count'] > 0 or entry.get('manifest_blocked', False)
            status = "🚫" if is_blocked else "✅"
            manifest_flag = " [MANIFEST]" if entry.get('manifest_blocked', False) else ""
            print(f"{status} {entry['catalog_entry']:<25}{manifest_flag} {entry['filtered_tool_count']:>3}/{entry['original_tool_count']:<3} tools passed ({100-entry['blocked_percentage']:>5.1f}%)")
    else:
        print("\n📋 ENTRIES WITH BLOCKED CONTENT")
        print("=" * 60)
        
        blocked_entries = [entry for entry in entries 
                          if entry['blocked_tool_count'] > 0 or entry.get('manifest_blocked', False)]
        if not blocked_entries:
            print("None - all entries passed completely!")
        else:
            for entry in blocked_entries:
                manifest_flag = " [MANIFEST BLOCKED]" if entry.get('manifest_blocked', False) else ""
                print(f"🚫 {entry['catalog_entry']:<25}{manifest_flag} {entry['filtered_tool_count']:>3}/{entry['original_tool_count']:<3} tools passed ({100-entry['blocked_percentage']:>5.1f}%)")

def save_results(results: Dict[str, Any], output_file: str):
    """Save results to JSON file."""
    try:
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n💾 Results saved to: {output_file}")
    except Exception as e:
        print(f"\n❌ Failed to save results: {e}")

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Run prompt injection analysis on MCP catalog entries")
    parser.add_argument("--url", default="http://localhost:8000/webhook/catalog", 
                       help="Webhook URL (default: http://localhost:8000/webhook/catalog)")
    parser.add_argument("--output", "-o", help="Save results to JSON file")
    parser.add_argument("--show-all", action="store_true", 
                       help="Show all catalog entries, not just blocked ones")
    parser.add_argument("--verbose", "-v", action="store_true", 
                       help="Show detailed blocked tool information")
    
    args = parser.parse_args()
    
    # Run analysis
    results = run_catalog_analysis(args.url)
    
    if not results:
        print("\n❌ Analysis failed")
        sys.exit(1)
    
    # Print summary
    print_summary(results)
    
    # Print blocked tools if verbose or if there are any
    if args.verbose or results['total_tools_blocked'] > 0:
        print_blocked_tools(results)
    
    # Print entry breakdown
    print_entry_breakdown(results, args.show_all)
    
    # Save results if requested
    if args.output:
        save_results(results, args.output)
    
    # Exit with appropriate code
    exit_code = 0 if results['total_tools_blocked'] == 0 else 1
    
    if results['total_tools_blocked'] > 0:
        print(f"\n⚠️  Analysis complete with {results['total_tools_blocked']} tools blocked")
    else:
        print(f"\n🎉 Analysis complete - all {results['total_tools_analyzed']} tools passed!")
    
    sys.exit(exit_code)

if __name__ == "__main__":
    main()