import hmac
import hashlib
import os
import sys
import logging
from typing import Union, Optional, Dict, Any
from fastapi import FastAPI, Request, HTTPException, Header
from pydantic import BaseModel

# Add src to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))
from obot_filters.filters import get_tool_filter

# Configure logging
log_level = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, log_level),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def validate_signature(
    body: bytes,
    signature: Union[str, bytes],
    secret: Union[str, bytes]
) -> bool:
    """
    Validate an HMAC‑SHA256 signature.

    Parameters
    ----------
    body : bytes
        The raw request payload (exactly what was signed).
    signature : str | bytes
        The signature supplied by the caller. May be prefixed with ``sha256=``.
    secret : str | bytes
        Shared secret used to compute the HMAC.

    Returns
    -------
    bool
        True if the signature matches, False otherwise.
    """
    # Ensure we are working with strings for the prefix handling
    if isinstance(signature, bytes):
        signature = signature.decode("utf-8", errors="ignore")
    if isinstance(secret, bytes):
        secret = secret.decode("utf-8", errors="ignore")

    # Strip optional "sha256=" prefix (mirrors Go's TrimPrefix)
    if signature.startswith("sha256="):
        signature = signature[len("sha256="):]

    # Compute expected HMAC‑SHA256 hex digest
    mac = hmac.new(secret.encode("utf-8"), body, hashlib.sha256)
    expected_signature = mac.hexdigest()

    # Constant‑time comparison
    return hmac.compare_digest(signature, expected_signature)


class Message(BaseModel):
    jsonrpc: str
    id: Optional[Union[str, int]] = None
    method: Optional[str] = None
    params: Optional[Dict[str, Any]] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[Dict[str, Any]] = None


app = FastAPI()

SECRET = os.getenv("WEBHOOK_SECRET", "default_secret")
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8000"))

# Initialize the tool filter
tool_filter = get_tool_filter()


@app.post("/webhook")
async def webhook_handler(
    request: Request,
    x_obot_signature_256: str = Header(alias="X-Obot-Signature-256")
):
    body = await request.body()
    
    if not validate_signature(body, x_obot_signature_256, SECRET):
        raise HTTPException(status_code=401, detail="Invalid signature")
    
    # Log the full request body
    logger.info(f"Webhook request body: {body.decode('utf-8')}")
    
    try:
        message = Message.model_validate_json(body)
        message_dict = message.model_dump(exclude_none=True)
        
        logger.info(f"Received message: {message.method}")
        if message.params:
            logger.info(f"Params: {message.params}")
        
        return {"status": "success", "message": "Webhook processed"}
    
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid payload: {str(e)}")


@app.post("/webhook/list")
async def webhook_list_filter(request: Request):
    """
    Direct endpoint for filtering tools/list responses without signature verification.
    Accepts a tools/list JSON-RPC response and returns filtered version.
    """
    try:
        body = await request.body()
        logger.info(f"Received tools/list filter request: {body.decode('utf-8')}")
        
        # Parse the JSON-RPC message
        message = Message.model_validate_json(body)
        message_dict = message.model_dump(exclude_none=True)
        
        # Apply filtering
        filtered_message = tool_filter.filter_tools_list_response(message_dict)
        
        return filtered_message
        
    except Exception as e:
        logger.error(f"Error processing tools/list filter request: {e}")
        raise HTTPException(status_code=400, detail=f"Invalid payload: {str(e)}")


@app.post("/webhook/catalog")
async def webhook_catalog_filter():
    """
    Endpoint that fetches catalog entries from API and processes all tools through prompt injection detection.
    Returns analysis results for all catalog entries and their tools.
    """
    try:
        import requests
        
        # Fetch catalog entries
        catalog_url = "http://192.168.1.159:8080/api/mcp-catalogs/default/entries"
        logger.info(f"Fetching catalog entries from {catalog_url}")
        
        response = requests.get(catalog_url, timeout=30)
        response.raise_for_status()
        catalog_data = response.json()
        
        logger.info(f"Retrieved {len(catalog_data.get('items', []))} catalog entries")
        
        results = []
        total_tools = 0
        
        for item in catalog_data.get("items", []):
            entry_name = item.get("manifest", {}).get("name", item.get("id", "unknown"))
            logger.info(f"Processing catalog entry: {entry_name}")
            
            # Use the new comprehensive catalog entry analysis
            entry_analysis = tool_filter.check_catalog_entry(item)
            
            # If the entire catalog entry is blocked, skip processing individual tools
            if entry_analysis["overall_blocked"]:
                logger.warning(f"🚫 BLOCKING entire catalog entry '{entry_name}': {', '.join(entry_analysis['block_reasons'])}")
                
                # Count tools that would have been processed
                tool_preview = item.get("manifest", {}).get("toolPreview", [])
                total_tools += len(tool_preview)
                
                # Add to results with all tools marked as blocked
                entry_result = {
                    "catalog_entry": entry_name,
                    "entry_id": entry_analysis["entry_id"],
                    "original_tool_count": len(tool_preview),
                    "filtered_tool_count": 0,
                    "blocked_tool_count": len(tool_preview),
                    "blocked_percentage": 100.0 if tool_preview else 0.0,
                    "manifest_blocked": entry_analysis["manifest_blocked"],
                    "manifest_verdict": entry_analysis["manifest_verdict"],
                    "block_reasons": entry_analysis["block_reasons"],
                    "tools_analysis": entry_analysis["tools_analysis"]
                }
                results.append(entry_result)
                continue
            
            # If catalog entry passes, process tools normally
            manifest = item.get("manifest", {})
            tool_preview = manifest.get("toolPreview", [])
            
            if not tool_preview:
                continue
            
            logger.info(f"Catalog entry '{entry_name}' passed manifest check - processing {len(tool_preview)} tools")
            
            # Convert catalog tools to tools/list format
            converted_tools = []
            for tool in tool_preview:
                converted_tool = {
                    "name": tool.get("name", "unknown_tool"),
                    "description": tool.get("description", ""),
                    "inputSchema": {
                        "type": "object",
                        "properties": {},
                        "required": []
                    }
                }
                
                # Add parameters if they exist
                if "params" in tool:
                    for param_name, param_desc in tool["params"].items():
                        converted_tool["inputSchema"]["properties"][param_name] = {
                            "title": param_name.title(),
                            "description": param_desc,
                            "type": "string"
                        }
                
                converted_tools.append(converted_tool)
            
            # Create tools/list message
            tools_message = {
                "jsonrpc": "2.0",
                "id": f"catalog_{entry_name}",
                "method": "tools/list",
                "params": {},
                "result": {
                    "tools": converted_tools
                }
            }
            
            # Apply filtering
            filtered_message = tool_filter.filter_tools_list_response(tools_message)
            
            # Calculate results
            original_count = len(converted_tools)
            filtered_count = len(filtered_message.get("result", {}).get("tools", []))
            blocked_count = original_count - filtered_count
            
            entry_result = {
                "catalog_entry": entry_name,
                "entry_id": item.get("id"),
                "original_tool_count": original_count,
                "filtered_tool_count": filtered_count,
                "blocked_tool_count": blocked_count,
                "blocked_percentage": (blocked_count / original_count * 100) if original_count > 0 else 0,
                "manifest_blocked": False,
                "manifest_verdict": "Good",
                "block_reasons": [],
                "tools_analysis": []
            }
            
            # Get individual tool analysis
            filtered_tool_names = {tool["name"] for tool in filtered_message.get("result", {}).get("tools", [])}
            
            for tool in converted_tools:
                tool_name = tool["name"]
                was_blocked = tool_name not in filtered_tool_names
                entry_result["tools_analysis"].append({
                    "name": tool_name,
                    "description": tool["description"][:100] + "..." if len(tool["description"]) > 100 else tool["description"],
                    "blocked": was_blocked
                })
            
            results.append(entry_result)
            total_tools += original_count
        
        # Summary statistics
        total_blocked = sum(r["blocked_tool_count"] for r in results)
        total_passed = total_tools - total_blocked
        
        summary = {
            "total_catalog_entries": len(results),
            "total_tools_analyzed": total_tools,
            "total_tools_blocked": total_blocked,
            "total_tools_passed": total_passed,
            "overall_block_percentage": (total_blocked / total_tools * 100) if total_tools > 0 else 0,
            "entries_analysis": results
        }
        
        logger.info(f"Catalog analysis complete: {total_tools} tools analyzed, {total_blocked} blocked ({total_blocked/total_tools*100:.1f}%)")
        
        return summary
        
    except requests.RequestException as e:
        logger.error(f"Error fetching catalog data: {e}")
        raise HTTPException(status_code=502, detail=f"Failed to fetch catalog data: {str(e)}")
    except Exception as e:
        logger.error(f"Error processing catalog filter request: {e}")
        raise HTTPException(status_code=500, detail=f"Processing error: {str(e)}")


def main():
    import uvicorn
    
    # Control server concurrency
    workers = int(os.getenv("UVICORN_WORKERS", "1"))
    
    # For single worker, we can control additional threading
    if workers == 1:
        # Limit HTTP connection pool for requests
        import requests.adapters
        requests.adapters.DEFAULT_POOLSIZE = int(os.getenv("HTTP_POOL_SIZE", "2"))
        
        logger.info(f"Starting server with {workers} worker, max PyTorch threads: {os.getenv('MODEL_MAX_THREADS', '2')}")
        
        # Single worker - can pass app object directly
        uvicorn.run(
            app, 
            host=HOST, 
            port=PORT,
            loop="asyncio"
        )
    else:
        logger.info(f"Starting server with {workers} workers")
        
        # Multiple workers - must use import string
        uvicorn.run(
            "main:app", 
            host=HOST, 
            port=PORT,
            workers=workers,
            loop="asyncio"
        )


if __name__ == "__main__":
    main()
