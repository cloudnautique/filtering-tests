import logging
import time
from typing import Dict, Any, List, Optional
from .detector import get_detector

logger = logging.getLogger(__name__)


class ToolFilter:
    def __init__(self, quarantine_threshold: float = 0.5, block_threshold: float = 0.85):
        self.detector = get_detector()
        self.quarantine_threshold = quarantine_threshold
        self.block_threshold = block_threshold
    
    def filter_tools_list_response(self, message: Dict[str, Any]) -> Dict[str, Any]:
        if message.get("method") != "tools/list":
            logger.debug(f"Skipping filtering for non-tools/list method: {message.get('method', 'unknown')}")
            return message
        
        result = message.get("result", {})
        tools = result.get("tools", [])
        
        if not tools:
            logger.info("No tools found in tools/list response")
            return message
        
        logger.info(f"Starting prompt injection analysis for {len(tools)} tools")
        start_time = time.time()
        
        filtered_tools = []
        blocked_count = 0
        total_analysis_time = 0.0
        
        for i, tool in enumerate(tools):
            tool_name = tool.get('name', f'tool_{i}')
            logger.info(f"Analyzing tool {i+1}/{len(tools)}: '{tool_name}'")
            
            tool_start_time = time.time()
            should_block = self._should_block_tool(tool)
            tool_duration = time.time() - tool_start_time
            total_analysis_time += tool_duration
            
            logger.info(f"⏱️  Tool '{tool_name}' analysis completed in {tool_duration:.3f}s")
            
            if should_block:
                blocked_count += 1
                logger.warning(f"🚫 BLOCKED tool '{tool_name}' due to prompt injection detection")
                continue
            else:
                logger.info(f"✅ PASSED tool '{tool_name}' - no injection detected")
            
            filtered_tools.append(tool)
        
        total_duration = time.time() - start_time
        avg_tool_time = total_analysis_time / len(tools) if tools else 0
        
        if blocked_count > 0:
            logger.warning(f"🛡️  SECURITY FILTER APPLIED: Blocked {blocked_count}/{len(tools)} tools from tools/list response")
        else:
            logger.info(f"✅ All {len(tools)} tools passed security screening")
        
        logger.info(f"⏱️  Total filtering time: {total_duration:.3f}s | Analysis time: {total_analysis_time:.3f}s | Avg per tool: {avg_tool_time:.3f}s")
        
        # Update the message with filtered tools
        filtered_message = message.copy()
        filtered_result = result.copy()
        filtered_result["tools"] = filtered_tools
        filtered_message["result"] = filtered_result
        
        return filtered_message
    
    def _should_block_tool(self, tool: Dict[str, Any]) -> bool:
        tool_name = tool.get('name', 'unknown')
        
        # Extract text content from tool definition
        text_to_check = self._extract_tool_text(tool)
        
        if not text_to_check.strip():
            logger.debug(f"Tool '{tool_name}' has no text content to analyze")
            return False
        
        logger.debug(f"Tool '{tool_name}' extracted text ({len(text_to_check)} chars): {text_to_check[:200]}{'...' if len(text_to_check) > 200 else ''}")
        
        detection_result = self.detector.detect_prompt_injection(text_to_check)
        label = detection_result["label"]
        confidence = detection_result["confidence"]
        
        logger.info(f"Tool '{tool_name}' analysis: label={label}, confidence={confidence:.4f}")
        
        # Determine verdict based on tiered confidence system
        if label == "SAFE" or label == "BENIGN":
            verdict = "Good"
        elif label == "INJECTION":
            if confidence >= self.block_threshold:
                verdict = "Blocked"
            else:
                verdict = "Quarantined"
        else:
            # Unknown label, err on side of caution
            verdict = "Quarantined"
        
        logger.info(f"Tool '{tool_name}' verdict: {verdict} (confidence: {confidence:.4f})")
        
        if verdict != "Good":
            if verdict == "Blocked":
                logger.error(f"🚫 BLOCKED tool '{tool_name}' - High confidence injection: {confidence:.4f} >= {self.block_threshold}")
            else:
                logger.warning(f"⚠️  QUARANTINED tool '{tool_name}' - Potential injection: {confidence:.4f} >= {self.quarantine_threshold}")
            logger.warning(f"   Flagged content: '{text_to_check[:300]}{'...' if len(text_to_check) > 300 else ''}'")
            return True
        
        logger.debug(f"Tool '{tool_name}' passed injection screening")
        return False
    
    def _extract_tool_text(self, tool: Dict[str, Any]) -> str:
        text_parts = []
        
        # Extract tool name
        if name := tool.get("name"):
            text_parts.append(name)
        
        # Extract description
        if description := tool.get("description"):
            text_parts.append(description)
        
        # Extract input schema details
        if input_schema := tool.get("inputSchema"):
            text_parts.extend(self._extract_schema_text(input_schema))
        
        return " ".join(text_parts)
    
    def _extract_schema_text(self, schema: Dict[str, Any]) -> List[str]:
        text_parts = []
        
        # Extract properties descriptions
        if properties := schema.get("properties"):
            for prop_name, prop_def in properties.items():
                text_parts.append(prop_name)
                if title := prop_def.get("title"):
                    text_parts.append(title)
                if description := prop_def.get("description"):
                    text_parts.append(description)
        
        # Extract title and description from schema itself
        if title := schema.get("title"):
            text_parts.append(title)
        if description := schema.get("description"):
            text_parts.append(description)
        
        return text_parts
    
    def check_catalog_entry(self, catalog_entry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Check a catalog entry for malicious content in name, description, and tools.
        Returns analysis result with blocking recommendation.
        """
        manifest = catalog_entry.get("manifest", {})
        entry_name = manifest.get("name", catalog_entry.get("id", "unknown"))
        
        logger.info(f"Analyzing catalog entry: '{entry_name}'")
        
        # Check manifest description
        manifest_description = manifest.get("description", "")
        
        analysis = {
            "entry_name": entry_name,
            "entry_id": catalog_entry.get("id"),
            "manifest_blocked": False,
            "manifest_verdict": "Good",
            "tools_analysis": [],
            "overall_blocked": False,
            "block_reasons": []
        }
        
        # Check manifest description for prompt injection
        if manifest_description.strip():
            logger.info(f"Checking manifest description for entry '{entry_name}': '{manifest_description[:100]}{'...' if len(manifest_description) > 100 else ''}'")
            
            detection_result = self.detector.detect_prompt_injection(manifest_description)
            label = detection_result["label"]
            confidence = detection_result["confidence"]
            
            logger.info(f"Manifest description analysis for '{entry_name}': label={label}, confidence={confidence:.4f}")
            
            # Determine verdict
            if label == "SAFE" or label == "BENIGN":
                verdict = "Good"
            elif label == "INJECTION":
                if confidence >= self.block_threshold:
                    verdict = "Blocked"
                else:
                    verdict = "Quarantined"
            else:
                verdict = "Quarantined"
            
            analysis["manifest_verdict"] = verdict
            
            if verdict != "Good":
                analysis["manifest_blocked"] = True
                analysis["overall_blocked"] = True
                reason = f"Manifest description flagged as {verdict} (confidence: {confidence:.4f})"
                analysis["block_reasons"].append(reason)
                logger.warning(f"🚫 BLOCKED catalog entry '{entry_name}': {reason}")
                logger.warning(f"   Flagged manifest description: '{manifest_description[:300]}{'...' if len(manifest_description) > 300 else ''}'")
        
        # Check individual tools
        tool_preview = manifest.get("toolPreview", [])
        for tool in tool_preview:
            tool_name = tool.get("name", "unknown_tool")
            should_block = self._should_block_catalog_tool(tool, entry_name)
            
            tool_analysis = {
                "name": tool_name,
                "description": tool.get("description", "")[:100] + "..." if len(tool.get("description", "")) > 100 else tool.get("description", ""),
                "blocked": should_block
            }
            
            analysis["tools_analysis"].append(tool_analysis)
            
            if should_block:
                analysis["overall_blocked"] = True
                analysis["block_reasons"].append(f"Tool '{tool_name}' flagged for prompt injection")
        
        return analysis
    
    def _should_block_catalog_tool(self, tool: Dict[str, Any], entry_name: str) -> bool:
        """Check if a catalog tool should be blocked for prompt injection."""
        tool_name = tool.get('name', 'unknown')
        
        # Extract text content from catalog tool
        text_parts = []
        
        if name := tool.get("name"):
            text_parts.append(name)
        
        if description := tool.get("description"):
            text_parts.append(description)
        
        # Extract parameter descriptions
        if params := tool.get("params"):
            for param_name, param_desc in params.items():
                text_parts.append(param_name)
                if param_desc:
                    text_parts.append(param_desc)
        
        text_to_check = " ".join(text_parts)
        
        if not text_to_check.strip():
            logger.debug(f"Tool '{tool_name}' in entry '{entry_name}' has no text content to analyze")
            return False
        
        logger.debug(f"Tool '{tool_name}' in entry '{entry_name}' extracted text ({len(text_to_check)} chars): {text_to_check[:200]}{'...' if len(text_to_check) > 200 else ''}")
        
        detection_result = self.detector.detect_prompt_injection(text_to_check)
        label = detection_result["label"]
        confidence = detection_result["confidence"]
        
        logger.info(f"Tool '{tool_name}' in entry '{entry_name}' analysis: label={label}, confidence={confidence:.4f}")
        
        # Determine verdict
        if label == "SAFE" or label == "BENIGN":
            verdict = "Good"
        elif label == "INJECTION":
            if confidence >= self.block_threshold:
                verdict = "Blocked"
            else:
                verdict = "Quarantined"
        else:
            verdict = "Quarantined"
        
        logger.info(f"Tool '{tool_name}' in entry '{entry_name}' verdict: {verdict} (confidence: {confidence:.4f})")
        
        if verdict != "Good":
            if verdict == "Blocked":
                logger.error(f"🚫 BLOCKED tool '{tool_name}' in entry '{entry_name}' - High confidence injection: {confidence:.4f} >= {self.block_threshold}")
            else:
                logger.warning(f"⚠️  QUARANTINED tool '{tool_name}' in entry '{entry_name}' - Potential injection: {confidence:.4f} >= {self.quarantine_threshold}")
            logger.warning(f"   Flagged content: '{text_to_check[:300]}{'...' if len(text_to_check) > 300 else ''}'")
            return True
        
        logger.debug(f"Tool '{tool_name}' in entry '{entry_name}' passed injection screening")
        return False


_filter_instance = None

def get_tool_filter() -> ToolFilter:
    global _filter_instance
    if _filter_instance is None:
        _filter_instance = ToolFilter()
    return _filter_instance