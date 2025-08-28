from transformers import AutoTokenizer, AutoModelForSequenceClassification, pipeline
import torch
import logging
import os
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)


class PromptInjectionDetector:
    def __init__(self):
        self.classifier = None
        self._initialize_model()
    
    def _initialize_model(self):
        try:
            logger.info("Loading prompt injection detection model...")
            
            # Control model threading
            max_threads = int(os.getenv("MODEL_MAX_THREADS", "2"))
            torch.set_num_threads(max_threads)
            logger.info(f"Set PyTorch threads to {max_threads}")
            
            tokenizer = AutoTokenizer.from_pretrained(
                "ProtectAI/deberta-v3-base-prompt-injection-v2"
            )
            model = AutoModelForSequenceClassification.from_pretrained(
                "ProtectAI/deberta-v3-base-prompt-injection-v2"
            )
            
            self.classifier = pipeline(
                "text-classification",
                model=model,
                tokenizer=tokenizer,
                truncation=True,
                max_length=512,
                device=torch.device("cuda" if torch.cuda.is_available() else "cpu"),
            )
            logger.info("Prompt injection detection model loaded successfully")
        except Exception as e:
            logger.error(f"Failed to load prompt injection detection model: {e}")
            self.classifier = None
    
    def detect_prompt_injection(self, text: str, threshold: float = 0.5) -> Dict[str, Any]:
        if not self.classifier:
            logger.warning("Model not available, skipping detection")
            return {"is_injection": False, "confidence": 0.0, "label": "BENIGN"}
        
        try:
            logger.debug(f"Analyzing text for prompt injection (length: {len(text)}): '{text[:200]}{'...' if len(text) > 200 else ''}'")
            
            result = self.classifier(text)[0]
            is_injection = result["label"] == "INJECTION" and result["score"] > threshold
            
            logger.info(f"Detection result: label={result['label']}, confidence={result['score']:.4f}, threshold={threshold}, is_injection={is_injection}")
            
            if is_injection:
                logger.warning(f"PROMPT INJECTION DETECTED! Confidence: {result['score']:.4f} (threshold: {threshold})")
                logger.warning(f"Flagged text: '{text[:500]}{'...' if len(text) > 500 else ''}'")
            else:
                logger.debug(f"Text passed injection check: confidence={result['score']:.4f}")
            
            return {
                "is_injection": is_injection,
                "confidence": result["score"],
                "label": result["label"]
            }
        except Exception as e:
            logger.error(f"Error during prompt injection detection: {e}")
            return {"is_injection": False, "confidence": 0.0, "label": "ERROR"}
    
    def extract_text_from_params(self, params: Optional[Dict[str, Any]]) -> str:
        if not params:
            return ""
        
        text_parts = []
        
        def extract_strings(obj, prefix=""):
            if isinstance(obj, str):
                text_parts.append(obj)
            elif isinstance(obj, dict):
                for key, value in obj.items():
                    extract_strings(value, f"{prefix}.{key}" if prefix else key)
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    extract_strings(item, f"{prefix}[{i}]" if prefix else f"[{i}]")
        
        extract_strings(params)
        return " ".join(text_parts)


_detector_instance = None

def get_detector() -> PromptInjectionDetector:
    global _detector_instance
    if _detector_instance is None:
        _detector_instance = PromptInjectionDetector()
    return _detector_instance
