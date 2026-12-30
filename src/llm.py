
import logging
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

_llm_model = None
_tokenizer = None

MODEL_NAME = "Qwen/Qwen2.5-1.5B-Instruct"


def get_llm():
    """
    Load the local Hugging Face model once.
    Model files are automatically cached locally.
    """
    global _llm_model, _tokenizer

    if _llm_model is None:
        try:
            logger.info("Loading Sentinel LLM...")

            _tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)

            _llm_model = AutoModelForCausalLM.from_pretrained(
                MODEL_NAME,
                torch_dtype=torch.float32,
                low_cpu_mem_usage=True
            )

            _llm_model.to("cpu")
            _llm_model.eval()

            logger.info("Sentinel LLM loaded successfully.")

        except Exception as error:
            logger.exception("Failed to load Sentinel LLM")
            raise RuntimeError(
                f"Could not load LLM: {error}"
            ) from error

    return _llm_model, _tokenizer


def generate_summary(result: dict) -> str:
    """
    Generate an investigation summary from Sentinel findings.
    """

    detection = result.get("detection", {})
    correlation = result.get("correlation", {})

    context = {
        "event_id": result.get("event_id"),
        "status": result.get("status"),
        "detection": detection,
        "evidence": result.get("evidence", []),
        "correlation": {
            "graph_nodes": correlation.get("graph_nodes"),
            "graph_edges": correlation.get("graph_edges"),
            "relationships": correlation.get("relationships", [])[:15]
        },
        "investigation_query": result.get("query"),
        "retrieved_knowledge": [
            {
                "source": item.get("source"),
                "content": str(item.get("content", ""))[:1000]
            }
            for item in result.get("retrieved_knowledge", [])[:5]
        ],
        "limitations": result.get("limitations", [])
    }

    system_prompt = """
You are Sentinel, a network security analyst assistant.

Summarize only the supplied investigation evidence.

Rules:
- Never invent findings or indicators.
- Model predictions are not proof of compromise.
- Shared IPs indicate relationships, not causation.
- Explain disagreements between detectors.
- Use retrieved knowledge as supporting references.
- Never claim an attack is confirmed.
- Recommend human analyst validation.

Use these headings:
1. Investigation Summary
2. Detection Assessment
3. Correlation Findings
4. Relevant Knowledge
5. Recommended Analyst Actions
6. Limitations
"""

    try:
        model, tokenizer = get_llm()

        messages = [
            {"role": "system", "content": system_prompt},
            {
                "role": "user",
                "content": (
                    "Analyze these Sentinel results:\n"
                    + str(context)
                )
            }
        ]

        prompt = tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=True
        )

        inputs = tokenizer(
            prompt,
            return_tensors="pt",
            truncation=True,
            max_length=4096
        )

        with torch.no_grad():
            outputs = model.generate(
                **inputs,
                max_new_tokens=400,
                do_sample=False,
                pad_token_id=tokenizer.eos_token_id
            )

        generated = outputs[0][inputs["input_ids"].shape[1]:]

        summary = tokenizer.decode(
            generated,
            skip_special_tokens=True
        ).strip()

        return summary or "LLM returned an empty summary."

    except Exception as error:
        logger.exception("Summary generation failed")
        return f"LLM summary unavailable: {error}"
