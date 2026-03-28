"""
LangGraph Agent Classifier
===========================
Replaces the keyword-IDF + LLM-fallback classifier with a LangGraph
ReAct agent that can actively query the MITRE ATT&CK knowledge base
to ground its classification in real technique descriptions.

The agent receives a summary of cluster events and uses tools to:
1. Search techniques by keyword
2. Read full technique descriptions
3. Browse techniques by tactic
4. Inspect sub-techniques
5. View event action distribution + labels

This produces grounded, verifiable classifications.
"""

import json
import os
import re
from collections import Counter
from typing import Any

from langchain_core.tools import tool
from langchain_ollama import ChatOllama
from langgraph.prebuilt import create_react_agent

from services.attack_kb import (
    get_technique,
    get_subtechniques,
    list_techniques_by_tactic,
    score_candidates_by_keywords,
)

# ── Configuration ────────────────────────────────────────────────────────────

OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "gpt-oss:120b-cloud")
# Strip litellm prefix if present (e.g. "ollama_chat/gpt-oss:120b-cloud")
_model_name = OLLAMA_MODEL.split("/", 1)[-1] if "/" in OLLAMA_MODEL else OLLAMA_MODEL

MAX_AGENT_STEPS = int(os.environ.get("MAX_AGENT_STEPS", "30"))


# ── Agent tools ──────────────────────────────────────────────────────────────


@tool
def search_techniques_by_keyword(keywords: str) -> str:
    """Search the MITRE ATT&CK knowledge base for techniques matching
    space-separated keywords. Returns top 10 matches with IDF scores.
    Use this to find candidate techniques based on event characteristics.

    Args:
        keywords: Space-separated keywords to search for (e.g. "email export mailbox compliance")
    """
    kw_list = [k.strip().lower() for k in keywords.split() if len(k.strip()) > 2]
    if not kw_list:
        return "No valid keywords provided (must be >2 characters each)."

    candidates = score_candidates_by_keywords(kw_list, limit=10)
    if not candidates:
        return "No techniques matched these keywords."

    lines = []
    for c in candidates:
        tactics = ", ".join(c["tactics"])
        matched = ", ".join(c["matched_keywords"][:8])
        lines.append(
            f"- {c['technique_id']}: {c['name']} [{tactics}] "
            f"(score={c['keyword_score']:.2f}, matched: {matched})"
        )
    return "\n".join(lines)


@tool
def get_technique_details(technique_id: str) -> str:
    """Get the full MITRE ATT&CK description for a specific technique ID.
    Use this to verify whether a candidate technique actually matches
    the observed events.

    Args:
        technique_id: The technique ID (e.g. "T1114" or "T1114.002")
    """
    tech = get_technique(technique_id.strip())
    if tech is None:
        return f"Technique '{technique_id}' not found in the knowledge base."

    tactics = ", ".join(tech["tactics"])
    platforms = ", ".join(tech["platforms"]) if tech["platforms"] else "N/A"
    data_sources = ", ".join(tech["data_sources"]) if tech["data_sources"] else "N/A"
    sub = "Yes" if tech["is_subtechnique"] else "No"

    return (
        f"Technique: {tech['technique_id']} — {tech['name']}\n"
        f"Tactics: {tactics}\n"
        f"Platforms: {platforms}\n"
        f"Data Sources: {data_sources}\n"
        f"Sub-technique: {sub}\n\n"
        f"Description:\n{tech['description']}"
    )


@tool
def browse_techniques_by_tactic(tactic: str) -> str:
    """List all MITRE ATT&CK techniques in a given tactic category.
    Useful when you have a general sense of the attack stage but
    need to find the specific technique.

    Args:
        tactic: The tactic name (e.g. "Collection", "Exfiltration", "Persistence")
    """
    techs = list_techniques_by_tactic(tactic.strip())
    if not techs:
        return f"No techniques found for tactic '{tactic}'."

    lines = []
    for t in techs:
        sub = " (sub)" if t["is_subtechnique"] else ""
        lines.append(f"- {t['technique_id']}: {t['name']}{sub}")
    return "\n".join(lines)


@tool
def inspect_subtechniques(parent_technique_id: str) -> str:
    """List all sub-techniques of a parent technique.
    Use this after finding a parent technique to identify the most
    specific sub-technique that matches the observed behavior.

    Args:
        parent_technique_id: The parent technique ID (e.g. "T1114")
    """
    subs = get_subtechniques(parent_technique_id.strip())
    if not subs:
        return f"No sub-techniques found for '{parent_technique_id}'."

    lines = []
    for s in subs:
        desc_preview = s["description"][:200].replace("\n", " ")
        lines.append(f"- {s['technique_id']}: {s['name']}\n  {desc_preview}...")
    return "\n".join(lines)


# ── Event summarizer (not an agent tool — called before agent) ───────────────


def summarize_events_for_agent(
    events: list[dict],
    cluster: dict,
) -> str:
    """Build a rich textual summary of cluster events for the agent prompt."""
    # Action frequency
    action_counter: Counter = Counter()
    provider_counter: Counter = Counter()
    label_samples: dict[str, list[str]] = {}

    for evt in events:
        action = (evt.get("event") or {}).get("action", "")
        if action:
            action_counter[action] += 1

        provider = (evt.get("event") or {}).get("provider", "")
        if provider:
            provider_counter[provider] += 1

        # Collect labels (these contain operational details)
        labels = evt.get("labels") or {}
        for key, val in labels.items():
            if val and str(val).strip() and key not in label_samples:
                label_samples[key] = str(val)[:200]

    # Sample a few full events (including labels)
    sample_events = []
    seen_actions = set()
    for evt in events:
        action = (evt.get("event") or {}).get("action", "")
        if action not in seen_actions:
            seen_actions.add(action)
            trimmed = {}
            for key in ("@timestamp", "event", "process", "user", "source",
                        "destination", "network", "file", "dns", "cloud", "labels"):
                val = evt.get(key)
                if val:
                    trimmed[key] = val
            sample_events.append(trimmed)
        if len(sample_events) >= 15:
            break

    parts = []

    # Cluster info
    parts.append("=== INCIDENT CLUSTER ===")
    parts.append(f"Cluster ID: {cluster.get('cluster_id', 'unknown')}")
    parts.append(f"Entities: {', '.join(cluster.get('entity_ids', []))}")
    parts.append(f"Time range: {cluster.get('time_from', '?')} to {cluster.get('time_to', '?')}")
    parts.append(f"Anomaly score: {cluster.get('anomaly_score', 0)}")
    parts.append(f"Total events: {len(events)}")

    # Action distribution
    parts.append("\n=== EVENT ACTION DISTRIBUTION ===")
    for action, count in action_counter.most_common(30):
        parts.append(f"  {action}: {count}")

    # Providers
    if provider_counter:
        parts.append("\n=== EVENT PROVIDERS ===")
        for prov, count in provider_counter.most_common(10):
            parts.append(f"  {prov}: {count}")

    # Labels (operational details)
    if label_samples:
        parts.append("\n=== LABELS (operational details from log fields) ===")
        for key, val in list(label_samples.items())[:15]:
            parts.append(f"  {key}: {val}")

    # Sample events
    parts.append("\n=== SAMPLE EVENTS (one per unique action) ===")
    parts.append(json.dumps(sample_events, indent=2, default=str)[:4000])

    return "\n".join(parts)


# ── System prompt ────────────────────────────────────────────────────────────

AGENT_SYSTEM_PROMPT = """You are an expert cybersecurity threat analyst specializing in MITRE ATT&CK classification.

You are given anomalous security events from an incident cluster. Your job is to identify the MITRE ATT&CK technique(s) that best describe the observed activity.

WORKFLOW:
1. Analyze the event summary — look at action distribution, providers, labels, and sample events
2. Form hypotheses about what attack technique is being used
3. Use your tools to search the ATT&CK knowledge base and verify your hypotheses
4. Read technique descriptions to confirm they match the observed behavior
5. Check sub-techniques for more specific matches
6. Return your final classification

IMPORTANT RULES:
- You MUST use the tools to look up technique descriptions. Do NOT rely on memory alone.
- Always verify your answer by reading the technique description with get_technique_details.
- Prefer sub-techniques over parent techniques when a specific sub-technique clearly matches.
- Pay close attention to the event actions, labels/parameters, and providers — these contain the real operational evidence.
- When you are done, output your final answer as a JSON block in this exact format:

```json
{
  "techniques": [
    {
      "technique_id": "T1114.002",
      "name": "Remote Email Collection",
      "tactic": "Collection",
      "confidence": 0.90,
      "explanation": "The events show New-ComplianceSearchAction and SearchExportDownloaded operations in O365, consistent with remote email collection via compliance search export."
    }
  ]
}
```

Rules for the JSON:
- Return 1-3 techniques, ranked by confidence
- Confidence must be 0.0 to 1.0
- The explanation must reference specific evidence from the events
- Use real MITRE ATT&CK technique IDs that you verified with the tools
"""


# ── Agent runner ─────────────────────────────────────────────────────────────


def _build_agent():
    """Create the LangGraph ReAct agent with MITRE ATT&CK tools."""
    llm = ChatOllama(
        model=_model_name,
        base_url=OLLAMA_BASE_URL,
        temperature=0,
    )

    tools = [
        search_techniques_by_keyword,
        get_technique_details,
        browse_techniques_by_tactic,
        inspect_subtechniques,
    ]

    agent = create_react_agent(
        model=llm,
        tools=tools,
        prompt=AGENT_SYSTEM_PROMPT,
    )
    return agent


# Module-level agent (created once)
_agent = None


def _get_agent():
    global _agent
    if _agent is None:
        _agent = _build_agent()
    return _agent


def _extract_json_from_text(text: str) -> dict:
    """Extract JSON from LLM text that may contain markdown fences."""
    # Try to find JSON in code fences
    match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if match:
        return json.loads(match.group(1))

    # Try to find raw JSON object
    match = re.search(r"\{[^{}]*\"techniques\"[^{}]*\[.*?\]\s*\}", text, re.DOTALL)
    if match:
        return json.loads(match.group(0))

    # Last resort: try parsing the whole thing
    return json.loads(text)


def agent_classify(
    cluster: dict,
    events: list[dict],
) -> list[dict]:
    """
    Run the LangGraph agent to classify a cluster.
    Returns a list of technique matches in the same format as the old classifier.
    """
    agent = _get_agent()
    event_summary = summarize_events_for_agent(events, cluster)

    print(f"  [agent_classifier] Running agent for cluster {cluster.get('cluster_id', '?')}")
    print(f"  [agent_classifier] Event summary: {len(event_summary)} chars")

    try:
        result = agent.invoke(
            {"messages": [{"role": "user", "content": event_summary}]},
            config={"recursion_limit": MAX_AGENT_STEPS},
        )

        # Search backwards through messages for the JSON classification.
        # The final message might be a tool result, so we look through
        # all AI messages for one containing the techniques JSON.
        raw_text = ""
        for msg in reversed(result["messages"]):
            content = msg.content if hasattr(msg, "content") else ""
            if not content:
                continue
            if "technique_id" in content:
                raw_text = content
                break

        # If still empty, dump last few messages for debugging
        if not raw_text:
            print("  [agent_classifier] No JSON found in messages. Last 3 messages:")
            for msg in result["messages"][-3:]:
                msg_type = type(msg).__name__
                content = msg.content if hasattr(msg, "content") else ""
                preview = content[:200] if content else "(empty)"
                has_tools = bool(getattr(msg, "tool_calls", None))
                print(f"    {msg_type}: tools={has_tools}, content={preview}")

        print(f"  [agent_classifier] Agent response length: {len(raw_text)} chars")

        # Extract the JSON classification
        parsed = _extract_json_from_text(raw_text)

        results = []
        for tech in parsed.get("techniques", []):
            results.append({
                "technique_id": tech.get("technique_id", ""),
                "name": tech.get("name", ""),
                "tactics": [tech.get("tactic", "")],
                "tactic_phases": [],
                "score": round(float(tech.get("confidence", 0.5)), 4),
                "raw_score": round(float(tech.get("confidence", 0.5)), 4),
                "keyword_score": 0.0,
                "ds_bonus": 0.0,
                "seq_bonus": 0.0,
                "context_bonus": 0.0,
                "matched_keywords": [],
                "match_count": 0,
                "is_subtechnique": "." in tech.get("technique_id", ""),
                "method": "agent",
                "explanation": tech.get("explanation", ""),
            })

        print(f"  [agent_classifier] Agent returned {len(results)} techniques")

        # Log the agent's tool usage for debugging
        tool_calls_count = sum(
            1 for msg in result["messages"]
            if hasattr(msg, "tool_calls") and msg.tool_calls
        )
        print(f"  [agent_classifier] Agent made {tool_calls_count} tool-call rounds")

        return results

    except Exception as exc:
        print(f"  [agent_classifier] Agent failed: {exc}")
        return []
