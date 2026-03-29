"""
MITRE ATT&CK LangGraph Tools
=============================
Tool-decorated functions for the LangGraph playbook workflow.
These provide deterministic, cited MITRE ATT&CK data to the LLM agents
so remediation is grounded in official sources, not hallucination.
"""

import json
from langchain_core.tools import tool

from services.attack_kb import (
    get_technique,
    get_technique_full,
    get_technique_url,
    get_mitigations_for_technique,
    get_detections_for_technique,
    get_d3fend_mappings,
)


@tool
def lookup_technique_full(technique_id: str) -> str:
    """Look up complete MITRE ATT&CK technique details including description,
    tactics, platforms, data sources, mitigations, detections, D3FEND defenses,
    and the official MITRE URL. Input should be a technique ID like T1110 or T1059.001."""
    result = get_technique_full(technique_id)
    if result is None:
        return json.dumps({"error": f"Technique {technique_id} not found"})
    return json.dumps(result, default=str)


@tool
def lookup_mitigations(technique_id: str) -> str:
    """Look up all official MITRE mitigations for a specific ATT&CK technique.
    Returns mitigation name, general description, technique-specific guidance,
    and the official MITRE URL for each mitigation. Input: technique ID like T1110."""
    mitigations = get_mitigations_for_technique(technique_id)
    if not mitigations:
        return json.dumps({"technique_id": technique_id, "mitigations": [], "note": "No mitigations found"})
    return json.dumps({"technique_id": technique_id, "mitigations": mitigations})


@tool
def lookup_detections(technique_id: str) -> str:
    """Look up detection strategies for a MITRE ATT&CK technique.
    Returns detection names and descriptions from the official STIX data.
    Input: technique ID like T1110 or T1059.001."""
    detections = get_detections_for_technique(technique_id)
    if not detections:
        return json.dumps({"technique_id": technique_id, "detections": [], "note": "No detections found"})
    return json.dumps({"technique_id": technique_id, "detections": detections})


@tool
def lookup_d3fend_defenses(technique_id: str) -> str:
    """Look up D3FEND defensive technique mappings for a MITRE ATT&CK technique.
    Returns defensive tactics, technique names, artifacts, and URLs.
    Input: technique ID like T1110."""
    defenses = get_d3fend_mappings(technique_id)
    if not defenses:
        return json.dumps({"technique_id": technique_id, "d3fend_defenses": [], "note": "No D3FEND mappings found"})
    return json.dumps({"technique_id": technique_id, "d3fend_defenses": defenses})


# All tools for binding to the LLM agent
MITRE_TOOLS = [
    lookup_technique_full,
    lookup_mitigations,
    lookup_detections,
    lookup_d3fend_defenses,
]
