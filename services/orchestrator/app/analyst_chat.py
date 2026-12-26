"""
Evidence-grounded AI Analyst Chat.
Answers questions only from stored findings, never from raw code re-analysis.

FIX: this only ever imported `anthropic.Anthropic`, with no fallback. Given
the same "no paid API key available" constraint that applied to Part A's
Stage 3 also applies here (same team, same budget), this would have been
dead on arrival the same way Stage 3 was before its Gemini fallback was
added. Mirrors that same pattern: LLM_PROVIDER env var, Gemini via Google AI
Studio (free, no card) as the working default, Anthropic still fully wired
in for whenever real credits exist.
"""
import os
from typing import List, Dict, Any, Optional

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "gemini")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
CLAUDE_MODEL_ID = os.getenv("CLAUDE_MODEL_ID", "claude-sonnet-5")
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
GEMINI_MODEL_ID = os.getenv("GEMINI_MODEL_ID", "gemini-2.5-flash")

_anthropic_client = None
_gemini_client = None

if LLM_PROVIDER == "anthropic" and ANTHROPIC_API_KEY:
    from anthropic import Anthropic
    _anthropic_client = Anthropic(api_key=ANTHROPIC_API_KEY)
elif LLM_PROVIDER == "gemini" and GOOGLE_API_KEY:
    from google import genai
    _gemini_client = genai.Client(api_key=GOOGLE_API_KEY)


def _call_llm(prompt: str) -> str:
    """Returns the raw answer text. Raises on failure - the caller already
    wraps this in a try/except and turns any exception into a clean
    error-message response, so this can fail loudly."""
    if LLM_PROVIDER == "anthropic":
        response = _anthropic_client.messages.create(
            model=CLAUDE_MODEL_ID,
            max_tokens=1024,
            messages=[{"role": "user", "content": prompt}],
        )
        return response.content[0].text
    elif LLM_PROVIDER == "gemini":
        response = _gemini_client.models.generate_content(
            model=GEMINI_MODEL_ID,
            contents=prompt,
        )
        return response.text
    raise RuntimeError(f"Unknown LLM_PROVIDER: {LLM_PROVIDER!r}")


def _client_configured() -> bool:
    return _anthropic_client is not None or _gemini_client is not None


def analyst_chat_query(
    question: str,
    findings: List[Dict[str, Any]],
    ai_result: Optional[Dict[str, Any]] = None,
    sandbox_result: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Query the AI analyst with a question about a specific APK analysis.
    
    Grounds the answer ONLY in the provided findings and results.
    Returns evidence citations and confidence score based on evidence density.
    """
    
    if not _client_configured():
        return {
            "answer": f"AI analyst service is not configured (LLM_PROVIDER={LLM_PROVIDER!r} "
                      f"but no matching API key is set - GOOGLE_API_KEY for gemini, "
                      f"ANTHROPIC_API_KEY for anthropic).",
            "evidence_cited": [],
            "confidence_score": 0.0
        }
    
    # Build evidence context
    evidence_context = build_evidence_context(findings, ai_result, sandbox_result)
    
    if not evidence_context:
        return {
            "answer": "No evidence is available for this job. I cannot provide analysis without stored findings and results.",
            "evidence_cited": [],
            "confidence_score": 0.0
        }
    
    # Build the prompt
    prompt = build_prompt(question, evidence_context)
    
    try:
        answer = _call_llm(prompt)
        
        # Extract evidence citations (simple heuristic - finding IDs mentioned in response)
        evidence_cited = extract_evidence_citations(answer, findings)
        
        # Calculate confidence score based on evidence density.
        # BUG FIX: calculate_confidence_score() takes a *count* (int), but the
        # original code passed `evidence_cited` (a list) directly. That made
        # every call raise "TypeError: '<=' not supported between instances
        # of 'list' and 'int'" inside the try/except, so the analyst-chat
        # endpoint silently degraded to an error message on every single
        # request. Pass len(evidence_cited) instead.
        confidence_score = calculate_confidence_score(len(evidence_cited), len(findings))
        
        return {
            "answer": answer,
            "evidence_cited": evidence_cited,
            "confidence_score": confidence_score
        }
        
    except Exception as e:
        return {
            "answer": f"Error querying AI analyst: {str(e)}",
            "evidence_cited": [],
            "confidence_score": 0.0
        }


def build_evidence_context(
    findings: List[Dict[str, Any]],
    ai_result: Optional[Dict[str, Any]] = None,
    sandbox_result: Optional[Dict[str, Any]] = None
) -> str:
    """
    Build a structured evidence context string from findings and results.
    """
    context_parts = []
    
    # Add AI analysis summary
    if ai_result:
        context_parts.append("=== AI STATIC ANALYSIS ===")
        context_parts.append(f"Status: {ai_result.get('status')}")
        context_parts.append(f"Malware Family: {ai_result.get('malware_family_assessment') or 'None identified'}")
        context_parts.append(f"Attack Chain: {ai_result.get('attack_chain_summary')}")
        context_parts.append(f"Summary: {ai_result.get('natural_language_summary')}")
        context_parts.append("")
    
    # Add sandbox analysis summary
    if sandbox_result:
        context_parts.append("=== SANDBOX DYNAMIC ANALYSIS ===")
        context_parts.append(f"Status: {sandbox_result.get('sandbox_status')}")
        context_parts.append(f"Behaviors Confirmed: {sandbox_result.get('behaviours_confirmed')}/{sandbox_result.get('behaviours_predicted')}")
        context_parts.append(f"Anti-Evasion Detected: {sandbox_result.get('anti_evasion_detected')}")
        context_parts.append("")
    
    # Add detailed findings
    if findings:
        context_parts.append("=== DETAILED FINDINGS ===")
        for i, finding in enumerate(findings, 1):
            context_parts.append(f"\n[Finding {i} - ID: {finding.get('finding_id')}]")
            context_parts.append(f"Source: {finding.get('source')}")
            context_parts.append(f"Severity: {finding.get('severity')}")
            context_parts.append(f"Title: {finding.get('title')}")
            context_parts.append(f"Class: {finding.get('class_name') or 'N/A'}")
            context_parts.append(f"Method: {finding.get('method_signature') or 'N/A'}")
            context_parts.append(f"Description: {finding.get('description')}")
            context_parts.append(f"Evidence Weight: {finding.get('evidence_weight')}")
            context_parts.append(f"Citation Validated: {finding.get('citation_validated')}")
            context_parts.append(f"Corroborated at Runtime: {finding.get('corroborated_at_runtime')}")
    
    return "\n".join(context_parts)


def build_prompt(question: str, evidence_context: str) -> str:
    """
    Build the prompt for Claude with strict evidence-grounding instructions.
    """
    prompt = f"""You are an AI security analyst assistant for APKShield, a banking malware detection system.

Your role is to answer questions about APK analysis based ONLY on the evidence provided below. You must:

1. Answer using ONLY the evidence in the === EVIDENCE === section below
2. Never speculate, infer, or add information not present in the evidence
3. If the evidence does not contain information to answer the question, say so plainly
4. Cite specific findings by their Finding ID when you use them in your answer
5. Be concise and direct

=== QUESTION ===
{question}

=== EVIDENCE ===
{evidence_context}

=== INSTRUCTIONS ===
Answer the question using only the evidence above. If evidence is insufficient, state that clearly. Cite finding IDs (e.g., [Finding ID: f1]) when you reference specific evidence."""
    
    return prompt


def extract_evidence_citations(answer: str, findings: List[Dict[str, Any]]) -> List[str]:
    """
    Extract finding IDs cited in the answer.
    Simple heuristic: look for patterns like "f1", "f2", etc.
    """
    cited_ids = []
    
    for finding in findings:
        finding_id = finding.get('finding_id', '')
        if finding_id and finding_id in answer:
            cited_ids.append(finding_id)
    
    return cited_ids


def calculate_confidence_score(cited_count: int, total_findings: int) -> float:
    """
    Calculate confidence score based on evidence density.
    
    Simple heuristic:
    - If no findings cited: 0.0
    - If some findings cited: 0.5
    - If many findings cited (> 3): 0.8
    - If most findings cited (> 50%): 1.0
    """
    if cited_count == 0:
        return 0.0
    elif cited_count <= 2:
        return 0.5
    elif cited_count <= 3:
        return 0.7
    elif total_findings > 0 and cited_count / total_findings > 0.5:
        return 1.0
    else:
        return 0.8
