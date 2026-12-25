"""Optional grounded explainer over verified attack paths and fixes (Phase 6).

Safety guarantee:
- Only explains paths and fixes already computed and verified by the Python engine.
- Never invents devices, edges, CVEs, or ATT&CK technique IDs.
- Retrieves real descriptions directly from local data/raw/ics-attack.json and CSAF advisories.
- Works 100% offline without Ollama; if Ollama is running locally, it can optionally polish prose.
"""
import json
import pathlib
import urllib.request


RAW_DIR = pathlib.Path("data/raw")


def load_attack_techniques(raw_dir=RAW_DIR):
    """Load verified MITRE ATT&CK for ICS technique metadata from local STIX JSON."""
    path = pathlib.Path(raw_dir) / "ics-attack.json"
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    out = {}
    for obj in data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                out[ref["external_id"]] = {
                    "id": ref["external_id"],
                    "name": obj.get("name", ""),
                    "url": ref.get("url", ""),
                    "description": (obj.get("description", "") or "")[:400],
                }
    return out


def load_advisory_snippets(raw_dir=RAW_DIR):
    """Index local CISA CSAF advisories by CVE ID."""
    out = {}
    for path in sorted(pathlib.Path(raw_dir).glob("icsa-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        title = data.get("document", {}).get("title", path.stem)
        url = ""
        for ref in data.get("document", {}).get("references", []):
            if ref.get("category") == "self" and ref.get("url"):
                url = ref["url"]
                break
        for vuln in data.get("vulnerabilities", []):
            cve = vuln.get("cve")
            if not cve:
                continue
            rems = [
                f"{r.get('category', 'note')}: {r.get('details', '')[:220]}"
                for r in vuln.get("remediations", [])[:3]
            ]
            out[cve] = {"advisory": path.stem.upper(), "title": title, "url": url, "remediations": rems}
    return out


def explain_path_deterministic(hops, cves_meta=None, techniques=None, advisories=None):
    """Generate a factual, zero-hallucination explanation of one verified attack path."""
    techniques = techniques if techniques is not None else load_attack_techniques()
    advisories = advisories if advisories is not None else load_advisory_snippets()
    cves_meta = cves_meta or {}

    lines = [f"Verified attack path ({len(hops)} steps):"]
    for i, h in enumerate(hops, 1):
        src = h.get("src", "internet")
        dst = h.get("dst", "?")
        kind = h.get("kind", "move")
        via = h.get("via", "")
        svc = h.get("service", "")
        tech_id = h.get("technique", "")
        extra = ""
        if svc:
            extra += f" over {svc}"
        if kind == "exploit" and via in cves_meta:
            extra += f" (PR:{cves_meta[via].privileges_required}, score {cves_meta[via].exploitability_score}/3.9)"
        if tech_id and tech_id in techniques:
            extra += f" [ATT&CK {tech_id}: {techniques[tech_id]['name']}]"
        lines.append(f"{i}. {src} -> {dst} via {kind} ({via}){extra}")
        if via in advisories:
            adv = advisories[via]
            lines.append(f"   Advisory {adv['advisory']}: {adv['title']}")
    return "\n".join(lines)


def explain_with_ollama(prompt_text, model="qwen2.5:3b", endpoint="http://127.0.0.1:11434/api/generate"):
    """Optional local Ollama call; returns (text, used_ollama). Falls back cleanly if unavailable."""
    system = (
        "You are an academic cybersecurity tutor. Explain ONLY the verified facts below in plain English "
        "for a university viva. Do NOT add new devices, CVEs, edges, or technique IDs."
    )
    payload = json.dumps({
        "model": model,
        "prompt": f"{system}\n\n{prompt_text}",
        "stream": False,
    }).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("response", prompt_text).strip(), True
    except Exception:
        return prompt_text, False


def explain_path_with_ollama(hops, cves_meta=None, techniques=None, advisories=None,
                             model="qwen2.5:3b", endpoint="http://127.0.0.1:11434/api/generate"):
    """Summarize an already-enumerated synthetic route using a local Ollama model.

    The model receives only the deterministic route facts and is asked for a short,
    non-operational explanation. The returned prose is a draft; the deterministic
    explanation remains the source of truth.
    """
    verified_facts = explain_path_deterministic(hops, cves_meta, techniques, advisories)
    prompt = (
        "Write a plain-English explanation for a university viva in at most four sentences. "
        "Use only the verified route facts below. Do not add devices, vulnerabilities, "
        "services, techniques, probabilities, or other facts. Do not give commands, exploit "
        "instructions, or advice for attacking a real system. State that this is a synthetic "
        "simulation, not an observed or guaranteed real-world attack.\n\n"
        f"VERIFIED ROUTE FACTS:\n{verified_facts[:10000]}"
    )
    return explain_with_ollama(prompt, model=model, endpoint=endpoint)
