import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, List


def _stable_hash(payload: dict) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


@dataclass
class Finding:
    id: str
    category: str
    severity: str
    title: str
    description: str
    evidence: List[str]
    risk: str
    mitigation: str
    confidence: str
    metadata: Dict[str, Any]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": list(self.evidence),
            "risk": self.risk,
            "mitigation": self.mitigation,
            "confidence": self.confidence,
            "metadata": dict(self.metadata),
        }


def create_finding(
    *,
    category: str,
    severity: str,
    title: str,
    description: str,
    evidence: List[str],
    risk: str,
    mitigation: str,
    confidence: str,
    metadata: Dict[str, Any],
) -> Finding:
    evidence_list = [str(item) for item in evidence] if evidence else []
    meta = metadata if metadata is not None else {}
    payload = {
        "category": category,
        "severity": severity,
        "title": title,
        "description": description,
        "evidence": evidence_list,
        "risk": risk,
        "mitigation": mitigation,
        "confidence": confidence,
        "metadata": meta,
    }
    fid = _stable_hash(payload)
    return Finding(
        id=fid,
        category=category,
        severity=severity,
        title=title,
        description=description,
        evidence=evidence_list,
        risk=risk,
        mitigation=mitigation,
        confidence=confidence,
        metadata=meta,
    )
