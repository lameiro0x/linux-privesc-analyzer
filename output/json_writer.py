import json
from typing import Dict, List, Optional

from models.artifacts import CollectedArtifacts
from models.findings import Finding


def write_json(
    path: str,
    data: CollectedArtifacts,
    findings: Optional[List[Finding]] = None,
    summary: Optional[Dict[str, object]] = None,
    metadata: Optional[Dict[str, object]] = None,
) -> None:
    payload = data.to_dict()
    if findings is None:
        payload["findings"] = []
    else:
        payload["findings"] = [finding.to_dict() for finding in findings]
    payload["summary"] = summary if summary is not None else {}
    payload["metadata"] = metadata if metadata is not None else {}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")
