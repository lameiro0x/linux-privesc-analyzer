import argparse
import datetime
import os
import platform
import sys
from typing import Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from collectors import (
    collect_cron,
    collect_env_context,
    collect_sudo,
    collect_suid,
    collect_user_context,
)
from correlators import run_correlations
from detectors import run_detectors
from models.artifacts import CollectedArtifacts
from models.findings import Finding
from output import render_console, write_json

TOOL_NAME = "local-privesc-analyzer"
TOOL_VERSION = "0.4.0"


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="local-privesc-analyzer")
    parser.add_argument("--json-out", dest="json_out", help="write JSON output to file")
    parser.add_argument("--quiet", action="store_true", help="suppress console output")
    parser.add_argument("--summary-only", action="store_true", help="print executive summary only")
    parser.add_argument(
        "--severity",
        choices=["LOW", "MEDIUM", "HIGH"],
        type=str.upper,
        help="filter findings by severity",
    )
    return parser.parse_args()


def _order_findings(findings: List[Finding]) -> List[Finding]:
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return sorted(findings, key=lambda item: (order.get(item.severity, 3), item.title, item.id))


def _filter_by_severity(findings: List[Finding], severity: Optional[str]) -> List[Finding]:
    if not severity:
        return list(findings)
    return [finding for finding in findings if finding.severity == severity]


def _build_summary(correlated: List[Finding], independent: List[Finding]) -> Dict[str, object]:
    combined = correlated + independent
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in combined:
        if finding.severity in counts:
            counts[finding.severity] += 1
    return {
        "total_findings": len(combined),
        "by_severity": counts,
        "correlated_findings": len(correlated),
        "independent_findings": len(independent),
    }


def _build_metadata() -> Dict[str, object]:
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    host = {
        "hostname": platform.node(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
    }
    return {
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "timestamp": timestamp,
        "host": host,
    }


def main() -> int:
    args = _parse_args()
    if not sys.platform.startswith("linux"):
        print("This tool is supported on Linux systems only.", file=sys.stderr)
        return 1
    user = collect_user_context()
    env = collect_env_context()
    sudo = collect_sudo()
    cron = collect_cron()
    suid = collect_suid()
    data = CollectedArtifacts(user=user, env=env, sudo=sudo, cron=cron, suid=suid)
    findings = run_detectors(data)
    correlated_findings = run_correlations(data, findings)
    ordered_correlated = _order_findings(correlated_findings)
    ordered_findings = _order_findings(findings)
    severity_filter = args.severity
    ordered_correlated = _filter_by_severity(ordered_correlated, severity_filter)
    ordered_findings = _filter_by_severity(ordered_findings, severity_filter)
    all_findings = ordered_correlated + ordered_findings
    summary = _build_summary(ordered_correlated, ordered_findings)
    metadata = _build_metadata()
    if not args.quiet:
        print(render_console(data, ordered_findings, ordered_correlated, summary, args.summary_only))
    if args.json_out:
        write_json(args.json_out, data, all_findings, summary, metadata)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
