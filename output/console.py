from typing import Dict, List, Optional

from models.artifacts import CollectedArtifacts
from models.findings import Finding


def _format_file_metadata(meta) -> str:
    return (
        f"{meta.path} | {meta.permissions} | {meta.owner_user}:{meta.owner_group}"
        f" | {meta.type}"
    )


def _append_findings_section(lines: List[str], title: str, findings: List[Finding]) -> None:
    lines.append(title)
    if not findings:
        lines.append("  <none>")
        return
    grouped = {"HIGH": [], "MEDIUM": [], "LOW": [], "OTHER": []}
    for finding in findings:
        if finding.severity in grouped:
            grouped[finding.severity].append(finding)
        else:
            grouped["OTHER"].append(finding)
    for severity in ["HIGH", "MEDIUM", "LOW", "OTHER"]:
        items = grouped[severity]
        if not items:
            continue
        lines.append(f"  {severity}")
        for finding in sorted(items, key=lambda item: (item.title, item.id)):
            lines.append(f"    {finding.title}")
            lines.append(f"      Id: {finding.id}")
            lines.append(f"      Category: {finding.category}")
            lines.append(f"      Description: {finding.description}")
            if finding.evidence:
                evidence = "; ".join(finding.evidence)
            else:
                evidence = "<none>"
            lines.append(f"      Evidence: {evidence}")
            lines.append(f"      Risk: {finding.risk}")
            lines.append(f"      Mitigation: {finding.mitigation}")
            lines.append(f"      Confidence: {finding.confidence}")


def _summary_from_lists(
    correlated_findings: Optional[List[Finding]],
    findings: Optional[List[Finding]],
) -> Dict[str, object]:
    correlated = correlated_findings or []
    independent = findings or []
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


def _append_summary_section(lines: List[str], summary: Dict[str, object]) -> None:
    by_severity = summary.get("by_severity", {})
    high = by_severity.get("HIGH", 0)
    medium = by_severity.get("MEDIUM", 0)
    low = by_severity.get("LOW", 0)
    lines.append("Executive Summary")
    lines.append(f"  Total findings: {summary.get('total_findings', 0)}")
    lines.append(f"  By severity: HIGH={high}, MEDIUM={medium}, LOW={low}")
    lines.append(f"  Correlated findings: {summary.get('correlated_findings', 0)}")
    lines.append(f"  Independent findings: {summary.get('independent_findings', 0)}")


def render_console(
    data: CollectedArtifacts,
    findings: Optional[List[Finding]] = None,
    correlated_findings: Optional[List[Finding]] = None,
    summary: Optional[Dict[str, object]] = None,
    summary_only: bool = False,
) -> str:
    lines = []
    lines.append("User Context")
    lines.append(f"  Username: {data.user.username}")
    lines.append(f"  UID: {data.user.uid}")
    lines.append(f"  EUID: {data.user.euid}")
    lines.append(f"  Home: {data.user.home}")
    if data.user.groups:
        groups = ", ".join(f"{g.name}({g.gid})" for g in data.user.groups)
    else:
        groups = "none"
    lines.append(f"  Groups: {groups}")
    lines.append("")
    lines.append("Environment")
    lines.append("  PATH entries:")
    if data.env.path_entries:
        for entry in data.env.path_entries:
            lines.append(f"    {entry}")
    else:
        lines.append("    <none>")
    lines.append("  Writable PATH entries:")
    if data.env.writable_path_entries:
        for entry in data.env.writable_path_entries:
            lines.append(f"    {entry}")
    else:
        lines.append("    <none>")
    lines.append("")
    lines.append("Sudo")
    lines.append(f"  Command: {' '.join(data.sudo.command)}")
    lines.append(f"  Return code: {data.sudo.return_code}")
    lines.append("  Stdout:")
    if data.sudo.stdout:
        for line in data.sudo.stdout.splitlines():
            lines.append(f"    {line}")
    else:
        lines.append("    <empty>")
    lines.append("  Stderr:")
    if data.sudo.stderr:
        for line in data.sudo.stderr.splitlines():
            lines.append(f"    {line}")
    else:
        lines.append("    <empty>")
    lines.append("")
    lines.append("Cron")
    crontab = data.cron.crontab
    if crontab.present and crontab.metadata:
        lines.append(f"  {crontab.path}: present")
        lines.append(f"    {_format_file_metadata(crontab.metadata)}")
    else:
        status = "present" if crontab.present else "missing"
        lines.append(f"  {crontab.path}: {status}")
    if crontab.error:
        lines.append(f"    Error: {crontab.error}")
    for cron_dir in data.cron.cron_dirs:
        status = "present" if cron_dir.present else "missing"
        lines.append(f"  {cron_dir.path}: {status}")
        if cron_dir.metadata:
            lines.append(f"    {_format_file_metadata(cron_dir.metadata)}")
        if cron_dir.error:
            lines.append(f"    Error: {cron_dir.error}")
        lines.append("    Entries:")
        if cron_dir.entries:
            for entry in cron_dir.entries:
                lines.append(f"      {_format_file_metadata(entry)}")
        else:
            lines.append("      <none>")
    lines.append("")
    lines.append("SUID/SGID")
    lines.append("  Scan paths:")
    for scan in data.suid.scan_paths:
        status = "present" if scan.present else "missing"
        line = f"    {scan.path}: {status}"
        if scan.error:
            line = f"{line} ({scan.error})"
        lines.append(line)
    lines.append("  SUID files:")
    if data.suid.suid_files:
        for entry in data.suid.suid_files:
            lines.append(f"    {_format_file_metadata(entry)}")
    else:
        lines.append("    <none>")
    lines.append("  SGID files:")
    if data.suid.sgid_files:
        for entry in data.suid.sgid_files:
            lines.append(f"    {_format_file_metadata(entry)}")
    else:
        lines.append("    <none>")
    if summary is None and (correlated_findings is not None or findings is not None):
        summary = _summary_from_lists(correlated_findings, findings)
    if summary is not None:
        lines.append("")
        _append_summary_section(lines, summary)
        if summary_only:
            return "\n".join(lines)
    if correlated_findings is not None:
        lines.append("")
        _append_findings_section(lines, "Correlated Findings", correlated_findings)
    if findings is not None:
        lines.append("")
        _append_findings_section(lines, "Findings", findings)
    return "\n".join(lines)
