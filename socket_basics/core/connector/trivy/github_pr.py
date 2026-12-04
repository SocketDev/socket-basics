"""GitHub PR comment formatting for Trivy results."""

import re
from typing import Any, Dict, List

from .utils import get_notifier_result_limit
from socket_basics.core.notification import github_pr_helpers as helpers


def _dockerfile_row(component, alert, props, flags):
    path = props.get('filePath') or props.get('dockerfile') or component.get('name') or '-'
    location = helpers.format_file_location_link(
        path,
        props.get('startLine'),
        props.get('endLine'),
        repository=flags['repository'],
        commit_hash=flags['commit_hash'],
        enable_links=flags['enable_links'],
    )
    rule_id = props.get('ruleId') or alert.get('title', '')
    severity = alert.get('severity', '')
    message = str(alert.get('description', ''))
    report = (props.get('detailedReport') or {}).get('content') or ''
    snippet = re.search(r'```[\w]*\n?(.*?)\n?```', report, re.DOTALL)
    if snippet:
        code = snippet.group(1).strip().replace('\n', '<br>')
        message = f"{message}<br><br><pre>{code}</pre>"

    cells = (f"**{rule_id}**", f"*{severity}*", location, message, props.get('resolution', ''))
    return '| ' + ' | '.join(str(cell).replace('|', r'\|').replace('\n', '<br>') for cell in cells) + ' |'


def _vulnerability_panel(component, alert, props):
    severity = str(alert.get('severity', '')).lower()
    try:
        cvss_score = float(props.get('cvssScore'))
    except (ValueError, TypeError):
        cvss_score = None
    header = helpers.format_vulnerability_header(
        str(props.get('vulnerabilityId', '')), severity, cvss_score, html=True
    )
    name = component.get('name') or component.get('id') or '-'
    version = str(component.get('version', ''))
    ecosystem = component.get('qualifiers', {}).get('ecosystem', 'unknown')
    package = f"pkg:{ecosystem}/{name}"
    if version:
        package += f"@{version}"

    return f"""<details>
<summary>{header}</summary>

**Package:** `{package}`

**Installed Version:** {version or 'Unknown'}

**Fixed Version:** {props.get('fixedVersion', 'Not available')}

**Ecosystem:** {ecosystem}

### Description
{alert.get('description', 'No description available')}

</details>
"""


def format_notifications(
    mapping: Dict[str, Any], item_name: str = "Unknown", scan_type: str = "image", config=None
) -> List[Dict[str, Any]]:
    """Format Dockerfile occurrences and vulnerability panels in a single PR section."""
    flags = helpers.get_feature_flags(config)
    findings = []
    for component in mapping.values():
        for alert in component.get('alerts', []):
            props = alert.get('props') or {}
            severity = str(alert.get('severity', '')).lower()
            is_dockerfile = bool(
                props.get('dockerfile') or props.get('scanType') == 'dockerfile'
                or (scan_type == 'dockerfile' and not props.get('vulnerabilityId'))
            )
            findings.append((helpers.SEVERITY_ORDER.get(severity, 4), is_dockerfile, component, alert, props))

    findings.sort(key=lambda finding: finding[0])
    max_rows = get_notifier_result_limit('github_pr')
    dockerfile_rows = []
    panels = []
    for _, is_dockerfile, component, alert, props in findings[:max_rows]:
        if is_dockerfile:
            dockerfile_rows.append(_dockerfile_row(component, alert, props, flags))
        else:
            panels.append(_vulnerability_panel(component, alert, props))

    details = []
    if dockerfile_rows:
        details.append('\n'.join([
            '| Rule ID | Severity | Location | Message | Resolution |',
            '| --- | --- | --- | --- | --- |',
            *dockerfile_rows,
        ]))
    if panels:
        details.append('\n'.join(panels))
    if not details:
        details.append("No vulnerabilities found.")
    if len(findings) > max_rows:
        details.append(
            f"> ⚠️ **Showing top {max_rows} results (by severity).** "
            f"{len(findings) - max_rows} additional results truncated."
        )

    if scan_type == 'vuln':
        title = "Socket CVE Scanning"
        scanner_name = "Trivy Vuln Scanning"
    elif scan_type == 'dockerfile':
        title = "Socket Dockerfile Scan"
        scanner_name = "Trivy Dockerfile"
    else:
        title = "Socket Container Scan"
        scanner_name = "Trivy Container"

    content = '\n\n'.join(details)
    summary_content = f"""### Summary

| Scanner | Findings |
|---------|----------|
| {scanner_name} | {len(findings)} |

### Details

{content}"""
    wrapped_content = helpers.wrap_pr_comment_section(
        'trivy-container', title, summary_content, flags['full_scan_url']
    )
    return [{'title': title, 'content': wrapped_content}]
