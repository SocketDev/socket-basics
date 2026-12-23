import json

from socket_basics.core.config import Config
from socket_basics.core.connector.trivy.trivy import TrivyScanner
from socket_basics.socket_basics import SecurityScanner, count_blocking_alerts


def test_trivy_preserves_dockerfile_occurrences_in_facts_and_pr(tmp_path, monkeypatch):
    scanner = TrivyScanner(Config({'workspace': str(tmp_path), 'output_dir': str(tmp_path)}))
    repeated_check = {'ID': 'DS-0029', 'Severity': 'HIGH', 'Message': 'Pin | packages'}
    raw_report = {
        'Results': [
            {
                'Target': 'Dockerfile',
                'Misconfigurations': [
                    {**repeated_check, 'CauseMetadata': {'StartLine': 2, 'EndLine': 3}},
                    {**repeated_check, 'CauseMetadata': {'StartLine': 6, 'EndLine': 7}},
                ],
            },
            {
                'Target': 'svc/Dockerfile',
                'Misconfigurations': [
                    {**repeated_check, 'CauseMetadata': {'StartLine': 2, 'EndLine': 2}},
                    {'ID': 'DS-0002', 'Severity': 'HIGH', 'CauseMetadata': {'StartLine': 0}},
                ],
            },
        ],
    }
    components = scanner._process_dockerfile_results(raw_report, 'infra', directory_target=True)
    monkeypatch.setattr(scanner, 'is_enabled', lambda: True)
    monkeypatch.setattr(scanner, 'scan_dockerfiles', lambda: components)
    results = scanner.scan()
    facts_path = SecurityScanner(scanner.config).save_results(results)
    facts = json.loads(facts_path.read_text())
    props = [alert['props'] for component in facts['components'] for alert in component['alerts']]

    assert [(p['filePath'], p.get('startLine'), p.get('endLine')) for p in props] == [
        ('infra/Dockerfile', 2, 3),
        ('infra/Dockerfile', 6, 7),
        ('infra/svc/Dockerfile', 2, 2),
        ('infra/svc/Dockerfile', None, None),
    ]
    pr = results['notifications']['github_pr'][0]
    assert pr['title'] == 'Socket Dockerfile Scan'
    assert pr['content'].count('| **DS-0029** |') == 3
    for location in ('infra/Dockerfile:2-3', 'infra/Dockerfile:6-7', 'infra/svc/Dockerfile:2'):
        assert location in pr['content']
    assert '`infra/svc/Dockerfile`' in pr['content']
    assert r'Pin \| packages' in pr['content']


def test_trivy_disabled_ids_remain_in_facts_and_do_not_block_or_notify(tmp_path, monkeypatch):
    scanner = TrivyScanner(Config({
        'workspace': str(tmp_path),
        'trivy_disabled_rules': ' ds-0029, CVE-2025-12345 ',
    }))
    disabled_cve = {'VulnerabilityID': 'CVE-2025-12345', 'Severity': 'CRITICAL', 'PkgName': 'test'}
    active_cve = {'VulnerabilityID': 'CVE-2025-12346', 'Severity': 'HIGH', 'PkgName': 'test'}
    dockerfile_alert = scanner._create_dockerfile_alert(
        {'ID': 'DS-0029', 'Severity': 'HIGH'}, 'Dockerfile'
    )
    active_dockerfile_alert = scanner._create_dockerfile_alert(
        {'ID': 'DS-0001', 'Severity': 'HIGH'}, 'Dockerfile'
    )
    image_alert = scanner._create_image_alert(disabled_cve, 'test:latest')
    filesystem_alert = scanner._create_vulnerability_alert(disabled_cve, 'npm', 'package-lock.json', 'npm')
    active_image_alert = scanner._create_image_alert(active_cve, 'test:latest')
    monkeypatch.setattr(scanner, 'is_enabled', lambda: True)
    monkeypatch.setattr(scanner, 'scan_dockerfiles', lambda: {
        'dockerfile': {
            'id': 'dockerfile',
            'qualifiers': {'ecosystem': 'dockerfile'},
            'alerts': [dockerfile_alert, active_dockerfile_alert],
        },
    })
    monkeypatch.setattr(scanner, 'scan_images', lambda: {
        'image': {'id': 'image', 'subPath': 'image:test:latest', 'alerts': [image_alert, active_image_alert]},
    })
    monkeypatch.setattr(scanner, 'scan_vulnerabilities', lambda: {
        'fs': {'id': 'fs', 'subPath': 'trivy:npm', 'alerts': [filesystem_alert]},
    })

    results = scanner.scan()

    assert len([alert for component in results['components'] for alert in component['alerts']]) == 5
    for alert in (dockerfile_alert, image_alert, filesystem_alert):
        assert (alert['action'], alert['actionReason']) == ('ignore', 'disabled_rule')
    assert count_blocking_alerts(results) == 2
    pr = results['notifications']['github_pr'][0]['content']
    assert 'DS-0029' not in pr
    assert 'CVE-2025-12345' not in pr
    assert 'DS-0001' in pr
    assert 'CVE-2025-12346' in pr


def test_trivy_dockerfile_notifications_preserve_shell_pipes(tmp_path):
    scanner = TrivyScanner(Config({'workspace': str(tmp_path)}))
    message = "Missing flag in 'apt-get install -y git || true'"
    resolution = "Use 'apt-get install --no-install-recommends -y git | tee install.log'"
    snippet = 'RUN apt-get install -y git || true'
    alert = scanner._create_dockerfile_alert(
        {'ID': 'DS-0029', 'Severity': 'HIGH', 'Message': message, 'Resolution': resolution},
        'Dockerfile',
    )
    alert['props']['detailedReport']['content'] = f'```dockerfile\n{snippet}\n```'
    notifications = scanner.generate_notifications(
        [{'id': 'dockerfile', 'alerts': [alert]}], 'Dockerfile', 'dockerfile'
    )
    content = {name: items[0]['content'] for name, items in notifications.items()}

    result = json.loads(content['json'])['results'][0]
    assert result['message'] == message
    assert result['resolution'] == resolution
    assert f'Message: {message}\nResolution: {resolution}' in content['slack']
    assert f'**Message:** {message}\n\n**Resolution:** {resolution}' in content['msteams']
    assert f'| {message} | {resolution} |' in content['console']
    assert f'message={message} resolution={resolution}' in content['sumologic']

    cells = content['jira']['content'][0]['content'][1]['content']
    message_blocks = cells[2]['content'][0]['content']
    assert message_blocks[0]['content'][0]['text'] == message
    assert message_blocks[1]['content'][0]['text'] == snippet
    assert cells[3]['content'][0]['content'][0]['text'] == resolution

    finding = notifications['webhook'][0]['findings'][0]
    assert finding['message'] == message
    assert finding['resolution'] == resolution
    table_fields = message.replace('|', r'\|') + ' | ' + resolution.replace('|', r'\|')
    for notifier in ('webhook', 'ms_sentinel'):
        assert f'DS-0029 | high | {table_fields}' in content[notifier]
