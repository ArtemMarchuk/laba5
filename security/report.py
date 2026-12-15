"""Render existing CI evidence as offline HTML and GitHub Job Summary (stdlib only)."""
import argparse
import html
import json
import os
from pathlib import Path
import xml.etree.ElementTree as ET

CHECKS = (
    ('functional', 'Functional tests', 'Pytest', 'functional.xml'),
    ('authorization', 'Authorization tests', 'Pytest', 'authorization.xml'),
    ('sast', 'Static analysis (SAST)', 'Bandit', 'sast.json'),
    ('secrets', 'Secret scanning', 'Gitleaks', 'secrets.json'),
    ('sca', 'Dependency scanning (SCA)', 'pip-audit', 'sca.json'),
    ('configuration', 'Configuration scanning', 'Trivy', 'configuration.json'),
    ('build', 'Container build', 'Docker', 'build.log'),
    ('export', 'Container export', 'Docker', 'export.log'),
    ('image', 'Image scanning', 'Trivy', 'image.json'),
    ('sbom', 'Software Bill of Materials', 'Trivy', 'sbom.cdx.json'),
)
STATES = ('passed', 'findings', 'error', 'missing')


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def read_object(path):
    try:
        value = read_json(path)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def esc(value):
    return html.escape(str(value if value is not None else ''), quote=True)


def joined(values):
    return ', '.join(str(v) for v in (values or []))


def status_for(status, key):
    entry = status.get(key, {})
    if not isinstance(entry, dict):
        return 'missing'
    value = entry.get('status')
    return value if value in STATES else 'missing'


def gate_label(gate):
    """Keep report-only findings distinct from an enforced release decision."""
    if gate.get('allowed') is False:
        if gate.get('errors'):
            return 'BLOCKED — CHECK ERROR', 'error'
        if gate.get('findings'):
            return 'BLOCKED — POLICY FINDINGS', 'error'
        return 'BLOCKED', 'error'
    if gate.get('allowed') is True:
        mode = gate.get('mode')
        if mode == 'report-only':
            if gate.get('findings'):
                return 'REPORT ONLY — FINDINGS PRESENT', 'findings'
            return 'REPORT ONLY — NO FINDINGS', 'report-only'
        if mode == 'enforce':
            return 'PASSED', 'passed'
        return 'ALLOWED — MODE UNKNOWN', 'missing'
    return 'NOT EVALUATED', 'missing'


def table(headers, rows):
    if not rows:
        return '<p class="muted">No records in this report.</p>'
    head = ''.join(f'<th scope="col">{esc(h)}</th>' for h in headers)
    body = ''.join('<tr>' + ''.join(f'<td>{esc(v)}</td>' for v in row) + '</tr>' for row in rows)
    return (f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead>'
            f'<tbody>{body}</tbody></table></div>')


def detail(root, key, filename, state):
    path = root / filename
    if key in ('build', 'export'):
        return '<p>See the original Docker log in the artifact.</p>' if path.exists() else '<p class="muted">Log unavailable.</p>'
    if key == 'secrets' and state == 'passed' and not path.exists():
        return '<p>No findings reported; Gitleaks did not produce a JSON file.</p>'
    if not path.exists():
        return '<p class="muted">Report unavailable. This does not imply a clean scan.</p>'
    try:
        if key in ('functional', 'authorization'):
            rows = []
            for case in ET.parse(path).getroot().iter('testcase'):
                outcome = next((tag for tag in ('error', 'failure', 'skipped') if case.find(tag) is not None), 'passed')
                node = case.find(outcome)
                rows.append((case.get('classname'), case.get('name'), outcome,
                             case.get('time'), node.get('message', '') if node is not None else ''))
            return table(('Suite', 'Test', 'Result', 'Seconds', 'Message'), rows)
        data = read_json(path)
        if key == 'sast':
            rows = [(r.get('test_id'), r.get('issue_severity'), r.get('issue_confidence'),
                     r.get('issue_cwe', {}).get('id'), f"{r.get('filename')}:{r.get('line_number')}",
                     r.get('issue_text'), r.get('code')) for r in data['results']]
            return table(('Rule', 'Severity', 'Confidence', 'CWE', 'Location', 'Finding', 'Code'), rows)
        if key == 'secrets':
            # Never render Match, Secret, or arbitrary raw scanner JSON.
            rows = [(r.get('RuleID'), r.get('Description'), r.get('File'), r.get('StartLine'),
                     '[REDACTED]') for r in (data or [])]
            return table(('Rule', 'Description', 'File', 'Line', 'Value'), rows)
        if key == 'sca':
            rows = [(d.get('name'), d.get('version'), v.get('id'), joined(v.get('aliases')),
                     joined(v.get('fix_versions')), v.get('description'))
                    for d in data['dependencies'] for v in d.get('vulns', [])]
            return f'<p>Dependencies inspected: {len(data["dependencies"])}</p>' + table(
                ('Package', 'Installed', 'Advisory', 'Aliases', 'Fix versions', 'Description'), rows)
        if key == 'configuration':
            rows = [(r.get('Target'), v.get('ID'), v.get('Severity'), v.get('Title'),
                     v.get('Message'), v.get('Resolution')) for r in (data.get('Results') or [])
                    for v in (r.get('Misconfigurations') or [])]
            return table(('Target', 'Rule', 'Severity', 'Title', 'Finding', 'Resolution'), rows)
        if key == 'image':
            rows = [(r.get('Target'), v.get('VulnerabilityID'), v.get('Severity'), v.get('PkgName'),
                     v.get('InstalledVersion'), v.get('FixedVersion'), v.get('Title'))
                    for r in (data.get('Results') or []) for v in (r.get('Vulnerabilities') or [])]
            return table(('Target', 'Advisory', 'Severity', 'Package', 'Installed', 'Fixed', 'Title'), rows)
        if key == 'sbom':
            rows = []
            for c in data['components']:
                licenses = []
                for item in (c.get('licenses') or []):
                    license_data = item.get('license') or {}
                    licenses.append(item.get('expression') or license_data.get('id') or license_data.get('name') or '')
                rows.append((c.get('name'), c.get('version'), c.get('type'), joined(licenses), c.get('purl')))
            return f'<p>Format: {esc(data.get("bomFormat"))} · Components: {len(rows)}</p>' + table(
                ('Component', 'Version', 'Type', 'License', 'Package URL'), rows)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ET.ParseError):
        return '<p class="muted">Unable to parse this report. Inspect the original evidence.</p>'
    return '<p class="muted">No detail renderer available.</p>'


CSS = '''
:root{color-scheme:light;--ink:#17243b;--muted:#52647a;--line:#dce4ed;--bg:#f3f6fa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,sans-serif}
main{max-width:1280px;margin:auto;padding:30px 24px 60px}h1{font-size:32px;margin:0}h2{font-size:20px;margin:0 0 12px}p{margin:8px 0}.muted,small{color:var(--muted)}
header,.panel,details{background:white;border:1px solid var(--line);border-radius:12px;padding:20px;margin:0 0 16px}header{border-top:5px solid #315d94}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:16px 0}.metric{background:white;border:1px solid var(--line);border-radius:10px;padding:15px}.metric b{display:block;font-size:30px}
.passed{color:#166534}.findings{color:#925000}.report-only{color:#24548c}.error{color:#b42318}.missing{color:#52647a}.pill{display:inline-block;font-weight:700;font-size:12px;border:1px solid currentColor;border-radius:6px;padding:3px 8px;white-space:nowrap}
nav{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}nav a{padding:7px 12px;background:white;border:1px solid var(--line);border-radius:6px}a{color:#24548c;text-decoration:none}a:hover{text-decoration:underline}
.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left}th,td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}th{background:#f2f5f9;font-size:12px;text-transform:uppercase;letter-spacing:.03em}td{white-space:pre-wrap;min-width:75px}td:last-child{max-width:500px}tbody tr:hover{background:#f8fafc}
summary{cursor:pointer;font-weight:650;font-size:16px}summary .pill{margin-left:12px}details[open] summary{margin-bottom:15px}input{width:100%;max-width:420px;padding:10px;border:1px solid #a8b6c8;border-radius:6px;font:inherit}button{font:inherit;background:white;border:1px solid #a8b6c8;border-radius:6px;padding:8px 12px;cursor:pointer}footer{font-size:13px;color:var(--muted)}
@media(max-width:600px){main{padding:15px 10px}header,.panel,details{padding:13px}h1{font-size:25px}}@media print{body{background:white}nav,.controls{display:none}details{break-inside:avoid}}
'''
JS = '''
const filter = document.getElementById('filter');
filter.addEventListener('input', () => {
  const query = filter.value.toLowerCase().trim();
  for (const section of document.querySelectorAll('details')) {
    for (const row of section.querySelectorAll('tbody tr')) {
      row.hidden = !!query && !row.textContent.toLowerCase().includes(query);
    }
    if (query) section.open = true;
  }
});
for (const button of document.querySelectorAll('[data-expand]')) {
  button.addEventListener('click', () => {
    for (const section of document.querySelectorAll('details')) section.open = button.dataset.expand === 'true';
  });
}
for (const link of document.querySelectorAll('a[data-section]')) {
  link.addEventListener('click', () => { document.getElementById(link.dataset.section).open = true; });
}
'''


def result_text(root, key, state):
    if state in ('error', 'missing'):
        return 'Check error' if state == 'error' else 'Not available'
    if key in ('build', 'export'):
        return 'Image built' if key == 'build' else 'Image exported'
    if key == 'secrets' and state == 'passed' and not (root / 'secrets.json').exists():
        return '0 matches'
    def severity(rows, field):
        counts = {level: 0 for level in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')}
        for row in rows:
            level = str(row.get(field, 'UNKNOWN')).upper()
            counts[level if level in counts else 'UNKNOWN'] += 1
        return ', '.join(f'{n} {level.title()}' for level, n in counts.items() if n) or '0 findings'
    try:
        filename = next(f for k, _, _, f in CHECKS if k == key)
        if key in ('functional', 'authorization'):
            cases = list(ET.parse(root / filename).getroot().iter('testcase'))
            if not cases:
                return 'No test records'
            failed = sum(c.find('failure') is not None for c in cases)
            errors = sum(c.find('error') is not None for c in cases)
            skipped = sum(c.find('skipped') is not None for c in cases)
            return f'{len(cases)-failed-errors-skipped}/{len(cases)} passed; {failed} failed; {errors} errors; {skipped} skipped'
        data = read_json(root / filename)
        if key == 'sast':
            return severity(data['results'], 'issue_severity')
        if key == 'secrets':
            if not isinstance(data, list):
                raise ValueError('Invalid secret report')
            return f'{len(data)} matches'
        if key == 'sca':
            rows = [(d.get('name'), v['id']) for d in data['dependencies'] for v in d['vulns']]
            return f'{len(rows)} package-advisory findings; {len(set(v for _, v in rows))} unique advisories'
        if key in ('image', 'configuration'):
            field = 'Vulnerabilities' if key == 'image' else 'Misconfigurations'
            rows = [v for result in (data['Results'] or []) for v in (result.get(field) or [])]
            result = severity(rows, 'Severity')
            if key == 'image':
                ids = {v['VulnerabilityID'] for v in rows}
                result += f'; {len(rows)} package findings / {len(ids)} unique advisory IDs'
            return result
        if key == 'sbom':
            return f'{len(data["components"])} components'
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ET.ParseError):
        return 'Evidence unavailable or invalid'
    return 'Not available'


def render_html(root, status, gate):
    states = {k: status_for(status, k) for k, *_ in CHECKS}
    decision, color = gate_label(gate)
    mode = gate.get('mode', 'unknown')
    metrics = [('Checks', len(CHECKS), ''), *[(s.title(), list(states.values()).count(s), s) for s in STATES]]
    cards = ''.join(f'<div class="metric"><small>{label}</small><b class="{cls}">{count}</b></div>' for label, count, cls in metrics)
    overview = []
    sections = []
    nav = []
    for key, label, tool, filename in CHECKS:
        state = states[key]
        entry = status.get(key, {})
        code = entry.get('exit_code', '—') if isinstance(entry, dict) else '—'
        pill = f'<span class="pill {state}">{state.upper()}</span>'
        overview.append(f'<tr><td><a href="#{key}" data-section="{key}">{esc(label)}</a></td><td>{esc(tool)}</td><td>{pill}</td><td>{esc(result_text(root, key, state))}</td></tr>')
        nav.append(f'<a href="#{key}" data-section="{key}">{esc(label)}</a>')
        content = detail(root, key, filename, state)
        sections.append(f'<details id="{key}"{" open" if state in ("findings", "error", "missing") else ""}><summary>{esc(label)} · {esc(tool)} {pill}</summary><p class="muted">Evidence: {esc(filename)}</p>{content}</details>')
    context = ' · '.join(f'{name}: {os.environ[var]}' for name, var in (
        ('Workflow', 'GITHUB_WORKFLOW'), ('Ref', 'GITHUB_REF_NAME'), ('Commit', 'GITHUB_SHA')) if os.environ.get(var))
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OrderAPI — Security Report</title><style>{CSS}</style></head><body><main>
<header><small>DEVSECOPS LAB / SECURITY EVIDENCE</small><h1>OrderAPI — Security Report</h1><p class="muted">{esc(context)}</p><p>Security Gate: <span class="pill {color}">{decision}</span> · Mode: {esc(mode)}</p>
<p>Policy findings: {esc(joined(gate.get('findings')) or '—')}<br>Policy errors: {esc(joined(gate.get('errors')) or '—')}</p></header>
<div class="metrics">{cards}</div><section class="panel"><h2>Check overview</h2><div class="table-wrap"><table><thead><tr><th>Check</th><th>Tool</th><th>Outcome</th><th>Results</th></tr></thead><tbody>{''.join(overview)}</tbody></table></div></section>
<section class="panel"><h2>Detailed evidence</h2><p class="muted">Select a check or search the detail tables. Counts above refer to checks, not individual vulnerabilities.</p><div class="controls"><label for="filter">Filter details</label><br><input id="filter" type="search" placeholder="CVE, package, rule or test name"> <button type="button" data-expand="true">Expand all</button> <button type="button" data-expand="false">Collapse all</button></div><nav>{''.join(nav)}</nav></section>
{''.join(sections)}<footer>Reporting only; the original policy decision is not recomputed. Trivy: HIGH/CRITICAL; image scanning ignores unfixed CVEs. Gitleaks: app snapshot, not Git history. SBOM is an inventory, not a security certificate. Gate status does not establish that image publication succeeded.</footer></main><script>{JS}</script></body></html>'''


def render_summary(status, gate, root=Path('reports')):
    decision, _ = gate_label(gate)
    mode = gate.get('mode')
    mode = mode if mode in ('enforce', 'report-only') else 'unknown'
    states = [status_for(status, k) for k, *_ in CHECKS]
    symbols = {'passed': '✅ Passed', 'findings': '⚠️ Findings', 'error': '❌ Error', 'missing': '➖ Missing'}
    lines = ['# OrderAPI — Security Report', '', f'**Security Gate: {decision}** · Mode: `{mode}`', '',
             '> Report-only records findings without blocking CI; it does not mean the application is release-ready.', '',
             '| Passed | Findings | Errors | Missing |', '|---:|---:|---:|---:|',
             '| ' + ' | '.join(str(states.count(s)) for s in STATES) + ' |', '',
             '| Check | Tool | Outcome | Results |', '|---|---|---|---|']
    for key, label, tool, _ in CHECKS:
        entry = status.get(key, {})
        code = entry.get('exit_code') if isinstance(entry, dict) else None
        lines.append(f'| {label} | {tool} | {symbols[status_for(status, key)]} | {result_text(root, key, status_for(status, key))} |')
    lines += ['', 'Top counters refer to checks; row results count scanner records, not necessarily distinct vulnerabilities. Trivy is filtered to High/Critical (image: fixable only). Gate decision is read from `gate.json`.',
              'Download **security-reports** (or **release-evidence** for CD). Native visual reports, when available: `sast.html`, `configuration.html`, `image.html`. For the combined offline view open `security-report.html` for detailed findings and SBOM.',
              'Gate status does not establish that image publication succeeded.', '']
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reports', type=Path, default=Path('reports'))
    args = parser.parse_args()
    root = args.reports
    root.mkdir(parents=True, exist_ok=True)
    status = read_object(root / 'status.json')
    gate = read_object(root / 'gate.json')
    summary = render_summary(status, gate, root)
    (root / 'security-report.html').write_text(render_html(root, status, gate), encoding='utf-8')
    (root / 'summary.md').write_text(summary, encoding='utf-8')
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as out:
            out.write(summary + '\n')
    print(f'Reports generated in {root}')


if __name__ == '__main__':
    main()
