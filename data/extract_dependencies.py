import re
import json
import requests
from pathlib import Path
from urllib.parse import quote
from packaging.requirements import Requirement

LOCKS_DIR = Path(__file__).resolve().parent.parent / 'locks'
LOCKED_PACKAGE_RE = re.compile(r'^([A-Za-z0-9_.-]+)==([^\s;#]+)')
MARKER_ENV = {'python_version': '3.10', 'python_full_version': '3.10.0',
              'sys_platform': 'darwin', 'platform_system': 'Darwin', 'os_name': 'posix',
              'platform_machine': 'arm64', 'implementation_name': 'cpython',
              'platform_python_implementation': 'CPython'}
EXTRA_RE = re.compile(r'''extra\s*==\s*['"]([^'"]+)['"]''')

def normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()

def package_id(name: str, version: str) -> str:
    return f"{normalize_name(name)}@{version}"

from packaging.markers import Marker

def applies(entry: dict, extra: str = '') -> bool:
    marker = entry.get('environmentMarker', '')
    return not marker or Marker(marker).evaluate({**MARKER_ENV, 'extra': extra})


def pick_entries(entries: list[dict]) -> list[dict]:
    chosen = [e for e in entries if applies(e)]
    if chosen:
        return chosen
    for e in entries:
        for extra in EXTRA_RE.findall(e.get('environmentMarker', '')):
            if applies(e, extra):
                return [e]
    return []


def parse_lock_file(app_name: str, app_version: str) -> tuple[dict, set, list]:
    lock_path = LOCKS_DIR / f"{app_name}.txt"
    packages = {}
    via_by_package = {}
    current_package_id = None

    for raw_line in lock_path.read_text().splitlines():
        line = raw_line.strip()
        package_match = LOCKED_PACKAGE_RE.match(line)
        if package_match:
            name, version = package_match.groups()
            current_package_id = package_id(name, version)
            packages[current_package_id] = (normalize_name(name), version)
            via_by_package[current_package_id] = []
            continue

        if current_package_id is None:
            continue

        if line.startswith('# via ') or line.startswith('#   '):
            prefix = '# via ' if line.startswith('# via ') else '#   '
            via_by_package[current_package_id].append(line.removeprefix(prefix).strip())

    root_id = package_id(app_name, app_version)
    if root_id not in packages:
        packages[root_id] = (normalize_name(app_name), app_version)

    package_ids_by_name = {
        name: pkg_id
        for pkg_id, (name, _version) in packages.items()
    }

    depends_on = set()
    errors = []
    for target_id, via_entries in via_by_package.items():
        for via_entry in via_entries:
            if via_entry.startswith('-r '):
                continue

            source_name = normalize_name(via_entry)
            source_id = package_ids_by_name.get(source_name)
            if source_id is None:
                errors.append((target_id, f"Could not resolve dependency source from lock file: {via_entry}"))
                continue

            source_name, source_version = packages[source_id]
            target_name, _ = packages[target_id]
            entries = requirement_entries(source_name, source_version, target_name)
            chosen = pick_entries(entries)
            requirement = None

            if not entries:
                errors.append((f"{source_id} -> {target_id}", "no requirement found in deps.dev or pip reports"))
            elif not chosen:
                errors.append((f"{source_id} -> {target_id}", "no line applies to macOS / Python 3.10"))
            else:
                requirement = ','.join(e['versionSpecifier'] for e in chosen if e['versionSpecifier'])

            depends_on.add((source_id, target_id, requirement))

    return packages, depends_on, errors

def get_requirements(name: str, version: str, system: str = "PYPI") -> list[dict]:
    url = (f"https://api.deps.dev/v3/systems/{system}/packages/"
           f"{quote(name, safe='')}/versions/{quote(version, safe='')}:requirements")
    r = requests.get(url, timeout=30)
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return r.json().get('pypi', {}).get('dependencies', [])

def requirement_entries(source_name: str, source_version: str, target_name: str) -> list[dict]:
    entries = get_requirements(source_name, source_version) or get_report_requirements(source_name, source_version)
    return [e for e in entries if normalize_name(e['projectName']) == target_name]

def get_report_requirements(name: str, version: str) -> list[dict]:
    path = Path(f"pip_reports/{package_id(name, version)}.json")
    if not path.exists():
        return []
    report = json.loads(path.read_text())
    lines = report['install'][0]['metadata'].get('requires_dist') or []
    entries = []
    for line in lines:
        req = Requirement(line)
        entries.append({'projectName': req.name,
                        'extras': ','.join(sorted(req.extras)),
                        'versionSpecifier': str(req.specifier),
                        'environmentMarker': str(req.marker) if req.marker else ''})
    return entries
