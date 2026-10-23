import re
import json
import requests
from functools import cache
from urllib.parse import quote
from packaging.markers import Marker
from packaging.requirements import Requirement
from dataset.config import LOCKS_DIR, PIP_REPORTS_DIR, PYTHON_VERSION, MARKER_ENV

LOCKED_PACKAGE_RE = re.compile(r'^([A-Za-z0-9_.-]+)==([^\s;#]+)')
EXTRA_RE = re.compile(r'''extra\s*==\s*['"]([^'"]+)['"]''')
DEPS_DEV = 'https://api.deps.dev/v3'

def depsdev_version_url(name: str, version: str, system: str = 'PYPI') -> str:
    return (f"{DEPS_DEV}/systems/{system}/packages/"
            f"{quote(name, safe='')}/versions/{quote(version, safe='')}")

def normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()

def package_id(name: str, version: str) -> str:
    return f"{normalize_name(name)}@{version}"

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

        if line.startswith('#'):
            body = line.lstrip('#').strip().removeprefix('via').strip()
            if body and not body.startswith('-'):
                via_by_package[current_package_id].append(body)

    root_id = package_id(app_name, app_version)
    packages.setdefault(root_id, (normalize_name(app_name), app_version))

    package_ids_by_name = {
        name: pkg_id
        for pkg_id, (name, _version) in packages.items()
    }

    depends_on = set()
    errors = []
    for target_id, via_entries in via_by_package.items():
        for via_entry in via_entries:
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
                errors.append((f"{source_id} -> {target_id}", f"no line applies to macOS / Python {PYTHON_VERSION}"))
            else:
                specs = dict.fromkeys(e['versionSpecifier'] for e in chosen if e['versionSpecifier'])
                requirement = ','.join(specs) or '*'
            depends_on.add((source_id, target_id, requirement))

    return packages, depends_on, errors

@cache
def get_requirements(name: str, version: str, system: str = "PYPI") -> tuple[dict, ...]:
    r = requests.get(depsdev_version_url(name, version, system) + ':requirements', timeout=30)
    if r.status_code == 404:
        return ()
    r.raise_for_status()
    return tuple(r.json().get('pypi', {}).get('dependencies', []))

def requirement_entries(source_name: str, source_version: str, target_name: str) -> list[dict]:
    entries = get_requirements(source_name, source_version) or get_report_requirements(source_name, source_version)
    return [e for e in entries if normalize_name(e['projectName']) == target_name]

@cache
def get_report_requirements(name: str, version: str) -> tuple[dict, ...]:
    path = PIP_REPORTS_DIR / f"{package_id(name, version)}.json"
    if not path.exists():
        return ()
    report = json.loads(path.read_text())
    lines = report['install'][0]['metadata'].get('requires_dist') or []
    entries = []
    for line in lines:
        req = Requirement(line)
        entries.append({'projectName': req.name,
                        'extras': ','.join(sorted(req.extras)),
                        'versionSpecifier': str(req.specifier),
                        'environmentMarker': str(req.marker) if req.marker else ''})
    return tuple(entries)
