import re
import requests
from pathlib import Path
from urllib.parse import quote

LOCKS_DIR = Path(__file__).resolve().parent.parent / 'locks'
LOCKED_PACKAGE_RE = re.compile(r'^([A-Za-z0-9_.-]+)==([^\s;#]+)')

def normalize_name(name: str) -> str:
    return name.lower().replace('_', '-')


def package_id(name: str, version: str) -> str:
    return f"{normalize_name(name)}@{version}"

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

            depends_on.add((source_id, target_id, ''))

    return packages, depends_on, errors

def get_requirements(name: str, version: str, system: str = "PYPI") -> list:
    url = (f"https://api.deps.dev/v3/systems/{system}/packages/"
           f"{quote(name, safe='')}/versions/{quote(version, safe='')}:requirements")
    r = requests.get(url, timeout=30)
    r.raise_for_status()
    return r.json()