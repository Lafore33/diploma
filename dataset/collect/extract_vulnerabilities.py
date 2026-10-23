import requests
from functools import cache
from urllib.parse import quote
from packaging.version import Version, InvalidVersion
from dataset.collect.extract_dependencies import normalize_name, depsdev_version_url, DEPS_DEV

CANONICAL_NAME = 'GHSA'

@cache
def get_advisories(name: str, version: str, system: str = "PYPI") -> tuple[dict, ...]:
    r = requests.get(depsdev_version_url(name, version, system), timeout=30)
    r.raise_for_status()
    return tuple(get_advisory(a["id"]) for a in r.json().get("advisoryKeys", []))

@cache
def get_advisory(advisory_id: str) -> dict:
    r = requests.get(f"{DEPS_DEV}/advisories/{quote(advisory_id, safe='')}", timeout=30)
    if r.status_code == 404:
        print(f"deps.dev has no record for {advisory_id}, falling back to OSV")
        osv = get_osv(advisory_id)
        if osv is None:
            print(f"  OSV has no record for {advisory_id} either, keeping a bare stub")
            osv = {}
        return {
            'advisoryKey': {'id': advisory_id},
            'aliases': osv.get('aliases', []),
            'title': osv.get('summary'),
            'url': f"https://osv.dev/vulnerability/{advisory_id}",
        }
    r.raise_for_status()
    return r.json()

@cache
def get_osv(vuln_id: str):
    r = requests.get(f"https://api.osv.dev/v1/vulns/{quote(vuln_id, safe='')}", timeout=30)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()

def build_canonical_map(advisories: dict) -> tuple:
    """advisories: raw id -> advisory json.
    Groups all ids that are aliases of each other (union-find) and picks one canonical id per group.
    Returns (id -> canonical id, canonical id -> set of all ids in the group)."""
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for adv_id, adv in advisories.items():
        find(adv_id)
        for alias in adv.get('aliases', []):
            parent[find(alias)] = find(adv_id)

    groups = {}
    for x in list(parent):
        groups.setdefault(find(x), set()).add(x)

    canonical, members = {}, {}
    for ids in groups.values():
        best = next((i for i in sorted(ids) if i.startswith(CANONICAL_NAME)), min(ids))
        members[best] = ids
        for i in ids:
            canonical[i] = best
    return canonical, members


def get_fixed_versions(osv: dict | None, package_name: str) -> list[str]:
    """Versions of this PyPI package that OSV lists as fixing the vulnerability."""
    fixed = set()
    for affected in (osv or {}).get('affected', []):
        pkg = affected.get('package', {})
        if pkg.get('ecosystem') != 'PyPI' or normalize_name(pkg.get('name', '')) != package_name:
            continue
        for rng in affected.get('ranges', []):
            if rng.get('type') != 'ECOSYSTEM':
                continue
            fixed.update(e['fixed'] for e in rng.get('events', []) if 'fixed' in e)
    return sorted(fixed, key=_version_key)


def _version_key(v: str):
    """Sort by real version order (2.9 before 2.10); anything unparsable goes last."""
    try:
        return 0, Version(v)
    except InvalidVersion:
        return 1, v