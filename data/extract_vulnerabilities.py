import requests
from urllib.parse import quote

CANONICAL_NAME = 'GHSA'

def get_advisories(name: str, version: str, system: str = "PYPI") -> list:
    url = (f"https://api.deps.dev/v3/systems/{system}/packages/"
           f"{quote(name, safe='')}/versions/{quote(version, safe='')}")
    r = requests.get(url, timeout=30)
    r.raise_for_status()  # added: otherwise a failed request looks like "no vulnerabilities"
    advisory_ids = [a["id"] for a in r.json().get("advisoryKeys", [])]
    advisories = [get_advisory(a_id) for a_id in advisory_ids]
    return advisories


def get_advisory(advisory_id: str) -> dict:
    r = requests.get(f"https://api.deps.dev/v3/advisories/{advisory_id}")
    if r.status_code == 404:
        # deps.dev lists this id on the package version but has no record for it.
        # Build the same shape from OSV so the advisory is not lost.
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


def get_fixed_versions(osv: dict, package_name: str) -> list:
    """Fixed versions that OSV lists for this package. Empty list = no known fix."""
    norm = lambda s: s.lower().replace('_', '-')
    fixed = set()
    for affected in (osv or {}).get('affected', []):
        if norm(affected.get('package', {}).get('name', '')) != norm(package_name):
            continue
        for rng in affected.get('ranges', []):
            for event in rng.get('events', []):
                if 'fixed' in event:
                    fixed.add(event['fixed'])
    return sorted(fixed)