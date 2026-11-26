import json
from collections import defaultdict
from dataset.config import APPS, GRAPH_PATH
from dataset.collect.extract_dependencies import parse_lock_file
from dataset.collect.extract_vulnerabilities import get_advisories, build_canonical_map, get_fixed_versions, get_osv

SEVERITY_MAP = {'MEDIUM': 'MODERATE'}

def process_package(name: str, version: str) -> tuple:
    packages, depends_on, errors = parse_lock_file(name, version)

    affected_by, advisories = set(), {}
    for pkg_id, (n, v) in packages.items():
        for adv in get_advisories(n, v):
            adv_id = adv['advisoryKey']['id']
            advisories[adv_id] = adv
            affected_by.add((pkg_id, adv_id))

    return f"{name}@{version}", packages, depends_on, affected_by, advisories, errors


def main():

    all_pkgs, all_links, all_errors, apps, advisories = {}, set(), [], set(), {}
    edge_apps = defaultdict(set)
    for name, ver in APPS:
        root, packages, edges, links, advs, errors = process_package(name, ver)
        apps.add(root)
        all_pkgs.update(packages)
        advisories.update(advs)
        for edge in edges:
            edge_apps[edge].add(root)
        all_links |= links
        all_errors += errors
    # --- final deduplication (once, over all advisories of all applications)
    canonical, members = build_canonical_map(advisories)
    print('advisories', len(advisories), '| groups after deduplication', len(members))

    # --- OSV enrichment: one OSV record per distinct advisory
    osv_records, vulnerabilities = {}, {}
    for canon_id, ids in members.items():
        lookup_order = [canon_id] + sorted(ids - {canon_id})
        osv = next((o for o in map(get_osv, lookup_order) if o), None) or {}
        if osv.get('withdrawn'):
            continue
        osv_records[canon_id] = osv
        adv = next(advisories[i] for i in lookup_order if i in advisories)
        severity = (osv.get('database_specific') or {}).get('severity')
        if severity:
            severity = SEVERITY_MAP.get(severity.upper(), severity.upper())

        vulnerabilities[canon_id] = {
            'id': canon_id,
            'aliases': sorted(ids - {canon_id}),
            'title': adv.get('title'),
            'details': osv.get('details'),
            'severity': severity,
            'url': adv.get('url'),
        }

    # --- AFFECTED_BY links with the package-specific fixed versions
    affected_by = {}
    for pkg_id, adv_id in sorted(all_links):
        canon_id = canonical[adv_id]
        if canon_id not in vulnerabilities:
            continue
        affected_by[(pkg_id, canon_id)] = {
            'package': pkg_id,
            'vulnerability': canon_id,
            'fixed_in': get_fixed_versions(osv_records[canon_id], all_pkgs[pkg_id][0]),
        }

    graph = {
        'packages': [{'id': p, 'name': n, 'version': v, 'is_application': p in apps}
                     for p, (n, v) in sorted(all_pkgs.items())],
        'depends_on': [{'source': s, 'target': t, 'requirement': r, 'resolved_in': sorted(a)}
                       for (s, t, r), a in sorted(edge_apps.items())],
        'vulnerabilities': list(vulnerabilities.values()),
        'affected_by': list(affected_by.values()),
        'errors': all_errors,
    }

    GRAPH_PATH.write_text(json.dumps(graph, indent=2))

    print('packages', len(graph['packages']), '| edges', len(graph['depends_on']),
          '| vulnerabilities', len(vulnerabilities), '| links', len(affected_by),
          '| errors', len(all_errors))

if __name__ == '__main__':
    main()