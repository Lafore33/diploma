import json
from generate_locks import APPS
from extract_dependencies import parse_lock_file
from extract_vulnerabilities import get_advisories, build_canonical_map, get_fixed_versions, get_osv
from collections import defaultdict

adv_cache = {}

def process_package(package: tuple[str, str]) -> tuple:

    pck, version = package
    packages, depends_on, errors = parse_lock_file(pck, version)

    affected_by = set()
    for pkg_id, (n, v) in ((p, packages[p]) for p in packages):
        if (n, v) not in adv_cache:
            adv_cache[(n, v)] = get_advisories(n, v)
        for adv in adv_cache[(n, v)]:
            affected_by.add((pkg_id, adv["advisoryKey"]["id"]))

    return f"{pck}@{version}", packages, depends_on, affected_by, errors


def main():

    all_pkgs, all_links, all_errors, apps = {}, set(), [], set()
    edge_apps = defaultdict(set)
    for name, ver in APPS:
        root, pk, ed, ln, er = process_package((name, ver))
        apps.add(root)
        all_pkgs.update(pk)
        for edge in ed:
            edge_apps[edge].add(root)
        all_links |= ln
        all_errors += er

    # --- final deduplication (once, over all advisories of all applications)
    advisories = {a['advisoryKey']['id']: a for advs in adv_cache.values() for a in advs}
    canonical, members = build_canonical_map(advisories)

    # --- OSV enrichment: one OSV record per distinct advisory
    osv_records, vulnerabilities = {}, {}
    for canon_id, ids in members.items():
        lookup_order = [canon_id] + sorted(ids - {canon_id})
        osv = next((o for o in map(get_osv, lookup_order) if o), None)
        if osv and osv.get('withdrawn'):
            continue  # withdrawn advisories are dropped, together with their links
        osv_records[canon_id] = osv
        adv = next(advisories[i] for i in lookup_order if i in advisories)
        vulnerabilities[canon_id] = {
            'id': canon_id,
            'aliases': sorted(ids - {canon_id}),
            'title': adv.get('title'),
            'details': (osv or {}).get('details'),
            'severity': ((osv or {}).get('database_specific') or {}).get('severity'),
            'url': adv.get('url'),
            'in_scope': False,
        }

    # --- AFFECTED_BY links with the package-specific fixed versions
    affected_by = {}
    for pkg_id, adv_id in all_links:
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

    with open('graph.json', 'w') as f:
        json.dump(graph, f, indent=2)

    print('packages', len(graph['packages']), '| edges', len(graph['depends_on']),
          '| vulnerabilities', len(vulnerabilities), '| links', len(affected_by),
          '| errors', len(all_errors))

if __name__ == '__main__':
    main()