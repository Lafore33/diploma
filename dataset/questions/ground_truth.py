"""
ground_truth.py: read GRAPH_PATH and write GROUND_TRUTH_PATH, one line per
(application, vulnerability) pair where the application really contains an affected package.

"Really contains" means reachable through the application's own edges: an edge counts for an
application only if the application is in the edge's resolved_in.

Each line: app, vulnerability, the affected package versions it contains,
the shortest depth (hops from the application), one shortest dependency path,
and per affected package the remediation:
    installed      the version the application has
    fixed_in       the fixed versions the advisory lists
    target         the smallest fixed version above the installed one (pre-releases count as versions)
    status         "upgrade"  every parent's range in this application allows the target
                   "blocked"  at least one parent's range excludes it (see blocked_by)
                   "no_fix"   no fixed version above the installed one is listed
    blocked_by     the parents whose range excludes the target, with that range
"""
import json
from collections import defaultdict

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from dataset.config import GRAPH_PATH, GROUND_TRUTH_PATH
from dataset.questions.graph_paths import bfs_paths, own_children

def version(text: str):
    try:
        return Version(text)
    except InvalidVersion:
        return None


def remediation(app: str, package: str, fixed_in: list[str]) -> dict:
    installed = packages[package]['version']
    fixes = sorted(v for v in map(version, fixed_in) if v and version(installed) and v > version(installed))
    result = {'package': package, 'installed': installed, 'fixed_in': fixed_in}
    if not fixes:
        return {**result, 'target': None, 'status': 'no_fix', 'blocked_by': []}
    target = fixes[0]
    blocked_by = [{'parent': parent, 'requires': requirement}
                  for parent, requirement in sorted(parents[(app, package)])
                  if not SpecifierSet('' if requirement == '*' else requirement).contains(target, prereleases=True)]
    return {**result, 'target': str(target), 'status': 'blocked' if blocked_by else 'upgrade',
            'blocked_by': blocked_by}

if __name__ == '__main__':
    graph = json.loads(GRAPH_PATH.read_text())
    packages = {p['id']: p for p in graph['packages']}
    apps = sorted(p['id'] for p in graph['packages'] if p['is_application'])

    children = own_children(graph)  # (application, package) -> its children in that application

    parents = defaultdict(list)  # (application, package) -> [(parent, required range)]
    for e in graph['depends_on']:
        for app in e['resolved_in']:
            parents[(app, e['target'])].append((e['source'], e['requirement']))

    links = defaultdict(list)  # vulnerability -> [(affected package version, fixed_in)]
    for link in graph['affected_by']:
        links[link['vulnerability']].append((link['package'], link['fixed_in']))

    pairs = []
    for app in apps:
        paths = bfs_paths(app, lambda node: children[(app, node)])
        for vulnerability in sorted(links):
            hits = sorted((p, fixed) for p, fixed in links[vulnerability] if p in paths)
            if hits:
                nearest = min((p for p, _ in hits), key=lambda p: len(paths[p]))
                pairs.append({'app': app, 'vulnerability': vulnerability, 'packages': [p for p, _ in hits],
                              'shortest_depth': len(paths[nearest]) - 1, 'shortest_path': paths[nearest],
                          'remediation': [remediation(app, p, fixed) for p, fixed in hits]})

    with GROUND_TRUTH_PATH.open('w') as f:
        for pair in pairs:
            f.write(json.dumps(pair) + '\n')

    print(f"wrote {len(pairs)} (application, vulnerability) pairs to {GROUND_TRUTH_PATH.name}")