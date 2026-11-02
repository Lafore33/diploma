import json
from collections import defaultdict
from dataset.config import GRAPH_PATH, CORPUS_PATH, DATASET_DIR

graph = json.loads(GRAPH_PATH.read_text())
packages = {p['id']: p for p in graph['packages']}

def label(pid):
    name, version = pid.rsplit('@', 1)
    return f"{name} {version}"

def fixes(fixed_in):
    return ', '.join(fixed_in) if fixed_in else 'no fixed version listed'

def mention(pid):
    return label(pid) + (' (application)' if packages[pid]['is_application'] else '')

if __name__ == "__main__":
    dependencies, parents = defaultdict(list), defaultdict(list)
    advisories_of, affected = defaultdict(list), defaultdict(list)
    apps_containing = defaultdict(set)
    for e in graph['depends_on']:
        dependencies[e['source']].append(e)
        parents[e['target']].append(e['source'])
        apps_containing[e['source']].update(e['resolved_in'])
        apps_containing[e['target']].update(e['resolved_in'])
    for p in graph['packages']:
        if p['is_application']:
            apps_containing[p['id']].add(p['id'])
    for link in graph['affected_by']:
        advisories_of[link['package']].append(link)
        affected[link['vulnerability']].append(link)

    documents = []

    for p in sorted(graph['packages'], key=lambda p: p['id']):
        pid = p['id']
        kind = 'application' if p['is_application'] else 'package'
        lines = [f"{label(pid)} is a Python {kind}."]

        deps = []
        for e in sorted(dependencies[pid], key=lambda e: e['target']):
            requirement = 'any version' if e['requirement'] == '*' else e['requirement']
            only_in = set(e['resolved_in']) != apps_containing[pid]
            note = f", only in {', '.join(label(a) for a in sorted(e['resolved_in']))}" if only_in else ''
            deps.append(f"{mention(e['target'])} (requires {requirement}{note})")
        lines.append('It directly depends on: ' + '; '.join(deps) + '.' if deps else 'It has no runtime dependencies.')

        if parents[pid]:
            lines.append('It is a direct dependency of: ' + ', '.join(mention(x) for x in sorted(parents[pid])) + '.')

        links = sorted(advisories_of[pid], key=lambda l: l['vulnerability'])
        if links:
            lines.append(f"{label(pid)} is directly affected by: "
                         + '; '.join(f"{l['vulnerability']} (fixed in: {fixes(l['fixed_in'])})" for l in links) + '.')

        documents.append({'id': pid, 'type': kind, 'text': '\n'.join(lines)})

    for v in sorted(graph['vulnerabilities'], key=lambda v: v['id']):
        lines = [f"Advisory {v['id']}."]
        if v.get('aliases'):
            lines.append('Also known as: ' + ', '.join(v['aliases']) + '.')
        if v.get('title'):
            lines.append(v['title'].strip())
        if v.get('severity'):
            lines.append(f"Severity: {v['severity']}.")
        if v.get('url'):
            lines.append(f"Reference: {v['url']}")
        links = sorted(affected[v['id']], key=lambda l: l['package'])
        if links:
            lines.append('Affected packages: '
                         + '; '.join(f"{label(l['package'])} (fixed in: {fixes(l['fixed_in'])})" for l in links) + '.')
        if v.get('details'):
            lines.append(' '.join(v['details'].split()))
        documents.append({'id': v['id'], 'type': 'vulnerability', 'text': '\n'.join(lines)})

    with CORPUS_PATH.open('w') as f:
        f.writelines(json.dumps(d, ensure_ascii=False) + '\n' for d in documents)

    print(f"wrote {len(documents)} documents to {CORPUS_PATH.relative_to(DATASET_DIR)}")