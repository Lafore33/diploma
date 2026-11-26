import json
import statistics
from collections import Counter, defaultdict

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from dataset.config import DATASET_DIR, GRAPH_PATH, GROUND_TRUTH_PATH, CORPUS_PATH, QUESTIONS_DIR
from dataset.questions.generate_questions import BUCKETS, bucket, excluded
from dataset.questions.graph_paths import bfs_paths, own_children

OUT_DIR = DATASET_DIR / 'stats'
QUESTIONS_PATH = QUESTIONS_DIR / 'questions.jsonl'
PRERELEASE = ('a', 'b', 'rc', 'dev')

INK, MUTED, BAR = '#1f1f1f', '#6b6b6b', '#2f5d8a'
plt.rcParams.update({
    'font.family': 'serif',
    'font.serif': ['Times New Roman', 'Tinos', 'Liberation Serif', 'DejaVu Serif'],
    'font.size': 10,
    'axes.edgecolor': MUTED, 'axes.labelcolor': INK, 'xtick.color': MUTED, 'ytick.color': MUTED,
    'axes.spines.top': False, 'axes.spines.right': False,
    'svg.fonttype': 'path',
})


def installations(graph: dict) -> dict[str, dict[str, int]]:
    """For every application: each package version in its installation -> shortest dependency depth.
    Only relationships that belong to the application's own installation (resolved_in) are followed."""
    children = own_children(graph)
    return {app: {pkg: len(path) - 1 for pkg, path in bfs_paths(app, lambda n: children[(app, n)]).items()}
            for app in (p['id'] for p in graph['packages'] if p['is_application'])}


def is_prerelease(version: str) -> bool:
    return any(tag in version for tag in PRERELEASE)


def main():
    graph = json.loads(GRAPH_PATH.read_text())
    pairs = [json.loads(line) for line in GROUND_TRUTH_PATH.open()]
    corpus = [json.loads(line) for line in CORPUS_PATH.open()]
    questions = [json.loads(line) for line in QUESTIONS_PATH.open()] if QUESTIONS_PATH.exists() else []

    apps = sorted(p['id'] for p in graph['packages'] if p['is_application'])
    vulns = {v['id']: v for v in graph['vulnerabilities']}
    links_of = defaultdict(list)
    for link in graph['affected_by']:
        links_of[link['package']].append(link)
    inst = installations(graph)

    # --- 1. overview
    overview = {
        'package_versions': len(graph['packages']),
        'applications': len(apps),
        'depends_on': len(graph['depends_on']),
        'vulnerabilities': len(vulns),
        'affected_by': len(graph['affected_by']),
        'vulnerable_package_versions': len(links_of),
        'identifiers_before_deduplication': sum(1 + len(v['aliases']) for v in vulns.values()),
        'application_vulnerability_pairs': len(pairs),
    }

    # --- 2. per application
    per_app = []
    pairs_of = defaultdict(list)
    for p in pairs:
        pairs_of[p['app']].append(p)
    for app in apps:
        depth = inst[app]
        vulnerable = [pkg for pkg in depth if pkg in links_of]
        per_app.append({
            'application': app,
            'packages': len(depth) - 1,                      # without the application itself
            'max_depth': max(depth.values()),
            'vulnerable_packages': len(vulnerable),
            'vulnerabilities': len(pairs_of[app]),
        })

    # --- 3. dependency depth of the application-vulnerability pairs
    by_bucket = Counter(bucket(p['shortest_depth']) for p in pairs)
    apps_by_bucket = {b: len({p['app'] for p in pairs if bucket(p['shortest_depth']) == b}) for b in BUCKETS}
    depth_distribution = {b: {'pairs': by_bucket[b], 'applications': apps_by_bucket[b]} for b in BUCKETS}
    max_pair_depth = max(p['shortest_depth'] for p in pairs)

    # --- 4. relationships that belong to only some installations
    apps_containing = defaultdict(set)
    for app, depth in inst.items():
        for pkg in depth:
            apps_containing[pkg].add(app)
    specific = sum(1 for e in graph['depends_on'] if set(e['resolved_in']) != apps_containing[e['source']])

    # --- 5. vulnerable package versions shared by several applications
    shared = {pkg: {app: inst[app][pkg] for app in apps if pkg in inst[app]} for pkg in links_of}
    shared = {pkg: d for pkg, d in shared.items() if len(d) >= 2}
    shared_different_depths = sum(1 for d in shared.values() if len(set(d.values())) > 1)

    # --- 6. severities and fixes
    severities = Counter(v['severity'] or 'none' for v in vulns.values())
    no_fix = sum(1 for link in graph['affected_by'] if not link['fixed_in'])
    prerelease_fix = sum(1 for link in graph['affected_by'] if any(map(is_prerelease, link['fixed_in'])))

    # --- 7. document lengths (words)
    lengths = {}
    for kind in ['package', 'application', 'vulnerability']:
        words = [len(d['text'].split()) for d in corpus if d['type'] == kind]
        lengths[kind] = {'documents': len(words), 'median_words': statistics.median(words),
                         'mean_words': round(statistics.mean(words), 1), 'max_words': max(words)}

    # --- 8. advisories set aside for questions
    set_aside = []
    for vid, v in sorted(vulns.items()):
        if excluded(vid):
            packages = sorted({link['package'] for link in graph['affected_by'] if link['vulnerability'] == vid})
            set_aside.append({'id': vid, 'title': v['title'], 'packages': packages})

    # --- 9. questions by template and dependency depth
    question_table = defaultdict(Counter)
    for q in questions:
        template = q['id'].split('-')[0]
        key = bucket(q['depth']) if q.get('depth') is not None else 'n/a'
        question_table[template][key] += 1

    result = {
        'overview': overview,
        'per_application': per_app,
        'depth_distribution': depth_distribution,
        'max_pair_depth': max_pair_depth,
        'installation_specific_relationships': specific,
        'shared_vulnerable_packages': len(shared),
        'shared_at_different_depths': shared_different_depths,
        'severities': dict(severities.most_common()),
        'links_without_fix': no_fix,
        'links_with_prerelease_fix': prerelease_fix,
        'document_lengths': lengths,
        'set_aside_advisories': set_aside,
        'questions': {t: dict(c) for t, c in sorted(question_table.items())},
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / 'statistics.json').write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items() if k not in ('per_application', 'set_aside_advisories')}, indent=2))
    print('\nper application:')
    for row in per_app:
        print(f"  {row['application']:28} packages {row['packages']:4}  max depth {row['max_depth']}  "
              f"vulnerable packages {row['vulnerable_packages']:3}  vulnerabilities {row['vulnerabilities']:3}")
    print(f"\nset aside for questions: {len(set_aside)} advisories")
    for row in set_aside:
        print(f"  {row['id']:24} {', '.join(row['packages'])}")

    plot_depth(depth_distribution)
    plot_applications(per_app)
    print(f"\nwrote statistics.json and charts to {OUT_DIR.relative_to(DATASET_DIR)}/")


def plot_depth(dist: dict) -> None:
    """Application-vulnerability pairs by the dependency depth of their nearest vulnerable package."""
    fig, ax = plt.subplots(figsize=(5.6, 2.8))
    values = [dist[b]['pairs'] for b in BUCKETS]
    bars = ax.bar(BUCKETS, values, width=0.6, color=BAR)
    ax.bar_label(bars, padding=2, color=INK)
    ax.set_xlabel('Dependency depth')
    ax.set_ylabel('Application–vulnerability pairs')
    ax.set_ylim(0, max(values) * 1.15)
    ax.yaxis.grid(True, color='#e6e6e6', linewidth=0.6)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(OUT_DIR / 'pairs_by_depth.svg')
    plt.close(fig)


def plot_applications(per_app: list[dict]) -> None:
    """Size of each application's installation, sorted."""
    rows = sorted(per_app, key=lambda r: r['packages'])
    fig, ax = plt.subplots(figsize=(5.6, 4.6))
    bars = ax.barh([r['application'].split('@')[0] for r in rows], [r['packages'] for r in rows],
                   height=0.65, color=BAR)
    ax.bar_label(bars, padding=2, color=INK, fontsize=9)
    ax.set_xlabel('Package versions in the installation')
    ax.set_xlim(0, max(r['packages'] for r in rows) * 1.12)
    ax.xaxis.grid(True, color='#e6e6e6', linewidth=0.6)
    ax.set_axisbelow(True)
    ax.tick_params(axis='y', length=0)
    fig.tight_layout()
    fig.savefig(OUT_DIR / 'installation_sizes.svg')
    plt.close(fig)


if __name__ == '__main__':
    main()