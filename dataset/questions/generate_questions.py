import json
import random
import re
from collections import Counter, defaultdict

from dataset.config import DATASET_DIR, GRAPH_PATH, GROUND_TRUTH_PATH, QUESTIONS_DIR
from dataset.questions.graph_paths import bfs_paths, own_children

OUTPUT_PATH = QUESTIONS_DIR / 'questions.jsonl'
REVIEW_PATH = QUESTIONS_DIR / 'to_review.jsonl'
ANNOTATIONS_PATH = QUESTIONS_DIR / 'annotations.json'
SEED = 20231215
TEMPLATES = ['S1', 'S2', 'T1', 'M1']

TARGETS = {'S1_yes': 10, 'S1_no': 25, 'S2': 7, 'T1': 30, 'M1': 8, 'M1_total': 40}
CAP_APP, CAP_PACKAGE = 3, 2
DEV_SHARE = 0.15
BUCKETS = ['0', '1', '2', '3', '4+']

EXCLUDE = {'GHSA-47fr-3ffg-hgmw', 'CVE-2025-45768', 'GHSA-45gq-v5wm-82wg', 'CVE-2024-52338', 'GHSA-j69x-v4wc-3fpf'}
EXCLUDE_PREFIX = 'OSV-2021-'
ID_PREFIXES = ('PYSEC-', 'GHSA-', 'CVE-', 'BIT-', 'OSV-')

PHRASINGS = {
    'S1': ['Is {app} affected by {advisory}?',
           'Does {app} contain a package affected by {advisory}, through any dependency chain?'],
    'S2': ['Which applications are affected by {advisory}?',
           'Which of the applications contain a package affected by {advisory}, through any dependency chain?'],
    'T1': ['What workaround does advisory {advisory} suggest?',
           'According to advisory {advisory}, how can the problem be mitigated without upgrading?'],
    'M1': ['{app} contains a package with the vulnerability "{description}". What should it upgrade, '
           'and what can it do until then?',
           'Which package should {app} upgrade, and to which version, to fix the vulnerability "{description}", '
           'and what is the workaround until it can?'],
}

HEADING = re.compile(r'#{1,6}\s+\S')
WORKAROUND_HEADING = re.compile(r'#{1,6}\s*workarounds?\s*:?\s*$', re.I)
NO_WORKAROUND = re.compile(r'\bno\b[^.;]{0,30}\bworkarounds?\b|not aware of any workarounds?', re.I)
EMPTY_ANSWER = re.compile(r'^(none|n/?a|no|nothing|not applicable|unknown)\.?$', re.I)
VERSION_ONLY = re.compile(r'^(downgrade|upgrade|use (any|a|another) version)\b', re.I)
PATCH_LINK = re.compile(r'\b(Patch|Fix|Commit|PR|Pull request)\s*:?\s*https?://\S+', re.I)
TEMPLATE_PROMPT = re.compile(r'_[^_]*\?_')
HORIZONTAL_RULE = re.compile(r'-{3,}|\*{3,}')


def excluded(advisory: str) -> bool:
    return advisory in EXCLUDE or advisory.startswith(EXCLUDE_PREFIX)


def bucket(depth: int) -> str:
    return '4+' if depth >= 4 else str(depth)


def readable(package_id: str) -> str:
    return package_id.replace('@', ' ')


def chain(path: list[str]) -> str:
    return ' → '.join(map(readable, path))


def unique(ids: list[str]) -> list[str]:
    return list(dict.fromkeys(ids))


def capped_sample(candidates: list[dict], n: int, rng: random.Random, chosen: list[dict] = ()) -> list[dict]:
    per_app = Counter(c.get('app') for c in chosen)
    per_package = Counter(c['package_name'] for c in chosen)
    pool = candidates[:]
    rng.shuffle(pool)
    taken = []
    for c in pool:
        if len(taken) >= n:
            break
        app = c.get('app')
        if c in chosen or (app is not None and per_app[app] >= CAP_APP) or per_package[c['package_name']] >= CAP_PACKAGE:
            continue
        taken.append(c)
        per_app[app] += 1
        per_package[c['package_name']] += 1
    return taken


def to_questions(template: str, items: list[dict], rng: random.Random) -> list[dict]:
    items = items[:]
    rng.shuffle(items)
    n_dev = round(len(items) * DEV_SHARE)
    questions = []
    for i, item in enumerate(items):
        values = {'advisory': item['advisory'], 'description': item.get('description')}
        if 'app' in item:
            values['app'] = readable(item['app'])
        questions.append({'id': f"{template}-{i + 1:03d}", 'split': 'dev' if i < n_dev else 'test',
                          'user_input': rng.choice(PHRASINGS[template]).format(**values),
                          **{k: v for k, v in item.items() if k != 'package_name'}})
    return questions


def package_name(pair: dict, packages: dict) -> str:
    return packages[pair['packages'][0]]['name']


def s1_yes(pairs: list[dict], packages: dict, rng: random.Random) -> list[dict]:
    by_bucket = defaultdict(list)
    for p in pairs:
        if not excluded(p['vulnerability']):
            by_bucket[bucket(p['shortest_depth'])].append({**p, 'package_name': package_name(p, packages)})
    items = []
    for b in BUCKETS:
        for p in capped_sample(by_bucket[b], TARGETS['S1_yes'], rng):
            advisory, path = p['vulnerability'], p['shortest_path']
            affected = ', '.join(map(readable, p['packages']))
            items.append({'reference': f"Yes. {readable(p['app'])} contains {affected}, which {advisory} affects. "
                                       f"Dependency chain: {chain(path)}.",
                          'reference_context_ids': [advisory] + path,
                          'label': {'affected': True},
                          'app': p['app'], 'advisory': advisory,
                          'depth': p['shortest_depth'], 'negative_kind': None})
    return items


def s1_negative(app, advisory, package, packages, own_paths, merged, versions_here, edge_apps) -> dict | None:
    name, version = packages[package]['name'], packages[package]['version']

    def negative(reference, context_ids, kind):
        return {'package_name': name, 'reference': reference, 'reference_context_ids': context_ids,
                'label': {'affected': False}, 'app': app, 'advisory': advisory,
                'depth': None, 'negative_kind': kind}
    if package in merged:
        path = merged[package]
        cut = next(i for i, edge in enumerate(zip(path, path[1:])) if app not in edge_apps[edge])
        parent, child = path[cut], path[cut + 1]
        only_in = ', '.join(map(readable, sorted(edge_apps[(parent, child)])))
        return negative(f"No. {readable(package)} is not part of {readable(app)}'s installation: "
                        f"{readable(parent)} depends on {readable(child)} only in {only_in}.",
                        [advisory] + path[:cut + 1], 'sibling')
    if name in versions_here:
        present = min(versions_here[name], key=lambda p: len(own_paths[p]))
        has = ', '.join(sorted(packages[p]['version'] for p in versions_here[name]))
        return negative(f"No. {readable(app)} contains {name} {has}, but {advisory} affects {name} {version}.",
                        [advisory] + own_paths[present], 'other_version')
    return None


def s1_hard_negatives(graph: dict, pairs: list[dict], packages: dict, apps: list[str]) -> list[dict]:
    own = own_children(graph)
    merged_children = defaultdict(set)
    edge_apps = {}
    for e in graph['depends_on']:
        merged_children[e['source']].add(e['target'])
        edge_apps[(e['source'], e['target'])] = set(e['resolved_in'])

    affected_by = defaultdict(set)
    for link in graph['affected_by']:
        affected_by[link['vulnerability']].add(link['package'])
    advisories = [(v, sorted(affected)) for v, affected in sorted(affected_by.items()) if not excluded(v)]
    affected_pairs = {(p['app'], p['vulnerability']) for p in pairs}

    negatives = []
    for app in apps:
        own_paths = bfs_paths(app, lambda node: own[(app, node)])
        merged = bfs_paths(app, lambda node: merged_children[node])
        versions_here = defaultdict(list)
        for package in own_paths:
            versions_here[packages[package]['name']].append(package)
        for advisory, affected in advisories:
            if (app, advisory) in affected_pairs:
                continue
            item = next(filter(None, (s1_negative(app, advisory, package, packages, own_paths, merged,
                                                  versions_here, edge_apps) for package in affected)), None)
            if item:
                negatives.append(item)
    return negatives


def s1(graph, pairs, packages, apps, rng) -> list[dict]:
    negatives = s1_hard_negatives(graph, pairs, packages, apps)
    siblings = [n for n in negatives if n['negative_kind'] == 'sibling']
    others = [n for n in negatives if n['negative_kind'] == 'other_version']
    no = siblings + capped_sample(others, TARGETS['S1_no'] - len(siblings), rng)
    return to_questions('S1', s1_yes(pairs, packages, rng) + no, rng)


def s2(pairs: list[dict], packages: dict, rng: random.Random) -> list[dict]:
    by_advisory = defaultdict(list)
    for p in pairs:
        if not excluded(p['vulnerability']):
            by_advisory[p['vulnerability']].append(p)
    by_bucket = defaultdict(list)
    for advisory, ps in by_advisory.items():
        deepest = max(p['shortest_depth'] for p in ps)
        by_bucket[bucket(deepest)].append({'advisory': advisory, 'pairs': ps, 'depth': deepest,
                                           'package_name': package_name(ps[0], packages)})
    items = []
    for b in BUCKETS:
        for c in capped_sample(by_bucket[b], TARGETS['S2'], rng):
            ps = sorted(c['pairs'], key=lambda p: p['app'])
            listed = '; '.join(f"{readable(p['app'])} ({chain(p['shortest_path'])})" for p in ps)
            items.append({'package_name': c['package_name'],
                          'reference': f"{len(ps)} application(s) are affected by {c['advisory']}: {listed}.",
                          'reference_context_ids': unique([c['advisory']] + [x for p in ps for x in p['shortest_path']]),
                          'label': {'applications': [p['app'] for p in ps]},
                          'advisory': c['advisory'],
                          'depth': c['depth'], 'app_depths': {p['app']: p['shortest_depth'] for p in ps}})
    return to_questions('S2', items, rng)


def section_lines(details: str | None) -> list[str]:
    lines, in_code, inside = [], False, False
    for line in (details or '').splitlines():
        stripped = line.strip()
        if stripped.startswith('```'):
            in_code = not in_code
        elif not in_code and HEADING.match(stripped):
            if inside:
                break
            inside = bool(WORKAROUND_HEADING.match(stripped))
            continue
        if inside:
            lines.append(line)
    return lines


def denies_workaround(text: str) -> bool:
    return bool(EMPTY_ANSWER.match(text) or NO_WORKAROUND.search(text))


def says_no_workaround(details: str | None) -> bool:
    text = ' '.join(' '.join(section_lines(details)).split())
    return bool(text) and denies_workaround(text)


def workaround_section(details: str | None) -> str | None:
    text = re.sub(r'```\w*', ' ', '\n'.join(section_lines(details)))
    text = HORIZONTAL_RULE.sub('', TEMPLATE_PROMPT.sub('', PATCH_LINK.sub('', text)))
    text = ' '.join(text.split())
    if not text or denies_workaround(text) or (VERSION_ONLY.match(text) and len(text.split()) < 25):
        return None
    return text


def t1(graph, pairs, packages, skip, rng) -> list[dict]:
    affecting = {p['vulnerability'] for p in pairs}
    first_package = {}
    for link in graph['affected_by']:
        first_package.setdefault(link['vulnerability'], link['package'])
    candidates, seen_sections = [], set()
    for v in sorted(graph['vulnerabilities'], key=lambda v: v['id']):
        if excluded(v['id']) or v['id'] not in affecting or v['id'] in skip:
            continue
        section = workaround_section(v.get('details'))
        if section and section not in seen_sections:
            seen_sections.add(section)
            candidates.append({'advisory': v['id'], 'section': section,
                               'package_name': packages[first_package[v['id']]]['name']})

    items = [{'package_name': c['package_name'],
              'reference': c['section'],
              'reference_context_ids': [c['advisory']],
              'label': None,
              'advisory': c['advisory']}
             for c in capped_sample(candidates, TARGETS['T1'], rng)]
    return to_questions('T1', items, rng)


def m1_candidates(graph: dict, pairs: list[dict], packages: dict, avoid: set[str]) -> list[dict]:
    vulns = {v['id']: v for v in graph['vulnerabilities']}
    title_count = Counter((v.get('title') or '').strip() for v in vulns.values())
    candidates = []
    for p in pairs:
        v = vulns[p['vulnerability']]
        title = (v.get('title') or '').strip()
        section = workaround_section(v.get('details'))
        if ((not section and not says_no_workaround(v.get('details')))
                or excluded(v['id']) or v['id'] in avoid
                or not title or title_count[title] > 1 or title.startswith(ID_PREFIXES)
                or any(r['status'] == 'no_fix' for r in p['remediation'])):
            continue
        candidates.append({**p, 'title': title, 'workaround': section, 'package_name': package_name(p, packages)})
    return candidates


def m1_sample(candidates: list[dict], rng: random.Random) -> list[dict]:
    chosen = []
    for b in reversed(BUCKETS):
        in_bucket = [c for c in candidates if bucket(c['shortest_depth']) == b]
        chosen += capped_sample(in_bucket, TARGETS['M1'], rng, chosen)
    chosen += capped_sample(candidates, TARGETS['M1_total'] - len(chosen), rng, chosen)
    return chosen


def upgrade_text(r: dict) -> str:
    step = f"upgrade {readable(r['package'])} to {r['target']}"
    if r['status'] == 'upgrade':
        return step.capitalize() + '.'
    blockers = '; '.join(f"{readable(b['parent'])} requires {b['requires']}" for b in r['blocked_by'])
    return f"The fix is to {step}, but it is blocked: {blockers}."


def m1(graph, pairs, packages, annotations, avoid, rng) -> tuple[list[dict], list[dict]]:
    skip = set(annotations.get('M1_skip', {}))
    chosen = m1_sample(m1_candidates(graph, pairs, packages, avoid | skip), rng)
    modes = {}
    for b in BUCKETS:
        in_bucket = [p for p in chosen if bucket(p['shortest_depth']) == b]
        rng.shuffle(in_bucket)
        for i, p in enumerate(in_bucket):
            modes[(p['app'], p['vulnerability'])] = 'exact' if i % 2 == 0 else 'rephrased'
    rephrased = annotations.get('M1_rephrased', {})
    items, review = [], []
    for p in chosen:
        advisory = p['vulnerability']
        mode = modes[(p['app'], advisory)]
        reviewed = mode == 'exact' or advisory in rephrased
        if mode == 'exact':
            description = p['title']
        elif reviewed:
            description = rephrased[advisory]
        else:
            description = f"[REPHRASING NEEDED: {p['title']}]"
            review.append({'template': 'M1', 'advisory': advisory, 'title': p['title'],
                           'write': 'a description of the same flaw in different words: the affected package may '
                                    'be named, but do not reuse the distinctive words of the title'})
        if p['workaround']:
            until = f" Until then, the advisory {advisory} suggests: {p['workaround']}"
        else:
            until = f" The advisory {advisory} states there is no workaround."
        blockers = [b['parent'] for r in p['remediation'] for b in r['blocked_by']]
        upgrades = [{'package': r['package'], 'to': r['target'], 'status': r['status'],
                     'blocked_by': r['blocked_by']} for r in p['remediation']]
        items.append({'package_name': p['package_name'],
                      'reference': ' '.join(map(upgrade_text, p['remediation'])) + until,
                      'reference_context_ids': unique([advisory] + p['shortest_path'] + blockers),
                      'label': {'upgrade': upgrades, 'workaround': p['workaround']},
                      'app': p['app'], 'advisory': advisory, 'description': description,
                      'depth': p['shortest_depth'], 'title_mode': mode, 'reviewed': reviewed})
    return to_questions('M1', items, rng), review


def write_jsonl(path, rows: list[dict]):
    with path.open('w') as f:
        f.writelines(json.dumps(r, ensure_ascii=False) + '\n' for r in rows)


def print_summary(questions: list[dict], review: list[dict]):
    print(f"wrote {len(questions)} questions to {OUTPUT_PATH.relative_to(DATASET_DIR)}")
    for template in TEMPLATES:
        qs = [q for q in questions if q['id'].startswith(template)]
        depths = Counter(bucket(q['depth']) for q in qs if q.get('depth') is not None)
        extra = ''
        if template == 'S1':
            extra = f"  no: {dict(Counter(q['negative_kind'] for q in qs if q['negative_kind']))}"
        elif template == 'M1':
            extra = (f"  {dict(Counter(q['title_mode'] for q in qs))}, "
                     f"rephrasings missing {sum(not q['reviewed'] for q in qs)}")
        print(f"  {template}: {len(qs):3}  dev {sum(q['split'] == 'dev' for q in qs):2}  "
              f"depth {dict(sorted(depths.items())) or '-'}{extra}")
    print(f"{len(review)} M1 rephrasings to write -> {REVIEW_PATH.relative_to(DATASET_DIR)}")


def main():
    graph = json.loads(GRAPH_PATH.read_text())
    pairs = [json.loads(line) for line in GROUND_TRUTH_PATH.open()]
    packages = {p['id']: p for p in graph['packages']}
    apps = sorted(p['id'] for p in graph['packages'] if p['is_application'])
    annotations = json.loads(ANNOTATIONS_PATH.read_text()) if ANNOTATIONS_PATH.exists() else {}
    rng = {t: random.Random(f"{SEED}-{t}") for t in TEMPLATES}

    t1_questions = t1(graph, pairs, packages, set(annotations.get('T1_skip', {})), rng['T1'])
    m1_questions, review = m1(graph, pairs, packages, annotations,
                              {q['advisory'] for q in t1_questions}, rng['M1'])
    questions = (s1(graph, pairs, packages, apps, rng['S1']) + s2(pairs, packages, rng['S2'])
                 + t1_questions + m1_questions)

    QUESTIONS_DIR.mkdir(parents=True, exist_ok=True)
    write_jsonl(OUTPUT_PATH, questions)
    if review:
        write_jsonl(REVIEW_PATH, review)
    print_summary(questions, review)


if __name__ == '__main__':
    main()
