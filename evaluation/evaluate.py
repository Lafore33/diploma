import asyncio
import json
import math
from itertools import combinations, product
from statistics import median

import numpy as np
from openai import AsyncOpenAI
from ragas.embeddings.base import embedding_factory
from ragas.llms import llm_factory
from ragas.metrics.collections import AnswerCorrectness, Faithfulness
from packaging.version import InvalidVersion, Version

from dataset.config import GRAPH_PATH, GROUND_TRUTH_PATH
from dataset.questions.graph_paths import own_children, shortest_paths
from evaluation.common import CONFIG, latest_run_dir

DEPTH_GROUPS = [0, 1, 2, 3]  # 3 stands for 3 and deeper
GROUPS = {  # question groups every metric is reported for (T1 has no structured answer: scored by the judge later)
    'S1': lambda r: r['type'] == 'S1',
    'S1_yes': lambda r: r['type'] == 'S1' and r['label']['affected'],
    'S1_no': lambda r: r['type'] == 'S1' and not r['label']['affected'],
    'S2': lambda r: r['type'] == 'S2',
    'M1': lambda r: r['type'] == 'M1',
    'M1_exact': lambda r: r['type'] == 'M1' and r['title_mode'] == 'exact',
    'M1_rephrased': lambda r: r['type'] == 'M1' and r['title_mode'] == 'rephrased',
}
TYPES = ('S1', 'S2', 'M1', 'T1')  # cost and latency cover every question
TIMES = ('retrieval_time', 'generation_time', 'execution_time')  # seconds; execution = retrieval + generation
NO_WORKAROUND = 'The advisory does not suggest a workaround.'  # reference when label.workaround is None


def load_results(run_dir) -> list[dict]:
    rows = [json.loads(line) for name in CONFIG['comparison']['systems']
            for line in (run_dir / f'{name}.jsonl').open()]
    for row in rows:
        row['prediction'] = row['prediction'] or {}  # failed rows have no prediction: treat as all fields null
    return rows


def s1_correct(row: dict) -> bool:
    return row['prediction'].get('affected') == row['label']['affected']


def predicted_apps(row: dict) -> set[str] | None:
    apps = row['prediction'].get('applications')
    return None if apps is None else {a.strip().lower() for a in apps}


def s2_correct(row: dict) -> bool:
    return predicted_apps(row) == set(row['label']['applications'])  # None (abstained) never equals a set


def package_name(package_id: str) -> str:
    """'IDNA@3.6' / 'idna' -> 'idna'. An application has one version of each package, so the name identifies it."""
    return package_id.split('@')[0].strip().lower()


def version(text: str) -> Version | str:
    """'idna@3.7' / '>=3.7' / '3.7.0' -> Version('3.7'), so equal versions compare equal however they are written."""
    text = text.split('@')[-1].strip().lstrip('=<>~!v ')
    try:
        return Version(text)
    except InvalidVersion:
        return text


def m1_correct(row: dict, check_blockers: bool = True) -> bool:
    """Right packages with the right target versions, and (if check_blockers) the right blocking parents."""
    upgrades = row['prediction'].get('upgrades')
    if upgrades is None:
        return False  # abstained
    predicted = {package_name(u['package']): u for u in upgrades}
    expected = {package_name(u['package']): u for u in row['label']['upgrade']}
    if len(predicted) != len(upgrades) or predicted.keys() != expected.keys():
        return False  # a package missing, extra, or listed twice (e.g. two targets)
    return all(version(predicted[name]['to'] or '') == version(u['to'])
               and (not check_blockers or {package_name(b) for b in predicted[name]['blocked_by']}
                    == {package_name(b['parent']) for b in u['blocked_by']})
               for name, u in expected.items())


CORRECT = {'S1': s1_correct, 'S2': s2_correct, 'M1': m1_correct}


def chain_options(row: dict, own: dict, pairs: dict) -> list[list[list[str]]]:
    """Per application: every chain as short as the question's reference chain."""
    if row['negative_kind'] == 'other_version':  # the chain leads to the version the application does contain
        return [shortest_paths(row['app'], lambda n: own[(row['app'], n)], [row['reference_context_ids'][-1]])]
    found = [pairs[(app, row['advisory'])]
             for app in (row['label']['applications'] if row['type'] == 'S2' else [row['app']])]
    return [shortest_paths(p['app'], lambda n: own[(p['app'], n)], p['packages']) for p in found]


def context_recall(row: dict, own: dict, pairs: dict) -> float | None:
    """Share of the reference ids (advisory, application, chain, blockers) among the retrieved ids. Where several
    equally short chains exist, the one that matches the retrieved ids best counts."""
    if row['type'] == 'T1' or row['negative_kind'] == 'sibling':
        # T1 names the advisory, so every system finds it; a sibling's evidence is an edge that exists only
        # in other applications' installations, which no query about this application returns
        return None
    fixed = {row['advisory']} | {b['parent'] for u in row['label'].get('upgrade', []) for b in u['blocked_by']}
    retrieved = set(row['retrieved_context_ids'])
    return max(len(reference & retrieved) / len(reference)
               for reference in (fixed.union(*combo) for combo in product(*chain_options(row, own, pairs))))


def s2_apps(row: dict) -> list[dict]:
    """S2: every expected application with its depth and whether the answer listed it."""
    predicted = predicted_apps(row) or set()
    return [{'depth': depth, 'found': app in predicted} for app, depth in row['app_depths'].items()]


def s2_listed_correct(row: dict) -> list[bool]:
    """S2: for every listed application, whether it is affected (for precision)."""
    return [app in row['label']['applications'] for app in predicted_apps(row) or ()]


def cost(row: dict) -> float:
    """USD for all LLM calls of the question (Text2Cypher: query writing + answer, others: answer)."""
    prices = CONFIG['analysis']
    return (row['input_tokens'] * prices['input_price_per_million']
            + row['output_tokens'] * prices['output_price_per_million']) / 1_000_000


def latency(rows: list[dict]) -> dict:
    """Mean and median seconds per stage; median because a few slow API calls skew the mean."""
    result = {}
    for stage in TIMES:
        times = [r[stage] for r in rows if r[stage] is not None]  # None: the run failed before that stage
        result[stage] = {**stat(times), 'median': median(times) if times else None}
    return result


def judge_inputs(row: dict) -> dict:
    """What the judge scores per metric: {metric: ascore kwargs, or None = score 0 without asking the judge}."""
    inputs = {'faithfulness': {'user_input': row['question'], 'response': row['answer'],
                               'retrieved_contexts': row['retrieved_contexts']}}
    if row['type'] == 'T1':
        inputs['free_text_correctness'] = {'user_input': row['question'], 'response': row['answer'],
                                           'reference': row['reference']}
    elif row['type'] == 'M1':  # only the workaround field: the upgrade part is scored exactly
        workaround = row['prediction'].get('workaround')
        if workaround and workaround.strip(' .').lower() == 'none':
            workaround = NO_WORKAROUND  # the answer schema asks for "none" when the advisory gives no workaround
        inputs['free_text_correctness'] = workaround and {
            'user_input': row['question'], 'response': workaround,
            'reference': row['label']['workaround'] or NO_WORKAROUND}
    return inputs


def judge_key(row: dict, metric: str) -> str:
    return f"{row['system']}/{row['id']}/{metric}"


async def run_judge(rows: list[dict], cache: dict, path) -> None:
    """Scores what the cache lacks with RAGAS (costs money) and saves the cache after every score."""

    settings = CONFIG['scoring']
    client = AsyncOpenAI()
    llm = llm_factory(settings['judge_model'], client=client)
    llm.model_args = {'max_completion_tokens': 16384, 'reasoning_effort': settings['judge_reasoning_effort']}
    embeddings = embedding_factory('openai', model=settings['embedding_model'], client=client, interface='modern')
    metrics = {'faithfulness': Faithfulness(llm=llm),
               'free_text_correctness': AnswerCorrectness(llm=llm, embeddings=embeddings)}
    todo = [(row, metric, kwargs) for row in rows for metric, kwargs in judge_inputs(row).items()
            if kwargs and judge_key(row, metric) not in cache]
    print(f'judging {len(todo)} items with {settings["judge_model"]}')
    limit = asyncio.Semaphore(settings['concurrency'])

    async def score(row, metric, kwargs):
        async with limit:
            try:
                value = (await metrics[metric].ascore(**kwargs)).value
            except Exception as e:
                print(f'  {judge_key(row, metric)} failed: {type(e).__name__}: {e}')
                return
        cache[judge_key(row, metric)] = None if math.isnan(value) else value  # NaN: no statements in the answer
        path.write_text(json.dumps(cache, indent=1))

    await asyncio.gather(*(score(*item) for item in todo))


def depth_group(depth: int) -> int:
    return min(depth, DEPTH_GROUPS[-1])


def stat(values: list) -> dict:
    """Mean of the values that apply (None = not applicable), how many there were, and its 95% interval
    (Wilson for yes/no values, percentile bootstrap over questions for scores)."""
    values = [v for v in values if v is not None]
    if not values:
        return {'value': None, 'n': 0, 'ci95': None}
    n, p, z = len(values), sum(values) / len(values), 1.959964
    if all(isinstance(v, bool) for v in values):  # yes/no: Wilson, which unlike the bootstrap is not 0-wide at 0/n or n/n
        center, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
        return {'value': p, 'n': n, 'ci95': [(center - half) / (1 + z * z / n), (center + half) / (1 + z * z / n)]}
    settings = CONFIG['analysis']
    rng = np.random.default_rng(settings['seed'])  # same seed per call: the same values always get the same interval
    means = rng.choice(np.array(values, dtype=float), (settings['bootstrap_samples'], len(values))).mean(axis=1)
    return {'value': p, 'n': n, 'ci95': [float(x) for x in np.percentile(means, [2.5, 97.5])]}


def mcnemar(a: list[bool], b: list[bool]) -> dict:
    """Exact McNemar test of two systems on the same questions: a two-sided binomial test on the questions
    where exactly one of them is right (questions both get right or both get wrong say nothing about the gap)."""
    a_only, b_only = sum(x and not y for x, y in zip(a, b)), sum(y and not x for x, y in zip(a, b))
    m = a_only + b_only
    p = min(1.0, 2 * sum(math.comb(m, i) for i in range(min(a_only, b_only) + 1)) / 2 ** m) if m else 1.0
    return {'difference': (sum(a) - sum(b)) / len(a), 'n': len(a), 'only_first_right': a_only,
            'only_second_right': b_only, 'p': p}


def holm(tests: list[dict]) -> None:
    """Adds Holm-adjusted p-values (family = all tests passed), so testing many pairs does not inflate false hits."""
    running = 0.0
    for rank, test in enumerate(sorted(tests, key=lambda t: t['p'])):
        running = max(running, min(1.0, (len(tests) - rank) * test['p']))
        test['p_holm'] = running


def main():
    run_dir = latest_run_dir()
    rows = load_results(run_dir)
    own = own_children(json.loads(GRAPH_PATH.read_text()))  # for the chains context recall accepts
    pairs = {(p['app'], p['vulnerability']): p for p in map(json.loads, GROUND_TRUTH_PATH.open())}
    # {system/id/metric: score}: judged once, reused on every run; one file per judge, so their scores never mix
    cache_path = run_dir / f"judge_{CONFIG['scoring']['judge_model']}.json"
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}

    asyncio.run(run_judge(rows, cache, cache_path))

    for row in rows:
        for metric, kwargs in judge_inputs(row).items():  # not judged yet -> None, reported with a smaller n
            row[metric] = cache.get(judge_key(row, metric)) if kwargs else 0.0
        row['correct'] = CORRECT[row['type']](row) if row['type'] in CORRECT else None
        row['target_correct'] = m1_correct(row, check_blockers=False) if row['type'] == 'M1' else None
        row['context_recall'] = context_recall(row, own, pairs)

    results = {}
    for system in CONFIG['comparison']['systems']:
        groups = {name: [r for r in rows if r['system'] == system and belongs(r)] for name, belongs in GROUPS.items()}

        def per_group(metric, names=GROUPS):
            return {name: stat([metric(r) for r in groups[name]]) for name in names}

        def complete(r):  # every reference id retrieved
            return None if r['context_recall'] is None else r['context_recall'] == 1

        apps = [app for r in groups['S2'] for app in s2_apps(r)]  # each expected application once, at its own depth

        by_type = {'all': [r for r in rows if r['system'] == system]}
        by_type |= {t: [r for r in by_type['all'] if r['type'] == t] for t in TYPES}
        scored = [r for r in by_type['all'] if r['correct'] is not None]  # S1, S2, M1
        correct = sum(r['correct'] for r in scored)

        by_depth = {}

        for d in DEPTH_GROUPS:
            at_depth = {name: [r for r in groups[name] if depth_group(r['depth']) == d] for name in ('S1_yes', 'S2', 'M1')}

            by_depth[f'{d}+' if d == DEPTH_GROUPS[-1] else str(d)] = {
                'answer_correctness': {name: stat([r['correct'] for r in at_depth[name]]) for name in ('S1_yes', 'M1')},
                'm1_workaround_correctness': stat([r['free_text_correctness'] for r in at_depth['M1']]),
                'faithfulness': {name: stat([r['faithfulness'] for r in at_depth[name]]) for name in at_depth},
                's2_app_recall': stat([app['found'] for app in apps if depth_group(app['depth']) == d]),
                'context_recall': {name: stat([r['context_recall'] for r in at_depth[name]]) for name in at_depth},
                'complete_context': {name: stat([complete(r) for r in at_depth[name]]) for name in at_depth},
            }

        results[system] = {
            'answer_correctness': per_group(lambda r: r['correct']),
            'm1_target_correctness': per_group(lambda r: r['target_correct'], ('M1', 'M1_exact', 'M1_rephrased')),
            's2_precision': stat([ok for r in groups['S2'] for ok in s2_listed_correct(r)]),  # n = applications listed
            'context_recall': per_group(lambda r: r['context_recall']),
            'complete_context': per_group(complete),
            'free_text_correctness': {  # RAGAS answer correctness: T1 answer, M1 workaround field
                'T1': stat([r['free_text_correctness'] for r in by_type['T1']]),
                **per_group(lambda r: r['free_text_correctness'], ('M1', 'M1_exact', 'M1_rephrased'))},
            'faithfulness': {**per_group(lambda r: r['faithfulness']),
                             'T1': stat([r['faithfulness'] for r in by_type['T1']])},
            'cost': {
                'per_question': {t: stat([cost(r) for r in rs]) for t, rs in by_type.items()},
                'total': sum(map(cost, by_type['all'])),
                'per_correct_answer': {'value': sum(map(cost, scored)) / correct if correct else None,
                                       'n': len(scored)},  # S1, S2, M1: T1's judged score is not right/wrong
            },
            'tokens': {f: stat([r[f] for r in by_type['all']]) for f in ('input_tokens', 'output_tokens', 'llm_calls')},
            'latency': {t: latency(rs) for t, rs in by_type.items()},
            'by_depth': by_depth,  # S2 questions by their deepest application; s2_app_recall by each application's own
        }

    # paired: every system answered the same questions, so compare them question by question
    correct = {(r['system'], r['id']): r['correct'] for r in rows}
    pairwise = {}
    for name in ('S1', 'S2', 'M1', 'M1_exact', 'M1_rephrased'):
        ids = sorted(r['id'] for r in rows if r['system'] == CONFIG['comparison']['systems'][0] and GROUPS[name](r))
        for first, second in combinations(CONFIG['comparison']['systems'], 2):
            pairwise.setdefault(f'{first} vs {second}', {})[name] = mcnemar(
                [correct[first, i] for i in ids], [correct[second, i] for i in ids])  # KeyError: a system lacks a question
    holm([test for pair in pairwise.values() for test in pair.values()])
    results['pairwise_answer_correctness'] = pairwise

    path = run_dir / 'evaluation.json'
    path.write_text(json.dumps(results, indent=2))
    print(f'wrote {path}')


if __name__ == '__main__':
    main()
