import json
import subprocess
import time
from datetime import datetime, timezone

from evaluation.common import CONFIG, RESULTS_DIR, ROOT, load_questions
from evaluation.graphrag.main import HybridGraphRAGSystem
from evaluation.text2cypher.main import Text2CypherSystem
from evaluation.vectorrag.main import VectorRAGSystem

SYSTEMS = {'vector_rag': VectorRAGSystem, 'text2cypher': Text2CypherSystem, 'hybrid_graphrag': HybridGraphRAGSystem}
QUESTION_FIELDS = ['id', 'split', 'advisory', 'app', 'depth', 'app_depths', 'negative_kind', 'title_mode',
                   'label', 'reference', 'reference_context_ids']


def main():
    questions = load_questions()
    names = CONFIG['comparison']['systems']
    systems = {name: SYSTEMS[name]() for name in names}
    for system in systems.values():
        system.query(questions[0]['user_input'])

    started = datetime.now(timezone.utc)
    run_dir = RESULTS_DIR / started.strftime('%Y-%m-%dT%H-%M-%S')
    run_dir.mkdir(parents=True)
    commit = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    (run_dir / 'meta.json').write_text(json.dumps({'started': started.isoformat(), 'git_commit': commit,
                                                   'config': CONFIG, 'questions': len(questions)}, indent=2))
    print(f'writing to {run_dir.relative_to(ROOT)}')

    start = time.time()
    for i, q in enumerate(questions, 1):
        for name, system in systems.items():
            result = system.query(q['user_input'])

            # an exception (database down, API limit) is not the system's answer: stop instead of recording it
            if result['error'] and not result['error'].startswith('could not parse'):
                raise SystemExit(f"\n{q['id']} {name}: {result['error']}\nstopped; start again for a new run")

            row = {**{k: q.get(k) for k in QUESTION_FIELDS}, 'type': q['id'][:2], 'system': name, **result}
            with (run_dir / f'{name}.jsonl').open('a') as f:
                f.write(json.dumps(row, ensure_ascii=False, default=str) + '\n')

            if not result['success']:
                print(f"  {q['id']} {name}: {result['error']}")
        print(f"  {i}/{len(questions)} {q['id']}  ({time.time() - start:.0f}s)", end='\r')
    print()


if __name__ == '__main__':
    main()
