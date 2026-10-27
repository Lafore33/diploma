import tomllib
from pathlib import Path

DATASET_DIR = Path(__file__).parent
DATA_DIR = DATASET_DIR / 'data'
SPEC_PATH = DATASET_DIR / 'dataset.toml'

LOCKS_DIR = DATA_DIR / 'locks'
PIP_REPORTS_DIR = DATA_DIR / 'pip_reports'
PROCESSED_DIR = DATA_DIR / 'processed'

GRAPH_PATH = PROCESSED_DIR / 'graph.json'
CORPUS_PATH = PROCESSED_DIR / 'corpus.jsonl'
SCHEMA_PATH = PROCESSED_DIR / 'neo4j_schema.txt'
GROUND_TRUTH_PATH = PROCESSED_DIR / 'ground_truth.jsonl'
QUESTIONS_DIR = PROCESSED_DIR / 'questions'

with SPEC_PATH.open('rb') as f:
    _spec = tomllib.load(f)

APPS = list(_spec['apps'].items())
FREEZE_DATE = _spec['freeze_date']
PYTHON_VERSION = _spec['python_version']
PYTHON_PLATFORM = _spec['python_platform']

MARKER_ENV = {
    'python_version': PYTHON_VERSION,
    'python_full_version': f'{PYTHON_VERSION}.0',
    'sys_platform': 'darwin',
    'platform_system': 'Darwin',
    'os_name': 'posix',
    'platform_machine': 'arm64',
    'implementation_name': 'cpython',
    'platform_python_implementation': 'CPython',
}