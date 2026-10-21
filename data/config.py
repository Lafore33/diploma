from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent
APPS_DIR = DATA_DIR / 'apps'
LOCKS_DIR = DATA_DIR / 'locks'
PIP_REPORTS_DIR = DATA_DIR / 'pip_reports'
GRAPH_PATH = DATA_DIR / 'graph.json'

FREEZE_DATE = '2023-12-15T00:00:00Z'
PYTHON_VERSION = '3.10'
PYTHON_PLATFORM = 'aarch64-apple-darwin'     # Apple Silicon macOS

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