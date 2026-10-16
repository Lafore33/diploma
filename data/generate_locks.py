import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APPS_DIR = ROOT / 'apps'
LOCKS_DIR = ROOT / 'locks'

FREEZE_DATE = '2023-12-15T00:00:00Z'
PYTHON_VERSION = '3.12'
PYTHON_PLATFORM = 'macos'
# Application set. New apps are pinned to the highest stable release before FREEZE_DATE.
APPS = [
    ('ansible-core', '2.16.0'),
    ('ansible', '9.1.0'),
    ('docker-compose', '1.23.0'),
    ('httpie', '3.0.0'),
    ('impacket', '0.11.0'),
    ('jupyterlab', '4.0.9'),
    ('octoprint', '1.9.3'),
    ('scrapy', '2.5.0'),
    ('scrapyd', '1.4.3'),
    ('sphinx', '4.0.0'),
    ('dvc', '2.0.0'),
    ('awscli', '1.30.0'),
    ('apache-superset', '3.0.2'),
    ('apache-airflow', '2.7.3'),
    ('checkov', '3.1.38'),
    ('rasa', '3.6.15'),
    ('keystone', '24.0.0'),
    ('streamlit', '1.29.0'),
    ('dbt-core', '1.7.4'),
    ('poetry', '1.1.15'),
]


def compile_lock(name: str, version: str) -> None:
    in_path = APPS_DIR / f"{name}.in"
    in_path.write_text(f"{name}=={version}\n")
    subprocess.run(
        ['uv', 'pip', 'compile', in_path.relative_to(ROOT),
         '--exclude-newer', FREEZE_DATE,
         '--python-version', PYTHON_VERSION,
         '--python-platform', PYTHON_PLATFORM,
         '-o', (LOCKS_DIR / f"{name}.txt").relative_to(ROOT)],
        cwd=ROOT, check=True,
    )


def main():
    for name, version in APPS:
        compile_lock(name, version)

if __name__ == '__main__':
    main()
