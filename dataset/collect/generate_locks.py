import subprocess
from dataset.config import APPS, LOCKS_DIR, DATASET_DIR, PYTHON_VERSION, PYTHON_PLATFORM, FREEZE_DATE


def compile_lock(name: str, version: str) -> None:
    subprocess.run(
        ['uv', 'pip', 'compile', '-',
         '--exclude-newer', FREEZE_DATE,
         '--python-version', PYTHON_VERSION,
         '--python-platform', PYTHON_PLATFORM,
         '-o', (LOCKS_DIR / f"{name}.txt").relative_to(DATASET_DIR)],
        input=f"{name}=={version}\n", text=True,
        cwd=DATASET_DIR, check=True,
    )


def main():
    for name, version in APPS:
        compile_lock(name, version)

if __name__ == '__main__':
    main()
