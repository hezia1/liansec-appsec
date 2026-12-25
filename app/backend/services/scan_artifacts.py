"""Keep prior scanner output out of the next audit, preserving it outside source."""
from pathlib import Path
import subprocess
from uuid import uuid4

CANDIDATE_ARTIFACT_DIR = '.liansec-sast-candidates'
OUTPUT_NAMES = ('findings.json', 'findings.jsonl', 'findings.json.tmp', 'final.json',
                'final_findings.json', 'final_response.json', 'final_response_small.json',
                'progress.json', 'coverage.json', '_run.jsonl', CANDIDATE_ARTIFACT_DIR)


def archive_scan_outputs(workspace_dir):
    root = Path(workspace_dir).resolve()
    output = root / 'output'
    if output.is_symlink():
        raise ValueError('Refusing symlinked scan output')
    try:
        tracked = subprocess.run(
            ['git', '-C', str(root), 'ls-files', '-z', '--', 'output'],
            capture_output=True,
            check=False,
            timeout=30,
        ).stdout.decode('utf-8', errors='replace').split('\0')
    except subprocess.TimeoutExpired:
        tracked = []
    tracked_set = {item for item in tracked if item}
    files = []
    for name in OUTPUT_NAMES:
        path = output / name
        if path.is_symlink():
            raise ValueError('Refusing symlinked scan artifact')
        rel_prefix = 'output/' + name
        if (path.is_file() or path.is_dir()) and rel_prefix not in tracked_set and not any(t.startswith(rel_prefix + '/') for t in tracked_set):
            files.append(path)
    if not files:
        return None
    archive_root = root.parent / '.sast-output-archive'
    if archive_root.is_symlink():
        raise ValueError('Refusing symlinked scan archive')
    destination = archive_root / (root.name + '-' + uuid4().hex)
    destination.mkdir(parents=True)
    for path in files:
        path.rename(destination / path.name)
    return str(destination)
