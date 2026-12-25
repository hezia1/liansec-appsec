"""Local source inventory for rule selection; never execute project files."""
import hashlib
import stat
import os
import re
from collections import Counter
from pathlib import Path

EXCLUDED = {'.git', '.hg', '.svn', 'node_modules', 'vendor', 'target', 'build',
            'dist', '.next', '.venv', 'venv', '__pycache__', '.gradle', '.idea'}
EXTENSIONS = {
    '.java': 'java', '.kt': 'kotlin', '.kts': 'kotlin', '.py': 'python',
    '.js': 'javascript', '.jsx': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript',
    '.vue': 'javascript', '.ts': 'typescript', '.tsx': 'typescript', '.go': 'go',
    '.rs': 'rust', '.c': 'c', '.h': 'c', '.cpp': 'c++', '.cc': 'c++', '.hpp': 'c++',
    '.cs': 'csharp', '.php': 'php', '.rb': 'ruby', '.swift': 'swift', '.sol': 'solidity',
    '.tf': 'terraform', '.html': 'html', '.htm': 'html',
}
ALIASES = {'js': 'javascript', 'ts': 'typescript', 'py': 'python', 'golang': 'go',
           'c#': 'csharp', 'csharp': 'csharp', 'cpp': 'c++', 'cplusplus': 'c++'}
MANIFESTS = {'pom.xml': 'java', 'build.gradle': 'java', 'build.gradle.kts': 'kotlin',
             'package.json': 'javascript', 'go.mod': 'go', 'cargo.toml': 'rust',
             'pyproject.toml': 'python', 'requirements.txt': 'python',
             'composer.json': 'php', 'gemfile': 'ruby'}


def normalize_language(value: str | None) -> str:
    value = (value or '').strip().lower()
    return ALIASES.get(value, value)


def detect_source_languages(workspace_dir: str, configured: str | None = None) -> dict:
    """Detect all source languages, respecting a user's explicit primary language.

    Symlink files/directories and generated/dependency trees do not count.
    Manifests are a fallback, not evidence that dependencies are local source.
    """
    counts = Counter()
    hints = set()
    errors = []
    read_ok = failed = unreadable_dirs = total_bytes = 0
    manifest = hashlib.sha256()
    def onerror(error):
        nonlocal unreadable_dirs
        unreadable_dirs += 1
        errors.append(type(error).__name__)
    for root, dirs, files in os.walk(workspace_dir, followlinks=False, onerror=onerror):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and not Path(root, d).is_symlink())
        for name in sorted(files):
            path = Path(root, name)
            if path.is_symlink():
                continue
            lower = name.lower()
            if lower in MANIFESTS:
                hints.add(MANIFESTS[lower])
            language = 'dockerfile' if lower == 'dockerfile' or lower.startswith('dockerfile.') else EXTENSIONS.get(path.suffix.lower())
            if language:
                # Full-workspace accounting only. Neither matching a suffix nor reading
                # a file is proof of a successful rule or model review.
                try:
                    before = path.lstat()
                    if not stat.S_ISREG(before.st_mode):
                        continue
                    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
                    with open(path, 'rb', opener=lambda name, mode: os.open(name, flags | mode)) as stream:
                        opened = os.fstat(stream.fileno())
                        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
                            raise OSError('source replaced')
                        content = hashlib.sha256()
                        remaining = opened.st_size
                        while remaining:
                            block = stream.read(min(262144, remaining))
                            if not block:
                                raise OSError('source shortened')
                            content.update(block)
                            remaining -= len(block)
                        after = path.lstat()
                        if (not os.path.samestat(opened, after) or opened.st_size != after.st_size
                                or opened.st_mtime_ns != after.st_mtime_ns):
                            raise OSError('source changed')
                    manifest.update(os.fsencode(path.relative_to(workspace_dir).as_posix()) + b'\0' + content.digest())
                    total_bytes += opened.st_size
                    read_ok += 1
                except OSError as error:
                    failed += 1
                    errors.append(type(error).__name__)
                counts[language] += 1
    detected = sorted(counts, key=lambda lang: (-counts[lang], lang))
    # HTML / infrastructure files must not eclipse an application's code language.
    application = [lang for lang in detected if lang not in {'html', 'dockerfile', 'terraform'}]
    detected_primary = next(iter(application or detected or sorted(hints)), None)
    explicit = [normalize_language(part) for part in re.split(r'[,/;、]', configured or '')]
    explicit = [lang for lang in explicit if lang not in {'', 'auto', 'unknown', '自动', '未知'}]
    primary = explicit[0] if explicit else detected_primary
    languages = list(dict.fromkeys(explicit + detected + ([] if detected else sorted(hints))))
    return {'primary': primary, 'languages': languages, 'detected_primary': detected_primary,
            'source': 'configured' if explicit else ('source_files' if detected else ('manifest' if hints else 'unknown')),
            'workspace_inventory': {'listed': read_ok + failed, 'read': read_ok, 'failed': failed,
                                    'directory_errors': unreadable_dirs, 'bytes': total_bytes,
                                    'digest': manifest.hexdigest()},
            'file_counts': dict(sorted(counts.items())), 'inventory_errors': sorted(set(errors))}
