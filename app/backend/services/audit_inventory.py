"""Bounded, immutable source units and local symbol lookup for SAST review."""
import hashlib
import os
import re
from pathlib import Path

from backend.services.source_languages import EXCLUDED, EXTENSIONS

SKIP = EXCLUDED | {'output', 'out', '.code-review-graph', '.claude', '.liansec-audits', '.cache'}
SUFFIXES = set(EXTENSIONS) | {'.xml', '.yaml', '.yml', '.json', '.toml', '.ini', '.properties', '.sql', '.md', '.sh', '.gradle'}
SECURITY_CHECKS = ['authentication', 'resource_ownership', 'sensitive_response_and_logs',
                   'password_and_crypto_policy', 'input_to_sink', 'configuration_secrets']


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def phase_for(path):
    lower = path.lower()
    if Path(path).suffix.lower() in {'.yml', '.yaml', '.properties', '.ini', '.toml', '.sql', '.md'} or any(x in lower for x in ('constant', 'security', 'auth', 'login', 'password', 'token')):
        return 'authentication_configuration'
    if any(x in lower for x in ('controller', 'route', 'handler', 'endpoint')):
        return 'entry_authorization'
    if any(x in lower for x in ('service', 'mapper', 'domain', 'entity', 'dto', 'vo.java', 'model')):
        return 'dataflow_sensitive_returns'
    return 'remaining_source'


def symbols_for(path, text):
    """Non-executing declaration hints. Coverage is complete line slices, not this index.

    Native grammar traversal can crash on large/comment-heavy uploaded files;
    an optional semantic index must never take down the scan Worker.
    """
    symbols = {Path(path).stem}
    methods = []
    masked = re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                    lambda m: ''.join('\n' if c == '\n' else ' ' for c in m.group()), text, flags=re.S)
    # Balanced lexical ranges include method bodies and class fields. References
    # in callers must never masquerade as the requested declaration.
    stack, pairs = [], {}
    for pos, char in enumerate(masked):
        if char == '{':
            stack.append(pos)
        elif char == '}' and stack:
            pairs[stack.pop()] = pos
    classes = []
    for match in re.finditer(r'\b(?:class|interface|enum|record)\s+(\w+)[^{;]*\{', masked):
        end = pairs.get(match.end() - 1, match.end() - 1)
        classes.append((match.start(), end, match.group(1)))
    patterns = [(r'\b(?:class|interface|enum|record)\s+(\w+)[^{;]*\{', 'class'),
                (r'\b(?:public|protected|private)\s+(?:(?:static|final|synchronized|async|abstract|default)\s+)*(?:[\w.<>,?\[\] \t]+\s+)?(\w+)\s*\([^;{}]*\)\s*(?:throws\s+[\w.,\s]+)?\s*[;{]', 'method'),
                # The prefix already consumes indentation. An additional leading
                # star and overlapping whitespace runs cause excessive backtracking
                # on padded lines. Only non-horizontal separators need a tail.
                (r'(?m)^(?!return\b|throw\b|new\b|case\b|else\b)[\w.<>,?\[\] \t]+(?:[ \t]|[^\S \t]\s*)(\w+)\s*\([^;{}]*\)\s*(?:throws\s+[\w.,\s]+)?\s*[;{]', 'method'),
                (r'\b(?:public|protected|private)\s+(?:(?:static|final|transient|volatile)\s+)*[\w.<>,?\[\] \t]+\s+(\w+)\s*(?=[=;])', 'field'),
                (r'\b(?:def|function|fn)\s+(\w+)\s*\(', 'function'),
                (r'\bfunc\s+(?:\([^)]*\)\s*)?(\w+)\s*\(', 'function'),
                (r'\b([A-Z][A-Z0-9_]{2,})\s*=', 'constant'),
                (r'\bid\s*=\s*[\"\']([\w.]+)', 'xml_statement')]
    for pattern, kind in patterns:
        # XML identifiers live in quoted attributes, unlike code declarations.
        searchable = text if kind == 'xml_statement' else masked
        for match in re.finditer(pattern, searchable):
            name = match.group(1)
            symbols.add(name)
            line = masked.count('\n', 0, match.start()) + 1
            end = pairs.get(match.end() - 1, match.end() - 1)
            owners = [c for c in classes if c[0] <= match.start() <= c[1]]
            owner = min(owners, key=lambda c: c[1] - c[0])[2] if owners else Path(path).stem
            methods.append({'name': name, 'owner': owner, 'kind': kind, 'line_start': line,
                            'line_end': masked.count('\n', 0, end) + 1, 'range_kind': 'lexical_declaration'})
    return sorted(symbols), methods, 'lexical_hints_complete_line_scope'


def inventory(workspace, target_files=None, chunk_chars=6500, max_files=5000, max_bytes=20_000_000):
    root = Path(workspace).resolve()
    targets = None
    if target_files is not None:
        targets = set()
        for value in target_files:
            p = (root / value).resolve()
            if root not in p.parents or not p.is_file() or p.is_symlink():
                raise ValueError('Invalid audit target path')
            targets.add(p.relative_to(root).as_posix())
    units, files, warnings, index = [], {}, [], {}
    total = 0
    for current, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not Path(current, d).is_symlink())
        for name in sorted(names):
            p = Path(current, name)
            if p.is_symlink() or (p.suffix.lower() not in SUFFIXES and name.lower() != 'dockerfile'):
                continue
            rel = p.relative_to(root).as_posix()
            try:
                raw = p.read_bytes()
                if len(raw) > 2_000_000 or total + len(raw) > max_bytes or len(files) >= max_files:
                    warnings.append({'path': rel, 'reason': 'inventory_size_limit'})
                    continue
                if b'\0' in raw:
                    warnings.append({'path': rel, 'reason': 'binary_source'})
                    continue
                text = raw.decode('utf-8-sig')
            except (OSError, UnicodeError):
                warnings.append({'path': rel, 'reason': 'source_unreadable'})
                continue
            total += len(raw)
            sha = hashlib.sha256(raw).hexdigest()
            symbols, methods, parser_status = symbols_for(rel, text)
            files[rel] = {'sha256': sha, 'symbols': symbols, 'declarations': methods, 'parser': parser_status}
            lines = text.splitlines()
            start = 0
            while start < len(lines):
                end, size = start, 0
                while end < len(lines) and end - start < 160 and (size + len(lines[end]) + 1 <= chunk_chars or end == start):
                    size += len(lines[end]) + 1
                    end += 1
                content = '\n'.join(lines[start:end])
                unit_id = digest(f'{rel}:{start + 1}:{end}:{sha}')[:20]
                unit = {'id': unit_id, 'path': rel, 'line_start': start + 1, 'line_end': end,
                        'sha256': sha, 'content': content, 'phase': phase_for(rel), 'state': 'pending',
                        'attempts': 0, 'in_scope': targets is None or rel in targets}
                if len(content) > chunk_chars:
                    # A minified/giant line is never silently truncated and called covered.
                    unit['state'] = 'needs_review'
                    unit['blocked_reason'] = 'single_line_exceeds_context_limit'
                units.append(unit)
                for declaration in methods:
                    if declaration['line_start'] <= end and declaration['line_end'] >= start + 1:
                        for symbol in {declaration['name'], declaration['owner'] + '.' + declaration['name']}:
                            if unit_id not in index.setdefault(symbol, []):
                                index[symbol].append(unit_id)
                # Configuration/XML files without a code class still have a file identity.
                if not any(d['kind'] == 'class' for d in methods):
                    index.setdefault(Path(rel).stem, []).append(unit_id)
                if end == len(lines):
                    break
                start = max(start + 1, end - 8)
    if targets is not None:
        for path in targets - files.keys():
            warnings.append({'path': path, 'reason': 'target_not_in_inventory'})
    order = {name: i for i, name in enumerate(('authentication_configuration', 'entry_authorization', 'dataflow_sensitive_returns', 'remaining_source'))}
    units.sort(key=lambda u: (order[u['phase']], u['path'], u['line_start']))
    return {'units': units, 'files': files, 'symbols': index, 'warnings': warnings,
            'source_hash': digest(str(sorted((p, v['sha256']) for p, v in files.items()))),
            'target_files': sorted(targets) if targets is not None else None}


def resolve_reference(reference, plan):
    """Resolve spelling variants only to real declarations, never by substring similarity.

    This delivers evidence; it does not answer the model's security question.
    Qualified overloads retain every possible declaration in the named owner.
    """
    value = re.sub(r'\([^()]*\)', '', reference[:1000]).replace('::', '.')
    tokens = re.findall(r'[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*', value)
    index = plan['symbols']
    matches, missing, owner = [], [], None
    compound_members = set(re.findall(r'[/,]\s*([A-Za-z_$][\w$]*)', value))
    class_names = {d['name'] for f in plan['files'].values() for d in f['declarations'] if d['kind'] == 'class'}
    for token in tokens:
        parts = token.split('.')
        if len(parts) > 1:
            key = '.'.join(parts[-2:])
            owner = parts[-2]
            if key in index:
                matches.append(key)
            else:
                missing.append(token)
        elif token in class_names:
            owner = token
            matches.append(token)
        elif owner and owner + '.' + token in index:
            matches.append(owner + '.' + token)
        elif len(tokens) == 1 and token in index:
            matches.append(token)
        elif re.fullmatch(r'[A-Z][A-Z0-9_]{2,}', token) and token in index:
            matches.append(token)
        elif owner and token in compound_members:
            missing.append(owner + '.' + token)
    if len(reference) > 1000:
        missing.append('reference_exceeds_lookup_limit')
    # A bare class mention supplies its full definition, not a fake match to prose.
    ids = list(dict.fromkeys(uid for key in matches for uid in index[key]))
    return {'unit_ids': ids, 'matched_symbols': list(dict.fromkeys(matches)),
            'unresolved_symbols': missing,
            'lookup_kind': 'lexical_declarations' if ids else 'not_found'}


def source_evidence(evidence, provided, workspace):
    """An anchor must identify delivered, unchanged source; not a model-created path."""
    if not isinstance(evidence, dict):
        return False
    unit = provided.get(evidence.get('unit_id'))
    line = evidence.get('line')
    quote = evidence.get('quote')
    if not unit or type(line) is not int or not unit['line_start'] <= line <= unit['line_end']:
        return False
    if not isinstance(quote, str) or len(quote.strip()) < 8:
        return False
    p = Path(workspace) / unit['path']
    try:
        if p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest() != unit['sha256']:
            return False
    except OSError:
        return False
    snippet = '\n'.join(unit['content'].splitlines()[line - unit['line_start']:line - unit['line_start'] + 12])
    return quote.strip() in snippet
