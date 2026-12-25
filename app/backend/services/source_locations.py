"""Resolve model path spelling against source files, without guessing by basename."""
import json
import re
from pathlib import Path, PurePosixPath


def _java_key(path):
    path = path.replace('\\', '/')
    if '/java/' not in path or not path.endswith('.java'):
        return path
    prefix, tail = path.split('/java/', 1)
    parent, name = tail.rsplit('/', 1) if '/' in tail else ('', tail)
    return prefix + '/java/' + parent.replace('.', '/') + '/' + name


def resolve_finding_locations(findings, workspace_dir):
    from backend.services.result_parser import normalize_finding
    root = Path(workspace_dir).resolve()
    index = None
    result = []
    for raw in findings:
        item = dict(raw)
        # SAST findings are root-cause records. A model sometimes puts the
        # related locations in the primary field; keep one record, not one
        # per comma. Only resolve a list when every path exists in source.
        value = item.get('file_path') or item.get('file') or item.get('path') or item.get('location')
        if isinstance(value, str) and re.search(r'[,;]', value):
            parts = [p.strip() for p in re.split(r'[,;]', value) if p.strip()]
            locations = []
            for part in parts:
                match = re.fullmatch(r'(.+?)(?::(\d+)(?:-(\d+))?)?', part)
                path = root / match.group(1) if match else root
                try:
                    path.resolve().relative_to(root)
                    if not path.is_file():
                        break
                except (ValueError, OSError):
                    break
                locations.append((part, path.resolve().relative_to(root).as_posix(), match.group(2), match.group(3)))
            if len(locations) == len(parts) and len(parts) > 1:
                primary, path, start, end = locations[0]
                for field in ('file', 'file_path', 'path', 'filename'):
                    if field in item or field == 'file_path':
                        item[field] = path
                item['location'] = primary
                explicit_start = any(item.get(k) is not None for k in ('line', 'line_number', 'line_start', 'start_line', 'startLine'))
                if start and not explicit_start:
                    for field in ('line', 'line_number', 'line_start'):
                        item[field] = int(start)
                    if item.get('line_end') is None:
                        item['line_end'] = int(end or start)
                existing = item.get('related_locations', [])
                related = parts if explicit_start and start and str(normalize_finding(item)['line_number']) != start else parts[1:]
                item['related_locations'] = list(dict.fromkeys([*([x for x in existing if isinstance(x, str)] if isinstance(existing, list) else []), *related]))
        normalized = normalize_finding(item)
        original = str(normalized['file_path'] or '')
        spelling = str(PurePosixPath(original.replace('\\', '/')))
        candidate = root / spelling
        try:
            resolved = candidate.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            result.append(item)
            continue
        canonical = None
        if resolved.is_file():
            canonical = resolved.relative_to(root).as_posix()
        elif '/java/' in spelling and spelling.endswith('.java') and '..' not in PurePosixPath(spelling).parts:
            if index is None:
                index = {}
                for path in root.rglob('*.java'):
                    if path.is_symlink() or not path.is_file():
                        continue
                    try:
                        relative = path.resolve().relative_to(root).as_posix()
                    except ValueError:
                        continue
                    index.setdefault(_java_key(relative), []).append(relative)
            matches = index.get(_java_key(spelling), [])
            if len(matches) == 1:
                canonical = matches[0]
        if canonical is not None:
            for field in ('file', 'file_path', 'path', 'filename'):
                if field in item or field == 'file_path':
                    item[field] = canonical
            start, end = normalized['line_number'], normalized['line_end']
            item['location'] = canonical + (f':{start}' if start is not None else '') + (f'-{end}' if end and end != start else '')
            if original != canonical:
                metadata = normalized.get('raw_json') or '{}'
                try:
                    metadata = json.loads(metadata) if isinstance(metadata, str) else dict(metadata)
                except (ValueError, TypeError):
                    metadata = {'original_raw_json': metadata}
                if not isinstance(metadata, dict):
                    metadata = {'original_raw_json': metadata}
                aliases = metadata.get('source_location_aliases', [])
                aliases = [value for value in aliases if isinstance(value, str)] if isinstance(aliases, list) else []
                metadata['source_location_aliases'] = sorted(set(aliases + [original]))
                item['raw_json'] = json.dumps(metadata, ensure_ascii=False)
        result.append(item)
    return result
