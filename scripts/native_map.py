#!/usr/bin/env python3
# WHY: searched archives must never exempt unapproved native members from the link-input audit.
from dataclasses import dataclass
import os
import re


@dataclass(frozen=True)
class Record:
    kind: str
    path: str


def normalise_map_input(path, environment):
    for key, marker in [('sysroot', '<sysroot>'), ('CARGO_TARGET_DIR', '<target>'),
                        ('sdk_root_real', '<sdk>'), ('sdk_root', '<sdk>')]:
        prefix = environment.get(key)
        if prefix:
            path = path.replace(prefix.rstrip('/'), marker)
    path = re.sub(r'(^|\()(?:[^()]*/)?rustc[A-Za-z0-9]+/', r'\1<rustc-tmp>/', path)
    path = re.sub(r'(?<=[A-Za-z0-9_])-[0-9a-f]{16}(?=[./()\-]|$)', '-<hash>', path)
    path = re.sub(r'([A-Za-z_][A-Za-z0-9_]*(?:-<hash>)?)\.[^/()]*?-cgu\.\d+\.rcgu\.o', r'\1.<cgu>.rcgu.o', path)
    path = re.sub(r'(?<=\()[0-9a-f]{16}-', '<hash>-', path)
    return path


def parse_map(text):
    # Apple symbol/literal sections can contain arbitrary binary bytes. Parse
    # framing as bytes; only filesystem paths become text, losslessly. Keep the
    # text interface for excerpt mutations, but never decode a whole map.
    if isinstance(text, str):
        text = os.fsencode(text)
    if not text.strip():
        raise ValueError('empty map')
    records = []
    outputs = []
    if b'# Object files:' in text:
        in_objects = False
        seen_objects = False
        seen_sections = False
        for line in text.splitlines():
            if line.startswith(b'# Path:'):
                outputs.append(os.fsdecode(line.partition(b':')[2].strip()))
            if line == b'# Object files:':
                in_objects = True
                seen_objects = True
                continue
            if line == b'# Sections:' and seen_objects:
                seen_sections = True
            if in_objects and line.startswith(b'#'):
                in_objects = False
            if in_objects and line.strip():
                match = re.fullmatch(rb'\s*\[\s*(\d+)\]\s+(.+?)\s*', line)
                if not match:
                    raise ValueError(f'unparseable Apple object record: {line!r}')
                path = os.fsdecode(match[2])
                if path == 'linker synthesized' and int(match[1]) == 0:
                    records.append(Record('metadata', path))
                elif re.search(r'\.(?:a|rlib)\([^()]+\)$', path) or path.endswith(('.o', '.tbd', '.dylib')):
                    records.append(Record('input', path))
                elif path.endswith(('.a', '.rlib')):
                    records.append(Record('container', path))
                else:
                    raise ValueError('unknown Apple object record: ' + path)
        if not seen_sections:
            raise ValueError('incomplete Apple map: missing # Sections: after # Object files:')
    else:
        if b'Linker script and memory map' not in text:
            raise ValueError('unparseable GNU map: no memory map')
        discarded = False
        included = False
        file_pattern = re.compile(rb'(?<!\S)(?:[^\s()]+\.(?:rlib|a)\([^()]+\)|[^\s()]+\.(?:o|tbd|dylib))(?=\s|$)')
        for line in text.splitlines():
            stripped = line.strip()
            if stripped == b'Discarded input sections':
                discarded, included = True, False
            elif stripped == b'Linker script and memory map':
                discarded, included = False, False
            elif stripped.startswith(b'Archive member included to satisfy reference by file'):
                included = True
            elif stripped.startswith((b'Allocating common symbols', b'Memory Configuration')):
                included = False
            match = re.fullmatch(rb'OUTPUT\((.+?)\s+[^\s()]+\)', stripped)
            if match:
                outputs.append(os.fsdecode(match[1]))
                continue
            if stripped.startswith(b'LOAD '):
                path = os.fsdecode(stripped[5:].strip())
                if path.endswith(('.a', '.rlib')):
                    records.append(Record('container', path))
                elif path.endswith(('.o', '.tbd', '.dylib')) or re.search(r'\.so(?:\.[0-9]+)*$', path):
                    records.append(Record('input', path))
                else:
                    raise ValueError('unparseable GNU LOAD: ' + path)
                continue
            # Inclusion table's indented second line is the referring object, not another input.
            if included and line[:1].isspace():
                continue
            # GNU prints linker-script selectors alongside the memory map.
            # EXCLUDE_FILE(*crtend*.o) names a search pattern, not a linked file.
            if stripped.startswith(b'*('):
                continue
            matches = file_pattern.findall(line)
            if (b'(' in stripped and re.search(rb'\.(?:a|rlib)\(', stripped) and not matches):
                raise ValueError(f'malformed archive member: {line!r}')
            for path in matches:
                if not discarded:
                    records.append(Record('input', os.fsdecode(path)))
    if not outputs or len(set(outputs)) != 1:
        raise ValueError('missing or ambiguous linker output record')
    if not records:
        raise ValueError('map has no file records')
    return outputs[0], records


def read_baseline(path):
    entries = {}
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        kind, value = line.split(' ', 1)
        if kind not in {'C', 'T', 'N', 'S'} or not value or value in entries:
            raise ValueError('invalid native baseline entry: ' + line)
        entries[value] = kind
    if not entries:
        raise ValueError('native baseline has no entries from genuine linker maps')
    return entries


def classify(records, environment, crate_names, std_names, baseline, target):
    failures = []
    rust_inputs = 0
    unique = {Record(r.kind, normalise_map_input(r.path, environment)) for r in records}
    for record in sorted(unique, key=lambda r: (r.kind, r.path)):
        path = record.path
        if record.kind not in {'metadata', 'container', 'input'}:
            failures.append(path)
            continue
        if record.kind == 'metadata':
            if path != 'linker synthesized':
                failures.append(path)
            continue
        archive, sep, member = path.partition('(')
        member = member[:-1] if sep else ''
        name = archive.rsplit('/', 1)[-1]
        rlib = re.fullmatch(r'lib(.+?)-<hash>\.rlib', name)
        approved_crate = bool(rlib and rlib[1] in crate_names | std_names)
        if record.kind == 'container' and approved_crate:
            continue
        if record.kind == 'input':
            obj = member if sep else name
            compiled = re.split(r'-<hash>|\.', obj)[0]
            if obj.endswith('.rcgu.o') and compiled in crate_names | std_names:
                # A member's crate must also agree with its enclosing rlib.
                if not sep or (approved_crate and compiled == rlib[1]):
                    rust_inputs += 1
                    continue
        kind = baseline.get(path)
        # Only chosen musl libc has an archive-wide exemption, never arbitrary archives.
        if kind is None and sep and archive.endswith('/libc.a') and baseline.get(archive) == 'T':
            kind = 'T'
        if kind == 'S' and target != 'macos-arm64':
            kind = None
        if kind is None:
            failures.append(path)
    if rust_inputs == 0:
        failures.append('zero R inputs')
    return failures
