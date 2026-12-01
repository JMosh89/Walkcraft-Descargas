"""Reproduce the already signed release, retaining the exact Android signatures."""
import argparse
from hashlib import sha256
import io
import json
import lzma
from pathlib import Path
import struct
import sys
from tempfile import NamedTemporaryFile
from zipfile import ZipFile
import zlib


def raw_member(reader, entry):
    reader.seek(entry.header_offset)
    header = reader.read(30)
    if header[:4] != b'PK\x03\x04':
        raise ValueError(f'Invalid ZIP member header for {entry.filename}')
    name_size, extra_size = struct.unpack_from('<HH', header, 26)
    reader.seek(name_size + extra_size, io.SEEK_CUR)
    return reader.read(entry.compress_size)


def encode_deflate(content, level):
    compressor = zlib.compressobj(level=level, wbits=-15)
    return compressor.compress(content) + compressor.flush()


def recover(raw, source, src_entries, member):
    name, _, size, method, raw_hash, required = member
    entry = src_entries.get(name)
    if entry is None:
        return None, {'name': name, 'neededCompressedSha256': required, 'neededContentSha256': raw_hash, 'size': size, 'reason': 'absent'}
    compressed = raw_member(raw, entry)
    compressed_hash = sha256(compressed).hexdigest()
    if compressed_hash == required and len(compressed) == size:
        return compressed, None
    content = source.read(entry)
    actual_hash = sha256(content).hexdigest()
    if actual_hash == raw_hash:
        candidates = (content,) if method == 0 else (encode_deflate(content, level) for level in (6,9,1,5,7,4,8,3,2)) if method == 8 else ()
        for candidate in candidates:
            if len(candidate) == size and sha256(candidate).hexdigest() == required:
                return candidate, None
    return None, {'name': name, 'neededCompressedSha256': required, 'neededContentSha256': raw_hash, 'size': size, 'baseCompressedSha256': compressed_hash, 'baseContentSha256': actual_hash, 'reason': 'content-or-encoding'}


def exact_read(reader, length):
    data = reader.read(length)
    if len(data) != length:
        raise ValueError('Truncated recipe')
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', type=Path)
    parser.add_argument('recipe', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--missing-json', type=Path)
    args = parser.parse_args()
    missing = []
    with lzma.open(args.recipe, 'rb') as recipe:
        if exact_read(recipe, 8) != b'WCRZIP1\n':
            raise ValueError('Unknown recipe')
        meta_length, layout_length = struct.unpack('<QQ', exact_read(recipe, 16))
        meta = json.loads(exact_read(recipe, meta_length))
        layout = io.BytesIO(exact_read(recipe, layout_length))
        with ZipFile(args.base) as source, args.base.open('rb') as raw, NamedTemporaryFile(dir=args.output.parent, delete=False) as out:
            tmp = Path(out.name)
            digest = sha256()
            written = 0
            def emit(block):
                nonlocal written
                written += len(block)
                digest.update(block)
                out.write(block)
            entries = {entry.filename: entry for entry in source.infolist()}
            try:
                for member in meta['members']:
                    name, gap, size, method, raw_hash, compressed_hash = member
                    emit(exact_read(layout, gap))
                    if name in meta['literalNames']:
                        data = exact_read(recipe, size)
                        if sha256(data).hexdigest() != compressed_hash:
                            raise ValueError('Damaged literal ' + name)
                    else:
                        data, problem = recover(raw, source, entries, member)
                        if problem:
                            missing.append(problem)
                            continue
                    emit(data)
                emit(layout.read())
                if recipe.read(1):
                    raise ValueError('Extra bytes in recipe')
                out.close()
                if args.missing_json:
                    args.missing_json.write_text(json.dumps(missing, indent=2) + '\n')
                if missing:
                    for problem in missing:
                        print('MISSING ' + json.dumps(problem, ensure_ascii=True), file=sys.stderr)
                    raise ValueError(f'{len(missing)} missing or different base entries')
                if digest.hexdigest() != meta['sha256'] or written != meta['size']:
                    raise ValueError('Final APK verification failed')
                tmp.replace(args.output)
                print(f'Walkcraft APK verified, {written} bytes, SHA-256 {digest.hexdigest()}')
            finally:
                tmp.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
