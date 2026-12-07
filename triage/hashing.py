"""File identification: cryptographic hashes and basic metadata."""

import hashlib
import os


def hash_file(path, chunk_size=65536):
    """Return MD5, SHA-1 and SHA-256 digests, streamed in chunks."""
    hashers = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256(),
    }
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            for hasher in hashers.values():
                hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def file_identity(path):
    """Return a dict describing the file: absolute path, size and hashes."""
    stat = os.stat(path)
    return {
        "path": os.path.abspath(path),
        "name": os.path.basename(path),
        "size_bytes": stat.st_size,
        "hashes": hash_file(path),
    }
