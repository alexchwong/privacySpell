"""Verify the immutable detection benchmark before executing it."""
from hashlib import sha256
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parent / 'benchmark' / 'v1'
DIGEST = '11e0629083210baa276da10b870971792621000f19b55a4a437bb146b5c00df8'


def measure():
    manifest = (ROOT / 'SHA256SUMS').read_bytes()
    if sha256(manifest).hexdigest() != DIGEST:
        raise ValueError("Benchmark v1 manifest changed")
    for line in manifest.decode().splitlines():
        expected, name = line.split()
        if sha256((ROOT / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"Benchmark v1 changed: {name}")
    runpy.run_path(str(ROOT / 'run.py'), run_name='__main__')


if __name__ == '__main__':
    measure()
