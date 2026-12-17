"""Install the approved release from an explicitly supplied local archive."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import zipfile

DIGEST = "7bfbfbc82dce604d51c540ecb6279a01b9e5abbb5e828374516be5c239349330"


def model_path():
    return Path(os.environ.get("PRIVACYSPELL_MODEL", Path.home() / ".privacyspell" / DIGEST))


def install(archive):
    path = model_path()
    with open(archive, "rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != DIGEST:
            raise ValueError("Incorrect model ZIP checksum")
        source.seek(0)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.exists():
            raise FileExistsError("Choose a new model directory")
        stage = Path(tempfile.mkdtemp(dir=path.parent))
        try:
            with zipfile.ZipFile(source) as bundle:
                for name in ("model.onnx", "tokenizer.json"):
                    with bundle.open(name) as data, (stage / name).open("xb") as dest:
                        shutil.copyfileobj(data, dest)
            stage.rename(path)
        finally:
            if stage.exists():
                shutil.rmtree(stage)
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    try:
        print("Installed model in", install(parser.parse_args().archive))
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"Setup failed: {exc}\n")
