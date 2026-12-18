"""CPU inference for the pinned GLiNER span export."""
from functools import lru_cache
import re

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from .setup_model import model_path

LABELS = ("person", "organization", "location", "address", "date of birth")
WIDTH = 12
MAX_WORDS = 256
MAX_IDS = 512
OVERLAP = 32
WORD = re.compile(r"\w+(?:[-_]\w+)*|\S")


@lru_cache(maxsize=1)
def _load(path):
    ort.disable_telemetry_events()
    tokenizer = Tokenizer.from_file(str(path / "tokenizer.json"))
    tokenizer.no_truncation()
    tokenizer.no_padding()
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    options.inter_op_num_threads = 1
    options.log_severity_level = 4
    session = ort.InferenceSession(str(path / "model.onnx"), sess_options=options,
                                   providers=["CPUExecutionProvider"])
    session.disable_fallback()
    return tokenizer, session


def _windows(words, tokenizer, prompt):
    start = 0
    while start < len(words):
        end = min(start + MAX_WORDS, len(words))
        while end > start:
            encoded = tokenizer.encode(prompt + [m[0] for m in words[start:end]],
                                       is_pretokenized=True)
            if len(encoded.ids) <= MAX_IDS:
                break
            # Reserve room for the final special token. Drop the whole word
            # crossing the limit and re-encode to verify the resulting size.
            cut = encoded.word_ids[MAX_IDS - 1]
            if cut is None or cut < len(prompt):
                raise ValueError("Invalid tokenizer budget")
            end = min(end - 1, start + cut - len(prompt))
        if end <= start:
            raise ValueError("Single word exceeds the model budget")
        yield start, end, encoded
        if end == len(words):
            break
        start = max(start + 1, end - OVERLAP)


def _predict(session, words, encoded, prompt, labels):
    count = len(words)
    if not 0 < count <= MAX_WORDS or len(encoded.ids) > MAX_IDS or encoded.overflowing:
        raise ValueError("Invalid window size")
    # The model uses the first subtoken per word, numbered from one.
    mask = np.zeros(len(encoded.ids), dtype=np.int64)
    previous = None
    for i, word in enumerate(encoded.word_ids):
        if word is not None and word >= len(prompt) and word != previous:
            mask[i] = word - len(prompt) + 1
        previous = word
    if not np.array_equal(mask[mask != 0], np.arange(1, count + 1)):
        raise ValueError("Incomplete word coverage")
    starts = np.repeat(np.arange(count, dtype=np.int64), WIDTH)
    ends = starts + np.tile(np.arange(WIDTH, dtype=np.int64), count)
    feeds = {
        "input_ids": np.asarray([encoded.ids], dtype=np.int64),
        "attention_mask": np.asarray([encoded.attention_mask], dtype=np.int64),
        "words_mask": mask[None, :],
        "text_lengths": np.array([[count]], dtype=np.int64),
        "span_idx": np.stack((starts, ends), axis=1)[None, :],
        "span_mask": (ends < count)[None, :],
    }
    logits, = session.run(None, feeds)
    if logits.shape != (1, count, WIDTH, len(labels)):
        raise ValueError("Unexpected model result")
    valid = (ends < count).reshape(count, WIDTH)
    if not np.isfinite(logits[0][valid]).all():
        raise ValueError("Invalid scores")
    # A positive logit corresponds to sigmoid probability > 0.5.
    for i, width, label in np.argwhere((logits[0] > 0) & valid[:, :, None]):
        score = float(1 / (1 + np.exp(-logits[0, i, width, label])))
        yield words[i].start(), words[i + width].end(), labels[label], score, "gliner"


def detect(text, labels=LABELS):
    prompt = [part for label in labels for part in ("<<ENT>>", label)] + ["<<SEP>>"]
    tokenizer, session = _load(model_path().resolve())
    words = list(WORD.finditer(text))
    covered = 0
    for start, end, encoded in _windows(words, tokenizer, prompt):
        if not (0 <= start <= covered < end <= len(words)):
            raise ValueError("Missing window coverage")
        yield from _predict(session, words[start:end], encoded, prompt, labels)
        covered = end
    if covered != len(words):
        raise ValueError("Incomplete scan")
