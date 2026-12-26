"""The steps of a job. Each stage owns a job state and a slice of the progress bar.

    now:            indexing (0-100 %)
    with pipeline:  indexing (0-20) -> extracting -> classifying -> storing   (added in a later phase)

A stage is a function run(ctx). It reports ctx.progress(0..1), calls ctx.check_cancel() often, writes notes with
ctx.log(...), and raises JobError("message for the analyst") when something is wrong with the input.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .runner import JobContext


class JobError(Exception):
    """A problem the analyst can understand and act on. Its message is saved as the job's error."""


@dataclass(frozen=True)
class Stage:
    state: str          # the job state shown while this stage runs
    start: int          # progress % when it begins
    end: int            # progress % when it ends
    run: Callable[["JobContext"], None]


CHUNK = 1024 * 1024


def verify_capture_file(ctx: "JobContext") -> None:
    """The stored file must still be the one that was uploaded: present, same size, same SHA-256."""
    path, cap = ctx.capture_path, ctx.capture
    if not path.is_file():
        raise JobError(f"The capture file is missing from the capture folder ({path.name}). "
                       "Delete this capture and upload it again.")
    size = path.stat().st_size
    if size != cap.size_bytes:
        raise JobError(f"The capture file changed on disk since it was uploaded (size {size} instead of "
                       f"{cap.size_bytes} bytes). Delete this capture and upload it again.")
    sha, done = hashlib.sha256(), 0
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK):
            sha.update(chunk)
            done += len(chunk)
            ctx.progress(done / size if size else 1)
            ctx.check_cancel()
    if sha.hexdigest() != cap.sha256:
        raise JobError("The capture file changed on disk since it was uploaded (SHA-256 differs). "
                       "Delete this capture and upload it again.")
    ctx.log(f"File verified: {size} bytes, SHA-256 {cap.sha256}")


def default_stages() -> list[Stage]:
    """Both steps show as "indexing": first the file check (0-10 %), then the packet index (10-100 %).
    The AI pipeline stages (extracting, classifying, storing) are added after these later."""
    from ..packets.indexer import index_capture      # imported here: the indexer imports JobError from this module
    return [Stage("indexing", 0, 10, verify_capture_file), Stage("indexing", 10, 100, index_capture)]
