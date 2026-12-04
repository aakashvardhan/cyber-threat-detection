"""One lock for heavy native (PyTorch / OpenMP) work.

On Windows, PyTorch and the pandas/NumPy libraries can bring their own OpenMP runtimes; when two threads run their
native code at the same time (the live detector, the embedding model for a CISA sync, GNNExplainer), the process can
die with an access violation (0xC0000005) and no Python error. Detection, embedding and GNNExplainer therefore take
this lock, so only one of them runs native code at a time. Each holds it for milliseconds to a few seconds.
"""
from __future__ import annotations

import threading

NATIVE = threading.RLock()
