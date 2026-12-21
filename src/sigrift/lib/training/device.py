"""Training device and mixed-precision selection.

``auto`` picks CUDA first, then Apple's Metal backend (MPS), then the CPU.
Mixed precision (fp16 autocast plus a gradient scaler) runs on CUDA and
MPS; the CPU trains in plain fp32, as it always has.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import torch

DEVICE_CHOICES = ("auto", "cuda", "mps", "cpu")

# Data workers per training process. v0.2.0 used 4 everywhere, and the
# automatic count never goes below that.
DEFAULT_NUM_WORKERS = 4

# Upper bounds for the automatic count. Each worker is a full Python
# process with torch and scipy loaded. A CUDA GPU can take what 16 workers
# make; on Apple silicon the GPU, not the data, sets the pace, and more
# workers only cost memory.
MAX_AUTO_WORKERS = {"cuda": 16, "mps": 6}


def mps_available() -> bool:
    """Whether this torch build can train on Apple's Metal backend."""
    backend = getattr(torch.backends, "mps", None)
    return bool(backend is not None and backend.is_available())


def resolve_device(preference: str = "auto", local_rank: int = 0) -> torch.device:
    """Return the training device for *preference*.

    ``auto`` uses CUDA when torch can see a GPU, then MPS, then the CPU.
    An explicit ``cuda`` or ``mps`` that is not available raises
    ``RuntimeError`` instead of silently training on the CPU.
    """
    if preference not in DEVICE_CHOICES:
        raise ValueError(
            f"unknown device {preference!r}; choose one of {', '.join(DEVICE_CHOICES)}"
        )
    if preference in ("auto", "cuda") and torch.cuda.is_available():
        return torch.device(f"cuda:{local_rank}")
    if preference == "cuda":
        raise RuntimeError("CUDA was requested but torch cannot see a CUDA GPU")
    if preference in ("auto", "mps") and mps_available():
        return torch.device("mps")
    if preference == "mps":
        raise RuntimeError(
            "MPS was requested but is not available: it needs Apple silicon, "
            "macOS 12.3 or later and a torch build with MPS support"
        )
    return torch.device("cpu")


@dataclass(frozen=True)
class AmpSettings:
    """How to run autocast and the gradient scaler on one device."""

    enabled: bool
    device_type: str
    dtype: torch.dtype | None
    use_scaler: bool


def amp_settings(device: torch.device, requested: bool) -> AmpSettings:
    """Mixed-precision settings for *device* when *requested* is true.

    CUDA and MPS get fp16 autocast with a gradient scaler. Everything else
    runs in fp32 with both turned off, so no "CUDA is not available"
    warning is printed on a CPU run.
    """
    if requested and device.type in ("cuda", "mps"):
        return AmpSettings(True, device.type, torch.float16, True)
    return AmpSettings(False, "cpu", None, False)


def usable_cpu_count() -> int:
    """CPUs this process may run on.

    Honours CPU affinity (``taskset``, ``docker --cpuset-cpus``, Slurm), which
    ``os.cpu_count()`` ignores. A CPU quota such as ``docker --cpus`` is not
    visible here; pass ``--num-workers`` in that case.
    """
    process_cpu_count = getattr(os, "process_cpu_count", None)  # Python 3.13+
    if process_cpu_count is not None:
        count = process_cpu_count()
        if count:
            return count
    sched_getaffinity = getattr(os, "sched_getaffinity", None)
    if sched_getaffinity is not None:
        try:
            return len(sched_getaffinity(0)) or 1
        except OSError:
            pass
    return os.cpu_count() or 1


def local_process_count() -> int:
    """Training processes on this host: torchrun's ``LOCAL_WORLD_SIZE``, else 1."""
    try:
        return max(1, int(os.environ.get("LOCAL_WORLD_SIZE", "1")))
    except ValueError:
        return 1


def auto_num_workers(
    device: torch.device,
    cpu_count: int | None = None,
    local_processes: int | None = None,
) -> int:
    """Default number of training data workers for one process on *device*.

    Training data is synthesised on the CPU, about 1 ms per window, so an
    accelerator needs several workers to stay busy. The usable cores are
    shared out between the training processes on this host, and each
    process takes its share less two, between ``DEFAULT_NUM_WORKERS`` and
    the device's cap in ``MAX_AUTO_WORKERS``. A CPU run keeps
    ``DEFAULT_NUM_WORKERS``, because the workers compete with the forward
    and backward pass for the same cores.
    """
    cap = MAX_AUTO_WORKERS.get(device.type)
    if cap is None:
        return DEFAULT_NUM_WORKERS
    cores = cpu_count if cpu_count is not None else usable_cpu_count()
    processes = (
        local_processes if local_processes is not None else local_process_count()
    )
    share = cores // max(processes, 1)
    return max(DEFAULT_NUM_WORKERS, min(share - 2, cap))
