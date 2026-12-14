"""Training device selection (CUDA, then MPS, then CPU) and the data loader.

Covers ``sigrift.lib.training.device``, the Trainer's per-device mixed
precision and DataLoader options, the dataset's whole-batch split between
workers, worker shutdown, the metrics now summed on the device,
checkpoints of a DDP-wrapped model, the mixup alpha choice, and the
training script's process, device and resume helpers. The one test that
needs Apple's Metal backend skips elsewhere.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
import warnings
from pathlib import Path

import pytest
import torch
import torch.nn as nn
from torch.utils.data import IterableDataset

from sigrift.lib.config import TrainingConfig
from sigrift.lib.taxonomy import CLASSES, CLASS_TO_FAMILY
from sigrift.lib.training import device as device_mod
from sigrift.lib.training.device import (
    amp_settings,
    auto_num_workers,
    local_process_count,
    mps_available,
    resolve_device,
    usable_cpu_count,
)
from sigrift.lib.training.mixup import family_aware_mixup, qam_apsk_count

ROOT = Path(__file__).resolve().parents[2]
NUM = 5
SAMPLES = 16


# ---------------------------------------------------------------------------
# Device and mixed-precision choice
# ---------------------------------------------------------------------------


def _fake_backends(monkeypatch, *, cuda: bool, mps: bool) -> None:
    monkeypatch.setattr(torch.cuda, "is_available", lambda: cuda)
    monkeypatch.setattr(device_mod, "mps_available", lambda: mps)


@pytest.mark.parametrize(
    ("cuda", "mps", "expected"),
    [(True, True, "cuda:1"), (False, True, "mps"), (False, False, "cpu")],
)
def test_auto_prefers_cuda_then_mps_then_cpu(monkeypatch, cuda, mps, expected):
    _fake_backends(monkeypatch, cuda=cuda, mps=mps)
    assert resolve_device("auto", local_rank=1) == torch.device(expected)


def test_explicit_choice_is_honoured_or_refused(monkeypatch):
    _fake_backends(monkeypatch, cuda=True, mps=True)
    assert resolve_device("mps") == torch.device("mps")
    assert resolve_device("cpu") == torch.device("cpu")
    _fake_backends(monkeypatch, cuda=False, mps=False)
    with pytest.raises(RuntimeError, match="CUDA"):
        resolve_device("cuda")
    with pytest.raises(RuntimeError, match="MPS"):
        resolve_device("mps")
    with pytest.raises(ValueError, match="unknown device"):
        resolve_device("tpu")


def test_amp_runs_fp16_with_a_scaler_on_cuda_and_mps_only():
    for kind in ("cuda", "mps"):
        amp = amp_settings(torch.device(kind), requested=True)
        assert (amp.enabled, amp.device_type, amp.dtype, amp.use_scaler) == (
            True,
            kind,
            torch.float16,
            True,
        )
        assert not amp_settings(torch.device(kind), requested=False).enabled
    cpu = amp_settings(torch.device("cpu"), requested=True)
    assert (cpu.enabled, cpu.device_type, cpu.use_scaler) == (False, "cpu", False)


@pytest.mark.parametrize(
    ("kind", "cores", "processes", "expected"),
    [
        ("cpu", 64, 1, 4),  # the CPU keeps v0.2.0's 4
        ("cuda", 64, 1, 16),  # cores less two, capped at 16
        ("cuda", 12, 1, 10),
        ("cuda", 16, 2, 6),  # two torchrun ranks share the cores
        ("cuda", 64, 8, 6),
        ("cuda", 4, 1, 4),  # never below v0.2.0's 4
        ("cuda", 1, 1, 4),
        ("mps", 18, 1, 6),  # the GPU sets the pace on Apple silicon
        ("mps", 8, 1, 6),
    ],
)
def test_auto_worker_count(kind, cores, processes, expected):
    device = torch.device(kind)
    assert (
        auto_num_workers(device, cpu_count=cores, local_processes=processes) == expected
    )


def test_auto_worker_count_reads_the_cpu_affinity_and_local_ranks(monkeypatch):
    monkeypatch.setattr(device_mod.os, "process_cpu_count", lambda: 3, raising=False)
    assert usable_cpu_count() == 3
    monkeypatch.delattr(device_mod.os, "process_cpu_count", raising=False)
    monkeypatch.setattr(
        device_mod.os, "sched_getaffinity", lambda pid: {0, 1}, raising=False
    )
    monkeypatch.setattr(device_mod.os, "cpu_count", lambda: 64)
    assert usable_cpu_count() == 2

    monkeypatch.setattr(device_mod.os, "sched_getaffinity", lambda pid: set(range(32)))
    monkeypatch.setenv("LOCAL_WORLD_SIZE", "2")
    assert local_process_count() == 2
    assert auto_num_workers(torch.device("cuda")) == 14
    monkeypatch.setenv("LOCAL_WORLD_SIZE", "not a number")
    assert local_process_count() == 1


# ---------------------------------------------------------------------------
# Trainer
# ---------------------------------------------------------------------------


class _Labelled(IterableDataset):
    """Yields ``(x, y)`` where ``x[0, 0]`` holds the class the model will predict."""

    def __init__(self, pairs: list[tuple[int, int]]) -> None:
        self.pairs = pairs

    def __iter__(self):
        for predicted, label in self.pairs:
            x = torch.zeros(2, SAMPLES)
            x[0, 0] = float(predicted)
            yield x, label


class _Sized(_Labelled):
    """``_Labelled`` that reports its length, as ``OnTheFlySignalDataset`` does."""

    def __len__(self) -> int:
        return len(self.pairs)


class _ReadsClass(nn.Module):
    """Predicts the class index stored in ``x[:, 0, 0]``."""

    def __init__(self) -> None:
        super().__init__()
        self.bias = nn.Parameter(torch.zeros(NUM))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        chosen = x[:, 0, 0].round().long().clamp(0, NUM - 1)
        return nn.functional.one_hot(chosen, NUM).float() * 20.0 + self.bias


class _Recorder(_ReadsClass):
    """``_ReadsClass`` that records whether autocast was on for each batch,
    and the size of every training batch."""

    def __init__(self) -> None:
        super().__init__()
        self.autocast: list[bool] = []
        self.train_batches: list[int] = []

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        self.autocast.append(torch.is_autocast_enabled(x.device.type))
        if self.training:
            self.train_batches.append(x.shape[0])
        return super().forward(x)


class _Wrapped(nn.Module):
    """Stands in for DistributedDataParallel: the model sits in ``.module``."""

    def __init__(self, module: nn.Module) -> None:
        super().__init__()
        self.module = module

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.module(x)


def _trainer(pairs, *, device="cpu", dataset=_Labelled, model=None, **overrides):
    from sigrift.lib.training.trainer import Trainer

    options = dict(
        batch_size=4,
        num_workers=0,
        mixed_precision=True,
        pin_memory=True,
        mixup_alpha=0.0,
        mixup_qam_alpha=0.0,
    )
    options.update(overrides)
    return Trainer(
        model=model if model is not None else _ReadsClass(),
        train_dataset=dataset(pairs),
        val_dataset=dataset(pairs),
        config=TrainingConfig(**options),
        device=torch.device(device),
        classes=CLASSES[:NUM],
        hierarchical=False,
    )


def test_cpu_trainer_trains_in_fp32_without_cuda_warnings():
    model = _Recorder()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        trainer = _trainer([(0, 0), (1, 1)], model=model)
        trainer.train_epoch(epoch=1)
        trainer.validate()
    assert not trainer._amp.enabled
    assert not trainer.scaler.is_enabled()
    assert model.autocast == [False, False]
    # v0.2.0 asked for CUDA autocast and a CUDA scaler, which warned here.
    messages = [str(w.message) for w in caught]
    assert not [m for m in messages if "CUDA" in m or "autocast" in m.lower()], messages


def test_loader_options_per_device():
    trainer = _trainer([(0, 0)], num_workers=6, prefetch_factor=3)
    assert trainer.train_loader.num_workers == 6
    assert trainer.val_loader.num_workers == 3
    assert trainer.train_loader.persistent_workers is True
    assert trainer.train_loader.prefetch_factor == 3
    # pin_memory is asked for, but only CUDA uses it.
    assert trainer.train_loader.pin_memory is False
    trainer.device = torch.device("cuda")
    assert trainer._loader_options(None, 2)["pin_memory"] is True
    trainer.device = torch.device("mps")
    assert trainer._loader_options(None, 2)["pin_memory"] is False
    assert "persistent_workers" not in trainer._loader_options(None, 0)
    assert "prefetch_factor" not in trainer._loader_options(None, 0)
    # Nothing is dropped.
    assert trainer.train_loader.drop_last is False
    # No workers means none for validation either.
    assert _trainer([(0, 0)], num_workers=0).val_loader.num_workers == 0
    assert _trainer([(0, 0)], num_workers=1).val_loader.num_workers == 1


@pytest.mark.parametrize(
    ("samples", "workers", "train", "val"),
    [
        (40, 6, 6, 3),  # enough for a full batch per worker
        (10, 6, 2, 2),  # 2 full batches: 2 workers
        (6, 6, 1, 1),  # 1 full batch: 1 worker
        (3, 6, 1, 1),  # less than a batch: 1 worker
    ],
)
def test_sized_iterable_dataset_gives_each_worker_a_full_batch(
    samples, workers, train, val
):
    trainer = _trainer([(0, 0)] * samples, dataset=_Sized, num_workers=workers)
    assert trainer.train_loader.num_workers == train
    assert trainer.val_loader.num_workers == val
    assert trainer.train_loader.drop_last is False


def _signals(samples: int, **options):
    from sigrift.lib.training.dataset import OnTheFlySignalDataset

    return OnTheFlySignalDataset(
        classes=["bpsk", "qpsk"],
        samples_per_epoch=samples,
        input_samples=512,
        **options,
    )


@pytest.mark.parametrize("samples", [0, 1, 7, 18, 1000, 1003])
@pytest.mark.parametrize("batch_size", [None, 1, 4, 256])
@pytest.mark.parametrize("workers", [1, 3, 16])
def test_dataset_splits_every_sample_between_workers_in_whole_batches(
    samples, batch_size, workers
):
    dataset = _signals(samples, batch_size=batch_size)
    assert len(dataset) == samples
    bounds = [dataset.worker_bounds(i, workers) for i in range(workers)]
    # Contiguous shares that cover every sample once.
    assert bounds[0][0] == 0 and bounds[-1][1] == samples
    assert all(a[1] == b[0] for a, b in zip(bounds, bounds[1:]))
    unit = batch_size or 1
    shares = [end - start for start, end in bounds]
    # Only the share that ends the epoch may end in a short batch, so the
    # workers together make the same batches as one process would.
    assert all(
        share % unit == 0 for share, (_, end) in zip(shares, bounds) if end != samples
    )
    batches = [-(-share // unit) for share in shares]
    assert sum(batches) == -(-samples // unit)
    assert max(batches) - min(batches) <= 1


# Starts persistent DataLoader workers twice (spawn on macOS): about 13 to
# 23 s alone here, beyond the suite's 30 s default under a loaded -n run.
@pytest.mark.timeout(120)
def test_workers_split_the_epoch_in_whole_batches_and_close_promptly():
    from sigrift.lib.training.trainer import Trainer

    model = _Recorder()
    train, val = _signals(18, seed=1), _signals(18, seed=2)
    trainer = Trainer(
        model=model,
        train_dataset=train,
        val_dataset=val,
        config=TrainingConfig(
            batch_size=4, num_workers=3, mixup_alpha=0.0, mixup_qam_alpha=0.0
        ),
        device=torch.device("cpu"),
        classes=CLASSES[:NUM],
        hierarchical=False,
    )
    assert train.batch_size == 4 and val.batch_size == 4  # set by the Trainer
    assert (trainer.train_loader.num_workers, trainer.val_loader.num_workers) == (3, 1)

    # 18 samples in batches of 4 over 3 workers: 2 + 2 + 1 batches and one
    # short batch per epoch, not one per worker.
    trainer.train_epoch(epoch=1)
    assert sorted(model.train_batches) == [2, 4, 4, 4, 4]
    trainer.validate()

    alive_at_shutdown = []
    for loader in (trainer.train_loader, trainer.val_loader):
        iterator = loader._iterator
        assert iterator is not None  # persistent workers

        def spy(iterator=iterator, shutdown=iterator._shutdown_workers):
            alive_at_shutdown.append([w.is_alive() for w in iterator._workers])
            shutdown()

        iterator._shutdown_workers = spy
    started = time.monotonic()
    trainer.close()
    elapsed = time.monotonic() - started
    # Every worker was stopped and reaped before DataLoader's own shutdown
    # began, which on macOS waits 5 s for each live one (20 s here).
    assert alive_at_shutdown[:2] == [[False] * 3, [False]]
    if sys.platform == "darwin":
        assert elapsed < 10.0
    assert (
        trainer.train_loader._iterator is None and trainer.val_loader._iterator is None
    )

    model.train_batches.clear()
    trainer.train_epoch(epoch=2)  # the loader starts new workers
    assert sorted(model.train_batches) == [2, 4, 4, 4, 4]
    trainer.close()


def test_close_leaves_a_pin_memory_iterator_to_dataloader():
    from sigrift.lib.training.trainer import _stop_workers

    class _Iterator:
        _pin_memory = True
        _workers = [object()]
        _index_queues = [object()]
        _workers_done_event = object()

    _stop_workers(_Iterator())  # would fail on these stand-ins if it went on


def test_an_epoch_without_batches_is_logged(caplog):
    trainer = _trainer([], dataset=_Sized)
    with caplog.at_level(logging.WARNING, logger="sigrift.lib.training.trainer"):
        trainer.train_epoch(epoch=3)
    assert "Epoch 3 had no training batches" in caplog.text


def test_validate_matches_the_per_label_reference():
    # (predicted, label): class 0 2/4 right, class 1 0/1, class 2 1/1, 3 and 4
    # unseen. Label -100 (cross-entropy's ignore index) counts as a miss in
    # the total but in no class.
    pairs = [(0, 0), (0, 0), (1, 0), (2, 1), (2, 2), (3, 0), (0, -100)]
    trainer = _trainer(pairs)
    metrics = trainer.validate()
    labels = [y for _, y in pairs]
    hits = [p == y for p, y in pairs]
    assert metrics["accuracy"] == pytest.approx(sum(hits) / len(pairs))
    per_class = metrics["per_class_accuracy"]
    assert per_class[CLASSES[0]] == pytest.approx(2 / 4)
    for idx, name in enumerate(CLASSES[:NUM]):
        seen = [h for h, y in zip(hits, labels) if y == idx]
        assert per_class[name] == pytest.approx(sum(seen) / len(seen) if seen else 0.0)
    assert metrics["loss"] == metrics["loss"]  # finite, not NaN


def test_train_epoch_reports_python_floats():
    pairs = [(i % NUM, i % NUM) for i in range(10)]
    trainer = _trainer(pairs)
    metrics = trainer.train_epoch(epoch=1)
    assert isinstance(metrics["loss"], float) and isinstance(metrics["accuracy"], float)
    assert metrics["accuracy"] == pytest.approx(1.0)
    assert 0.0 <= metrics["loss"] < 10.0


def test_empty_scaler_state_loads_into_an_enabled_scaler(tmp_path):
    from torch.amp import GradScaler

    saved = _trainer([(0, 0)])
    path = tmp_path / "cpu.pth"
    saved.save_checkpoint(path, epoch=1, metrics={})
    assert torch.load(path, weights_only=True)["scaler_state_dict"] == {}

    resumed = _trainer([(0, 0)])
    resumed.scaler = GradScaler("cpu", enabled=True)
    resumed.load_checkpoint(path)  # used to raise: "source state dict is empty"
    assert resumed.scaler.get_scale() == 65536.0


def test_checkpoint_of_a_ddp_wrapped_model_loads_into_a_bare_model(tmp_path):
    from sigrift.lib.training.trainer import strip_module_prefix

    wrapped = _trainer([(0, 0)], model=_Wrapped(_ReadsClass()))
    with torch.no_grad():
        wrapped.model.module.bias.fill_(0.5)
    path = tmp_path / "ddp.pth"
    wrapped.save_checkpoint(path, epoch=5, metrics={})
    state = torch.load(path, weights_only=True)["model_state_dict"]
    assert list(state) == ["bias"]  # no "module." prefix

    bare = _ReadsClass()
    bare.load_state_dict(state)  # what the training script's --resume does
    assert torch.equal(bare.bias, torch.full((NUM,), 0.5))
    again = _trainer([(0, 0)], model=_Wrapped(_ReadsClass()))
    again.load_checkpoint(path)
    assert torch.equal(again.model.module.bias, torch.full((NUM,), 0.5))

    # v0.2.0 saved the prefix; those checkpoints load too.
    checkpoint = torch.load(path, weights_only=True)
    checkpoint["model_state_dict"] = {"module.bias": torch.full((NUM,), 0.25)}
    torch.save(checkpoint, tmp_path / "v020.pth")
    plain = _trainer([(0, 0)])
    plain.load_checkpoint(tmp_path / "v020.pth")
    assert torch.equal(plain.model.bias, torch.full((NUM,), 0.25))
    assert list(strip_module_prefix({"module.bias": 1})) == ["bias"]
    assert strip_module_prefix({"bias": 1}) == {"bias": 1}


@pytest.mark.skipif(not mps_available(), reason="needs Apple's Metal (MPS) backend")
def test_mps_trains_with_fp16_and_exports_from_a_cpu_copy(tmp_path):
    pairs = [(i % NUM, i % NUM) for i in range(8)]
    model = _Recorder()
    trainer = _trainer(pairs, device="mps", model=model)
    assert trainer._amp.enabled and trainer._amp.device_type == "mps"
    assert trainer.scaler.is_enabled()
    assert trainer.train_epoch(epoch=1)["accuracy"] == pytest.approx(1.0)
    assert trainer.validate()["accuracy"] == pytest.approx(1.0)
    assert model.autocast == [True] * 4  # 2 training and 2 validation batches

    code = r"""
import runpy, sys
from pathlib import Path
import torch
root, destination = map(Path, sys.argv[1:])
scope = runpy.run_path(str(root / "training/train_open_default.py"))
traced = []
real_export = torch.onnx.export
def spy(model, args, *rest, **options):
    traced.append((next(model.parameters()).device.type, args.device.type))
    return real_export(model, args, *rest, **options)
torch.onnx.export = spy
model = scope["EdgeRFClassifier"](num_classes=16, input_samples=128).to("mps")
scope["_export_onnx"](model, destination, input_samples=128)
assert traced == [("cpu", "cpu")], traced  # a CPU copy and a CPU input
assert next(model.parameters()).device.type == "mps" and not model.training
assert destination.stat().st_size > 0
"""
    result = subprocess.run(
        [sys.executable, "-c", code, str(ROOT), str(tmp_path / "mps.onnx")],
        cwd=ROOT,
        env=dict(os.environ, PYTHONPATH=str(ROOT / "src")),
        capture_output=True,
        text=True,
        timeout=25,
    )
    assert result.returncode == 0, result.stdout + result.stderr


# ---------------------------------------------------------------------------
# Mixup label count
# ---------------------------------------------------------------------------


def _reference_count(labels: list[int], classes: list[str]) -> int:
    return sum(
        1
        for idx in labels
        if 0 <= idx < len(classes)
        and CLASS_TO_FAMILY.get(classes[idx], "") in ("QAM", "APSK")
    )


def test_qam_apsk_count_matches_the_per_label_rule():
    generator = torch.Generator().manual_seed(7)
    for _ in range(20):
        labels = torch.randint(-110, len(CLASSES) + 5, (64,), generator=generator)
        assert qam_apsk_count(labels, CLASSES) == _reference_count(
            labels.tolist(), CLASSES
        )
    assert qam_apsk_count(torch.tensor([-1, -60, -100]), CLASSES) == 0
    assert qam_apsk_count(torch.tensor([], dtype=torch.long), CLASSES) == 0


def test_qam_apsk_count_sees_classes_registered_later(monkeypatch):
    from sigrift.lib import taxonomy

    classes = ["made_up_qam"]
    assert qam_apsk_count(torch.tensor([0, 0]), classes) == 0
    monkeypatch.setitem(taxonomy.CLASS_TO_FAMILY, "made_up_qam", "QAM")
    assert qam_apsk_count(torch.tensor([0, 0]), classes) == 2


def test_mixup_uses_the_lower_alpha_for_qam_heavy_batches():
    import numpy as np

    qam = [
        i for i, c in enumerate(CLASSES) if CLASS_TO_FAMILY.get(c) in ("QAM", "APSK")
    ]
    other = [
        i
        for i, c in enumerate(CLASSES)
        if CLASS_TO_FAMILY.get(c) not in ("QAM", "APSK")
    ]
    x = torch.randn(8, 2, SAMPLES)

    def lam(y, y_host=None):
        return family_aware_mixup(
            x,
            y,
            alpha=0.4,
            qam_apsk_alpha=0.05,
            rng=np.random.RandomState(3),
            y_host=y_host,
        )[3]

    low = np.random.RandomState(3).beta(0.05, 0.05)
    high = np.random.RandomState(3).beta(0.4, 0.4)
    assert low != high
    qam_heavy = torch.tensor(qam[:6] + other[:2])
    other_heavy = torch.tensor(qam[:2] + other[:6])
    assert lam(qam_heavy) == low
    assert lam(other_heavy) == high
    # The alpha choice reads y_host when it is given.
    assert lam(other_heavy, y_host=qam_heavy) == low
    assert lam(qam_heavy, y_host=other_heavy) == high


# ---------------------------------------------------------------------------
# Training script: processes, devices, resume
# ---------------------------------------------------------------------------


@pytest.mark.timeout(120)  # a child Python process that loads torch
def test_training_script_process_device_and_resume_helpers():
    # Loading the script registers the open taxonomy globally; keep that in
    # a child process, as the ONNX contract test does.
    code = r"""
import os, runpy, sys
from pathlib import Path
import torch
import torch.distributed as dist
scope = runpy.run_path(str(Path(sys.argv[1]) / "training/train_open_default.py"))
pref = scope["_ddp_device_preference"]
torch.cuda.is_available = lambda: False
assert pref("auto") == "cpu" and pref("cpu") == "cpu"
for refused in ("mps", "cuda"):
    try:
        pref(refused)
    except SystemExit as exc:
        assert refused in str(exc)
    else:
        raise AssertionError(refused + " was not refused")
torch.cuda.is_available = lambda: True
assert pref("auto") == "cuda" and pref("cuda") == "cuda"

calls = []
dist.init_process_group = lambda backend, init_method: calls.append(("init", backend))
torch.cuda.set_device = lambda rank: calls.append(("set_device", rank))
setup = scope["_setup_ddp"]
os.environ.update(RANK="1", LOCAL_RANK="1", WORLD_SIZE="2")
assert setup("cpu") == (1, 1, 2) and calls == [("init", "gloo")]
calls.clear()
assert setup("cuda") == (1, 1, 2) and calls == [("init", "nccl"), ("set_device", 1)]
del os.environ["RANK"]
assert setup("cuda") == (0, 0, 1)

# One process unless torchrun set RANK, so --device mps works on its own.
process_setup = scope["_process_setup"]
calls.clear()
assert process_setup("mps", False) == ("mps", 0, 0, 1) and calls == []
os.environ["RANK"] = "1"
torch.cuda.is_available = lambda: False
assert process_setup("auto", False) == ("cpu", 1, 1, 2) and calls == [("init", "gloo")]
calls.clear()
assert process_setup("mps", True) == ("mps", 0, 0, 1) and calls == []  # --single-gpu
try:
    process_setup("mps", False)
except SystemExit:
    pass
else:
    raise AssertionError("mps under torchrun was not refused")
del os.environ["RANK"]

# The script's dataset reports its length and takes the batch size.
collapsed = scope["CollapsedDataset"](37, 64, (0.0, 10.0))
assert len(collapsed) == 37
collapsed.set_batch_size(8)
assert collapsed._inner.batch_size == 8

# --resume loads v0.2.0's checkpoints of a DDP run ("module." prefix).
model = torch.nn.Linear(2, 1)
weights = {"module.weight": torch.full((1, 2), 3.0), "module.bias": torch.zeros(1)}
scope["_load_resume_weights"](model, {"model_state_dict": weights})
assert torch.equal(model.weight.detach(), torch.full((1, 2), 3.0))

# Resuming skips the empty scaler state a CPU run saves.
from types import SimpleNamespace
from torch.amp import GradScaler
optimizer = torch.optim.SGD(model.parameters(), lr=0.1)
trainer = SimpleNamespace(
    optimizer=optimizer,
    scheduler=torch.optim.lr_scheduler.StepLR(optimizer, 1),
    scaler=GradScaler("cpu", enabled=True),
    _best_val_acc=0.0,
)
saved = {
    "optimizer_state_dict": optimizer.state_dict(),
    "scheduler_state_dict": trainer.scheduler.state_dict(),
    "scaler_state_dict": {},
    "best_val_acc": 0.5,
    "epoch": 7,
}
assert scope["_restore_training_state"](trainer, saved) == 7
assert trainer._best_val_acc == 0.5 and trainer.scaler.get_scale() == 65536.0

# The data workers are stopped however fit() ends.
class Fails:
    closed = False
    def fit(self, **options):
        raise RuntimeError("out of memory")
    def close(self):
        self.closed = True
failing = Fails()
try:
    scope["_fit_then_close"](failing, num_epochs=1)
except RuntimeError:
    pass
else:
    raise AssertionError("the error was swallowed")
assert failing.closed
print("ok")
"""
    result = subprocess.run(
        [sys.executable, "-c", code, str(ROOT)],
        cwd=ROOT,
        env=dict(os.environ, PYTHONPATH=str(ROOT / "src")),
        capture_output=True,
        text=True,
        timeout=25,
    )
    assert result.returncode == 0 and result.stdout.strip().endswith("ok"), (
        result.stdout + result.stderr
    )
