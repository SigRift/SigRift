"""Production training loop with all gen2 fixes applied.

Fixes from gen2:
- **Early stopping** with configurable patience (gen2 had NONE in production)
- **Val SNR range** matches training SNR range (was 0--20 vs -5--25 in gen2)
- **Mixed precision** training with GradScaler
- **Gradient clipping** to prevent exploding gradients
- **Family-aware mixup** to preserve QAM/APSK constellation geometry
- **Comprehensive logging** with per-epoch metrics
- **Checkpoint provenance** (git hash, timestamp, config)
"""

from __future__ import annotations

import copy
import logging
import subprocess
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

import torch
import torch.nn as nn
from torch.amp import GradScaler, autocast
from torch.utils.data import DataLoader, IterableDataset

from sigrift.lib.config import TrainingConfig
from sigrift.lib.taxonomy import CLASSES
from sigrift.lib.training.device import amp_settings, resolve_device
from sigrift.lib.training.losses import (
    FocalLoss,
    HierarchicalFocalLoss,
    compute_class_weights,
)
from sigrift.lib.training.mixup import family_aware_mixup
from sigrift.lib.training.scheduler import build_optimizer, build_scheduler

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Early stopping
# ---------------------------------------------------------------------------


class EarlyStopping:
    """Early stopping monitor.

    FIX: gen2 had NO early stopping in production training, leading to
    overfitting and wasted compute.

    Parameters
    ----------
    patience : int
        Number of epochs without improvement before stopping.
    min_delta : float
        Minimum improvement to count as an improvement.
    mode : str
        ``'max'`` for metrics where higher is better (accuracy),
        ``'min'`` for metrics where lower is better (loss).
    """

    def __init__(
        self,
        patience: int = 30,
        min_delta: float = 1e-4,
        mode: str = "max",
    ) -> None:
        self.patience = patience
        self.min_delta = min_delta
        self.mode = mode
        self._best: float | None = None
        self._counter: int = 0
        self._best_epoch: int = 0
        self._call_count: int = 0

    def __call__(self, metric: float) -> bool:
        """Check if training should stop.

        Parameters
        ----------
        metric : float
            Current epoch's monitored metric.

        Returns
        -------
        bool
            ``True`` if training should stop (patience exhausted).
        """
        self._call_count += 1

        if self._best is None:
            self._best = metric
            self._best_epoch = self._call_count
            return False

        if self.mode == "max":
            improved = metric > self._best + self.min_delta
        else:
            improved = metric < self._best - self.min_delta

        if improved:
            self._best = metric
            self._best_epoch = self._call_count
            self._counter = 0
        else:
            self._counter += 1

        return self._counter >= self.patience

    @property
    def best_score(self) -> float | None:
        """Best metric value seen so far."""
        return self._best

    @property
    def best_epoch(self) -> int:
        """Epoch number that achieved the best score."""
        return self._best_epoch

    @property
    def epochs_without_improvement(self) -> int:
        """Number of consecutive epochs without improvement."""
        return self._counter


# ---------------------------------------------------------------------------
# Provenance metadata
# ---------------------------------------------------------------------------


def _get_provenance() -> dict[str, str]:
    """Return checkpoint provenance metadata (git hash, timestamp)."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        git_hash = result.stdout.strip() if result.returncode == 0 else "unknown"
    except Exception:
        git_hash = "unknown"

    return {
        "git_hash": git_hash,
        "timestamp": datetime.now().isoformat(),
        "framework": "sigrift",
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _bare_model(model: nn.Module) -> nn.Module:
    """The model inside a DistributedDataParallel (or DataParallel) wrapper."""
    return getattr(model, "module", model)


def strip_module_prefix(state_dict: dict[str, Any]) -> dict[str, Any]:
    """Drop the ``module.`` key prefix a DDP-wrapped model's state dict has.

    Checkpoints saved by v0.2.0 during a multi-process run carry it.
    """
    if state_dict and all(key.startswith("module.") for key in state_dict):
        return {key[len("module.") :]: value for key, value in state_dict.items()}
    return state_dict


def _split_in_whole_batches(dataset: Any, batch_size: int) -> None:
    """Have an iterable dataset split its epoch between workers in whole batches.

    Applies to datasets with a ``set_batch_size`` method, such as
    ``OnTheFlySignalDataset``. Without it each worker's share ends in a
    short batch, and the number of batches per epoch depends on the
    number of workers.
    """
    set_batch_size = getattr(dataset, "set_batch_size", None)
    if isinstance(dataset, IterableDataset) and callable(set_batch_size):
        set_batch_size(batch_size)


def _iterable_epoch_size(dataset: Any) -> int | None:
    """Samples per epoch of an iterable dataset that reports its length."""
    if not isinstance(dataset, IterableDataset):
        return None
    try:
        return len(dataset)
    except TypeError:
        return None


def _stop_workers(iterator: Any, timeout: float = 10.0) -> None:
    """Ask every worker of a DataLoader iterator to exit, and reap them.

    DataLoader's own shutdown joins its workers one at a time with a 5 s
    timeout. On macOS each worker's torch_shm_manager keeps the worker's
    exit pipe open, so every one of those joins runs to its timeout even
    though the worker has exited. A worker that has already been reaped
    joins at once. This uses DataLoader internals; if they change, it does
    nothing and the normal (slower) shutdown still runs.

    With pinned memory (CUDA, so never macOS) DataLoader must stop its
    pin-memory thread before the workers; that is left to its own
    shutdown, which is quick there.
    """
    if getattr(iterator, "_pin_memory", False):
        return
    workers = getattr(iterator, "_workers", None)
    index_queues = getattr(iterator, "_index_queues", None)
    done_event = getattr(iterator, "_workers_done_event", None)
    if not workers or index_queues is None or done_event is None:
        return
    done_event.set()
    for queue in index_queues:
        queue.put(None)
    deadline = time.monotonic() + timeout
    while any(worker.is_alive() for worker in workers):
        if time.monotonic() > deadline:
            break
        time.sleep(0.02)


# ---------------------------------------------------------------------------
# Trainer
# ---------------------------------------------------------------------------


class Trainer:
    """Production training loop with all gen2 fixes.

    Supports both flat classifiers (single logit output) and hierarchical
    models (tuple of class/mt/fam/sf logits).  Auto-detects which mode
    to use based on the model's forward output.

    Parameters
    ----------
    model : nn.Module
        Model to train.
    train_dataset : IterableDataset
        Training dataset (e.g. ``OnTheFlySignalDataset``).
    val_dataset : IterableDataset
        Validation dataset with the same SNR range as training.
    config : TrainingConfig or None
        Training hyperparameters.  ``None`` uses defaults.
    device : torch.device or None
        Device for training.  ``None`` picks CUDA, then MPS, then CPU.
    classes : list[str] or None
        Class name list.  ``None`` defaults to ``CLASSES``.
    hierarchical : bool or None
        Whether the model uses hierarchical output.  ``None`` auto-detects
        on the first forward pass.
    """

    def __init__(
        self,
        model: nn.Module,
        train_dataset: torch.utils.data.IterableDataset,
        val_dataset: torch.utils.data.IterableDataset,
        config: TrainingConfig | None = None,
        device: torch.device | None = None,
        classes: list[str] | None = None,
        hierarchical: bool | None = None,
    ) -> None:
        self.config = config or TrainingConfig()
        self.classes = classes or CLASSES
        self.hierarchical = hierarchical

        # Device
        self.device = device if device is not None else resolve_device("auto")
        logger.info("Training device: %s", self.device)

        # Mixed precision: fp16 autocast + gradient scaler on CUDA and MPS,
        # plain fp32 on CPU.
        self._amp = amp_settings(self.device, self.config.mixed_precision)
        logger.info(
            "Mixed precision: %s",
            f"{self._amp.dtype} on {self._amp.device_type}"
            if self._amp.enabled
            else "off (fp32)",
        )

        # Model
        self.model = model.to(self.device)
        param_count = sum(p.numel() for p in self.model.parameters())
        logger.info("Model parameters: %s", f"{param_count:,}")

        # Data loaders
        for dataset in (train_dataset, val_dataset):
            _split_in_whole_batches(dataset, self.config.batch_size)
        self.train_loader = DataLoader(
            train_dataset,
            **self._loader_options(train_dataset, self.config.num_workers),
        )
        # Validation uses half the workers; no workers means none here too
        # (v0.2.0 still started one).
        val_workers = (
            max(self.config.num_workers // 2, 1) if self.config.num_workers > 0 else 0
        )
        self.val_loader = DataLoader(
            val_dataset,
            **self._loader_options(val_dataset, val_workers),
        )
        logger.info(
            "Data workers: %d train / %d val",
            self.train_loader.num_workers,
            self.val_loader.num_workers,
        )

        # Optimizer and scheduler
        self.optimizer = build_optimizer(self.model, self.config)
        self.scheduler = build_scheduler(self.optimizer, self.config)

        # Loss function
        class_weights = compute_class_weights(
            self.classes,
            ofdm_boost=self.config.ofdm_boost,
        ).to(self.device)

        self._hierarchical_loss = HierarchicalFocalLoss(
            gamma=self.config.gamma,
            class_weights=class_weights,
            label_smoothing=self.config.label_smoothing,
            classes=self.classes,
        ).to(self.device)

        self._flat_loss = FocalLoss(
            gamma=self.config.gamma,
            alpha=class_weights,
            label_smoothing=self.config.label_smoothing,
        ).to(self.device)

        # Gradient scaler (a no-op unless mixed precision is on)
        self.scaler = GradScaler(self._amp.device_type, enabled=self._amp.use_scaler)

        # Early stopping
        self.early_stopping = EarlyStopping(
            patience=self.config.early_stopping_patience,
            min_delta=self.config.early_stopping_min_delta,
            mode="max",
        )

        # Training state
        self._best_val_acc: float = 0.0
        self._best_model_state: dict | None = None
        self._history: dict[str, list] = defaultdict(list)

    def _loader_options(self, dataset: Any, num_workers: int) -> dict[str, Any]:
        """DataLoader keyword arguments for *dataset* on this device.

        Pinned memory is used only on CUDA, the one backend it speeds up.
        With workers, they stay alive between epochs and queue
        ``prefetch_factor`` batches each, so the device is not left waiting
        for the CPU-side signal generator.

        An iterable dataset that reports its length, such as
        ``OnTheFlySignalDataset``, splits its samples between the workers,
        so the worker count is capped at one full batch per worker: a
        small epoch would otherwise leave workers with nothing to do.
        """
        batch_size = self.config.batch_size
        samples = _iterable_epoch_size(dataset)
        if samples is not None and num_workers > 0:
            num_workers = max(1, min(num_workers, samples // batch_size))
        options: dict[str, Any] = {
            "batch_size": batch_size,
            "num_workers": num_workers,
            "pin_memory": bool(self.config.pin_memory and self.device.type == "cuda"),
        }
        if num_workers > 0:
            options["persistent_workers"] = bool(self.config.persistent_workers)
            options["prefetch_factor"] = max(int(self.config.prefetch_factor), 1)
        return options

    def close(self) -> None:
        """Stop the data-loader workers now.

        Persistent workers otherwise live until the trainer is freed, and
        on macOS DataLoader then takes 5 s per worker to shut them down.
        The loaders can still be iterated afterwards; they start new
        workers.
        """
        for loader in (self.train_loader, self.val_loader):
            iterator = getattr(loader, "_iterator", None)
            if iterator is None:
                continue
            _stop_workers(iterator)
            shutdown = getattr(iterator, "_shutdown_workers", None)
            if shutdown is not None:
                shutdown()
            loader._iterator = None

    def _autocast(self) -> autocast:
        """Autocast context for this device (disabled on CPU)."""
        return autocast(
            self._amp.device_type,
            dtype=self._amp.dtype,
            enabled=self._amp.enabled,
        )

    def _is_hierarchical(self, output: Any) -> bool:
        """Detect if model output is hierarchical (tuple of 4 logit tensors)."""
        return isinstance(output, (tuple, list)) and len(output) >= 4

    def train_epoch(self, epoch: int) -> dict[str, float]:
        """Run one training epoch with mixup and mixed precision.

        Parameters
        ----------
        epoch : int
            Current epoch number (for logging).

        Returns
        -------
        dict[str, float]
            Metrics: ``loss``, ``accuracy``, ``lr``.
        """
        self.model.train()
        # Running sums stay on the device: reading them back every batch
        # (``.item()``) would make the host wait for each step to finish
        # before it can queue the next one.
        total_loss = torch.zeros((), device=self.device)
        correct = torch.zeros((), dtype=torch.long, device=self.device)
        total = 0
        num_batches = 0

        for batch_x, batch_y in self.train_loader:
            labels_host = batch_y
            batch_x = batch_x.to(self.device, non_blocking=True)
            batch_y = batch_y.to(self.device, non_blocking=True)

            # Family-aware mixup (the alpha choice reads the host labels)
            mixed_x, y_a, y_b, lam = family_aware_mixup(
                batch_x,
                batch_y,
                classes=self.classes,
                alpha=self.config.mixup_alpha,
                qam_apsk_alpha=self.config.mixup_qam_alpha,
                y_host=labels_host,
            )

            self.optimizer.zero_grad(set_to_none=True)

            with self._autocast():
                output = self.model(mixed_x)

                # Auto-detect hierarchical mode on first batch
                if self.hierarchical is None:
                    self.hierarchical = self._is_hierarchical(output)
                    logger.info(
                        "Auto-detected %s model output",
                        "hierarchical" if self.hierarchical else "flat",
                    )

                if self.hierarchical:
                    cls_logits, mt_logits, fam_logits, sf_logits = output[:4]
                    loss = self._hierarchical_loss.mixup_forward(
                        cls_logits,
                        mt_logits,
                        fam_logits,
                        sf_logits,
                        y_a,
                        y_b,
                        lam,
                    )
                    preds = cls_logits.argmax(dim=1)
                else:
                    loss = self._flat_loss.mixup_forward(output, y_a, y_b, lam)
                    preds = output.argmax(dim=1)

            # Backward with mixed precision
            self.scaler.scale(loss).backward()

            # Gradient clipping
            self.scaler.unscale_(self.optimizer)
            nn.utils.clip_grad_norm_(self.model.parameters(), max_norm=1.0)

            self.scaler.step(self.optimizer)
            self.scaler.update()

            total_loss += loss.detach().float()
            # Accuracy vs original (non-mixed) labels for monitoring
            correct += (preds == batch_y).sum()
            total += batch_y.size(0)
            num_batches += 1

        self.scheduler.step(epoch)

        if num_batches == 0:
            logger.warning("Epoch %d had no training batches", epoch)

        avg_loss = total_loss.item() / max(num_batches, 1)
        accuracy = correct.item() / max(total, 1)
        current_lr = self.optimizer.param_groups[0]["lr"]

        return {
            "loss": avg_loss,
            "accuracy": accuracy,
            "lr": current_lr,
        }

    @torch.no_grad()
    def validate(self) -> dict[str, float]:
        """Run validation with same SNR range as training.

        Returns
        -------
        dict[str, float]
            Metrics: ``loss``, ``accuracy``, ``per_class_correct``,
            ``per_class_total``.
        """
        self.model.eval()
        num_classes = len(self.classes)
        total_loss = torch.zeros((), device=self.device)
        correct = torch.zeros((), dtype=torch.long, device=self.device)
        total = 0
        num_batches = 0
        per_class_correct = torch.zeros(
            num_classes, dtype=torch.long, device=self.device
        )
        per_class_total = torch.zeros(num_classes, dtype=torch.long, device=self.device)

        for batch_x, batch_y in self.val_loader:
            batch_x = batch_x.to(self.device, non_blocking=True)
            batch_y = batch_y.to(self.device, non_blocking=True)

            with self._autocast():
                output = self.model(batch_x)

                if self.hierarchical:
                    cls_logits, mt_logits, fam_logits, sf_logits = output[:4]
                    loss = self._hierarchical_loss.forward(
                        cls_logits,
                        mt_logits,
                        fam_logits,
                        sf_logits,
                        batch_y,
                    )
                    preds = cls_logits.argmax(dim=1)
                else:
                    loss = self._flat_loss.forward(output, batch_y)
                    preds = output.argmax(dim=1)

            hits = preds == batch_y
            total_loss += loss.detach().float()
            correct += hits.sum()
            total += batch_y.size(0)
            num_batches += 1

            # Per-class tracking, on the device (labels outside the class
            # list are not counted per class, as before)
            in_range = (batch_y >= 0) & (batch_y < num_classes)
            targets = batch_y[in_range]
            per_class_total += torch.bincount(targets, minlength=num_classes)[
                :num_classes
            ]
            per_class_correct += torch.bincount(
                targets[hits[in_range]], minlength=num_classes
            )[:num_classes]

        avg_loss = total_loss.item() / max(num_batches, 1)
        accuracy = correct.item() / max(total, 1)

        # Compute per-class accuracy
        totals = per_class_total.tolist()
        corrects = per_class_correct.tolist()
        per_class_acc = {}
        for idx in range(num_classes):
            t = totals[idx]
            per_class_acc[self.classes[idx]] = corrects[idx] / t if t > 0 else 0.0

        return {
            "loss": avg_loss,
            "accuracy": accuracy,
            "per_class_accuracy": per_class_acc,
        }

    def fit(
        self,
        num_epochs: int = 200,
        checkpoint_dir: str | Path | None = None,
        checkpoint_every: int = 5,
    ) -> dict[str, list]:
        """Full training loop with early stopping.

        Parameters
        ----------
        num_epochs : int
            Maximum number of training epochs.
        checkpoint_dir : str or Path or None
            If set, save a checkpoint every ``checkpoint_every`` epochs.
        checkpoint_every : int
            Save checkpoint every N epochs (default 5).

        Returns
        -------
        dict[str, list]
            Training history with keys: ``train_loss``, ``train_acc``,
            ``val_loss``, ``val_acc``, ``lr``.
        """
        logger.info(
            "Starting training: %d epochs, batch_size=%d, lr=%.1e, device=%s",
            num_epochs,
            self.config.batch_size,
            self.config.learning_rate,
            self.device,
        )

        start_time = time.time()

        for epoch in range(1, num_epochs + 1):
            epoch_start = time.time()

            # Train
            train_metrics = self.train_epoch(epoch)

            # Validate
            val_metrics = self.validate()

            epoch_time = time.time() - epoch_start

            # Record history
            self._history["train_loss"].append(train_metrics["loss"])
            self._history["train_acc"].append(train_metrics["accuracy"])
            self._history["val_loss"].append(val_metrics["loss"])
            self._history["val_acc"].append(val_metrics["accuracy"])
            self._history["lr"].append(train_metrics["lr"])

            # Log progress
            logger.info(
                "Epoch %3d/%d | train_loss=%.4f train_acc=%.4f | "
                "val_loss=%.4f val_acc=%.4f | lr=%.2e | %.1fs",
                epoch,
                num_epochs,
                train_metrics["loss"],
                train_metrics["accuracy"],
                val_metrics["loss"],
                val_metrics["accuracy"],
                train_metrics["lr"],
                epoch_time,
            )

            # Track best model
            if val_metrics["accuracy"] > self._best_val_acc:
                self._best_val_acc = val_metrics["accuracy"]
                self._best_model_state = copy.deepcopy(self.model.state_dict())
                logger.info(
                    "  New best val_acc=%.4f at epoch %d",
                    self._best_val_acc,
                    epoch,
                )

            # Periodic checkpoint saving
            if checkpoint_dir is not None and epoch % checkpoint_every == 0:
                ckpt_path = Path(checkpoint_dir) / "sigrift_best.pth"
                self.save_checkpoint(
                    path=ckpt_path,
                    epoch=epoch,
                    metrics={"best_val_acc": self._best_val_acc},
                )

            # Early stopping
            if self.early_stopping(val_metrics["accuracy"]):
                logger.info(
                    "Early stopping triggered at epoch %d "
                    "(best=%.4f at epoch %d, %d epochs without improvement)",
                    epoch,
                    self.early_stopping.best_score,
                    self.early_stopping.best_epoch,
                    self.early_stopping.epochs_without_improvement,
                )
                break

        total_time = time.time() - start_time
        logger.info(
            "Training complete: %.1f minutes, best val_acc=%.4f",
            total_time / 60,
            self._best_val_acc,
        )

        # Restore best model
        if self._best_model_state is not None:
            self.model.load_state_dict(self._best_model_state)
            logger.info("Restored best model weights")

        return dict(self._history)

    def save_checkpoint(
        self,
        path: str | Path,
        epoch: int,
        metrics: dict[str, float],
    ) -> None:
        """Save a training checkpoint.

        Parameters
        ----------
        path : str or Path
            Output file path.
        epoch : int
            Current epoch number.
        metrics : dict[str, float]
            Metrics to include in the checkpoint.
        """
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)

        checkpoint = {
            "epoch": epoch,
            # Without a DDP wrapper's "module." prefix, so the checkpoint
            # loads into a bare model.
            "model_state_dict": _bare_model(self.model).state_dict(),
            "optimizer_state_dict": self.optimizer.state_dict(),
            "scheduler_state_dict": self.scheduler.state_dict(),
            "scaler_state_dict": self.scaler.state_dict(),
            "metrics": metrics,
            "best_val_acc": self._best_val_acc,
            "classes": self.classes,
            "config": {
                "epochs": self.config.epochs,
                "batch_size": self.config.batch_size,
                "learning_rate": self.config.learning_rate,
                "weight_decay": self.config.weight_decay,
                "gamma": self.config.gamma,
                "label_smoothing": self.config.label_smoothing,
                "ofdm_boost": self.config.ofdm_boost,
                "snr_range_db": list(self.config.snr_range_db),
                "val_snr_range_db": list(self.config.val_snr_range_db),
                "input_samples": self.config.input_samples,
                "mixup_alpha": self.config.mixup_alpha,
                "mixup_qam_alpha": self.config.mixup_qam_alpha,
            },
            "provenance": _get_provenance(),
        }

        torch.save(checkpoint, path)
        logger.info("Saved checkpoint to %s", path)

    def load_checkpoint(self, path: str | Path) -> dict[str, Any]:
        """Load a training checkpoint and restore state.

        Parameters
        ----------
        path : str or Path
            Checkpoint file path.

        Returns
        -------
        dict
            Loaded checkpoint dict (contains epoch, metrics, etc.).
        """
        path = Path(path)
        checkpoint = torch.load(path, map_location=self.device, weights_only=True)

        _bare_model(self.model).load_state_dict(
            strip_module_prefix(checkpoint["model_state_dict"])
        )
        self.optimizer.load_state_dict(checkpoint["optimizer_state_dict"])
        self.scheduler.load_state_dict(checkpoint["scheduler_state_dict"])

        # A scaler saved while disabled (a CPU run, or mixed precision off)
        # has an empty state, which an enabled scaler refuses to load.
        if checkpoint.get("scaler_state_dict"):
            self.scaler.load_state_dict(checkpoint["scaler_state_dict"])

        self._best_val_acc = checkpoint.get("best_val_acc", 0.0)

        logger.info(
            "Loaded checkpoint from %s (epoch %d, best_val_acc=%.4f)",
            path,
            checkpoint.get("epoch", -1),
            self._best_val_acc,
        )

        return checkpoint
