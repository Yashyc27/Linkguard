"""Model training, evaluation, staging, activation, and explainable URL inference."""

from __future__ import annotations

import json
import re
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import StandardScaler

from linkguard.db import Database
from linkguard.explain import explain_prediction
from linkguard.features import FEATURE_NAMES, canonicalize_url, extract_url_features
from linkguard.feeds import load_csv_dataset, load_public_feed


class HybridUrlClassifier:
    """Blends GBDT on structural URL features with a char-ngram logistic classifier."""

    def __init__(
        self,
        tree_model: GradientBoostingClassifier,
        text_pipeline: Pipeline,
        tree_weight: float = 0.60,
    ) -> None:
        self.tree_model = tree_model
        self.text_pipeline = text_pipeline
        self.tree_weight = tree_weight

    def predict_url_prob(self, X: np.ndarray, urls: list[str]) -> np.ndarray:
        p_tree = self.tree_model.predict_proba(X)[:, 1]
        p_text = self.text_pipeline.predict_proba(urls)[:, 1]
        return self.tree_weight * p_tree + (1.0 - self.tree_weight) * p_text

BASELINE_FEATURES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "hyphen_count",
    "suspicious_token_count",
    "has_ip_host",
    "is_https",
)

_VERSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("v%Y%m%d-%H%M%S")


def validate_model_version(version: str) -> str:
    cleaned = version.strip()
    if not _VERSION_RE.match(cleaned) or ".." in cleaned or cleaned in (".", ".."):
        raise ValueError("Model version tag may only contain letters, digits, '.', '_', and '-'")
    return cleaned


def _split_train_test_by_domain(
    X: np.ndarray, y: np.ndarray, groups: list[str]
) -> tuple[np.ndarray, np.ndarray]:
    unique_groups = len(set(groups))
    if unique_groups >= 5 and len(np.unique(y)) > 1:
        sgkf = StratifiedGroupKFold(n_splits=5)
        for train_idx, test_idx in sgkf.split(X, y, groups=groups):
            if len(np.unique(y[train_idx])) > 1 and len(np.unique(y[test_idx])) > 1:
                return train_idx, test_idx
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    return next(splitter.split(X, y, groups=groups))


def _compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(1, fp + tn))
    roc_auc = float(roc_auc_score(y_true, y_prob)) if len(set(y_true.tolist())) > 1 else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(roc_auc, 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "test_samples": int(len(y_true)),
    }


class ModelManager:
    """Manages active, staged, and archived phishing classification models and retraining."""

    def __init__(
        self,
        models_dir: Path,
        db: Database,
        phishing_threshold: float = 0.70,
        suspicious_threshold: float = 0.45,
    ) -> None:
        self.models_dir = Path(models_dir)
        self.db = db
        self.phishing_threshold = phishing_threshold
        self.suspicious_threshold = suspicious_threshold
        self._lock = threading.Lock()
        self._active_model: Any | None = None
        self._active_meta: dict[str, Any] | None = None
        self._load_active_if_present()

    @property
    def active_version(self) -> str | None:
        with self._lock:
            return self._active_meta["version"] if self._active_meta else None

    def active_metadata(self) -> dict[str, Any] | None:
        with self._lock:
            return self._active_meta

    def active_model_and_meta(self) -> tuple[Any, dict[str, Any]]:
        with self._lock:
            if self._active_model is None or self._active_meta is None:
                raise RuntimeError("No active model loaded. Train and activate a model first.")
            return self._active_model, self._active_meta

    def _load_active_if_present(self) -> None:
        active_dir = self.models_dir / "active"
        model_path = active_dir / "model.joblib"
        meta_path = active_dir / "metadata.json"
        if not (model_path.exists() and meta_path.exists()):
            return
        model = joblib.load(model_path)
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        with self._lock:
            self._active_model = model
            self._active_meta = meta
        existing = self.db.get_model_version(meta["version"])
        if existing is None:
            self.db.record_model_version(
                version=meta["version"],
                status="active",
                artifact_path=str(active_dir),
                training_samples=meta["training_samples"],
                phishing_samples=meta["phishing_samples"],
                benign_samples=meta["benign_samples"],
                source_summary=meta["source_summary"],
                metrics=meta["metrics"],
            )

    def _prepare_dataset(
        self,
        *,
        seed_csv: Path,
        feed_sources: list[str],
        include_console_feedback: bool,
    ) -> tuple[np.ndarray, np.ndarray, list[str], list[str], dict[str, Any], list[str]]:
        sample_map: dict[str, tuple[int, str]] = {}
        counts: dict[str, Any] = {
            "seed_samples": 0,
            "public_feed_phishing": 0,
            "console_benign": 0,
            "console_phishing": 0,
        }
        warnings: list[str] = []

        if seed_csv.exists():
            for url, label, _ in load_csv_dataset(seed_csv):
                try:
                    canon = canonicalize_url(url)
                except ValueError:
                    continue
                sample_map[canon] = (label, "seed")
                counts["seed_samples"] += 1

        for source in feed_sources:
            try:
                loaded = load_public_feed(source, label=1, max_items=1500)
                added = 0
                for url, label in loaded:
                    if url not in sample_map:
                        added += 1
                    sample_map[url] = (label, "public_feed")
                counts["public_feed_phishing"] += added
            except Exception as exc:
                warnings.append(f"Skipped feed '{source}': {exc}")

        if include_console_feedback:
            for url, label, _ in self.db.get_training_feedback():
                try:
                    canon = canonicalize_url(url)
                except ValueError:
                    continue
                sample_map[canon] = (label, "console")
                if label == 0:
                    counts["console_benign"] += 1
                else:
                    counts["console_phishing"] += 1

        if len(sample_map) < 20:
            raise ValueError("Not enough valid samples to train model")

        urls: list[str] = []
        vectors: list[list[float]] = []
        labels: list[int] = []
        groups: list[str] = []
        for url, (label, _) in sample_map.items():
            vec, ctx = extract_url_features(url)
            urls.append(url)
            vectors.append(vec)
            labels.append(label)
            groups.append(ctx["registered_domain"] or ctx["hostname"])

        return (
            np.asarray(vectors, dtype=float),
            np.asarray(labels, dtype=int),
            urls,
            groups,
            counts,
            warnings,
        )

    def train_baseline(self, *, seed_csv: Path, version: str = "v0.1.0-baseline") -> dict[str, Any]:
        """Train a simple 6-feature LogisticRegression baseline for benchmarking."""
        ver = validate_model_version(version)
        X, y, _, groups, counts, _ = self._prepare_dataset(
            seed_csv=seed_csv, feed_sources=[], include_console_feedback=False
        )
        idx = [FEATURE_NAMES.index(name) for name in BASELINE_FEATURES]
        X_base = X[:, idx]
        train_idx, test_idx = _split_train_test_by_domain(X_base, y, groups)

        clf = make_pipeline(StandardScaler(), LogisticRegression(max_iter=500, random_state=42))
        clf.fit(X_base[train_idx], y[train_idx])
        test_prob = clf.predict_proba(X_base[test_idx])[:, 1]
        metrics = _compute_metrics(y[test_idx], test_prob, threshold=0.50)

        stage_dir = self.models_dir / "staged" / ver
        stage_dir.mkdir(parents=True, exist_ok=True)
        meta = {
            "version": ver,
            "algorithm": "LogisticRegression (6-feature baseline)",
            "training_samples": int(len(y)),
            "phishing_samples": int(np.sum(y == 1)),
            "benign_samples": int(np.sum(y == 0)),
            "source_summary": counts,
            "metrics": metrics,
            "feature_names": list(BASELINE_FEATURES),
            "baseline_feature_indices": idx,
        }
        joblib.dump(clf, stage_dir / "model.joblib")
        (stage_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return self.db.record_model_version(
            version=ver,
            status="staged",
            artifact_path=str(stage_dir),
            training_samples=meta["training_samples"],
            phishing_samples=meta["phishing_samples"],
            benign_samples=meta["benign_samples"],
            source_summary=counts,
            metrics=metrics,
        )

    def train_candidate(
        self,
        *,
        seed_csv: Path,
        feed_sources: list[str] | None = None,
        include_console_feedback: bool = True,
        version: str | None = None,
    ) -> dict[str, Any]:
        """Train a candidate GradientBoostingClassifier, evaluate on unseen domains, and stage it."""
        ver = validate_model_version(version) if version else _utc_stamp()
        existing = self.db.get_model_version(ver)
        if existing and existing["status"] == "active":
            raise ValueError(f"Version '{ver}' is currently active; choose a new version tag.")

        X, y, urls, groups, counts, warnings = self._prepare_dataset(
            seed_csv=seed_csv,
            feed_sources=feed_sources or [],
            include_console_feedback=include_console_feedback,
        )
        train_idx, test_idx = _split_train_test_by_domain(X, y, groups)
        min_df = 2 if len(train_idx) >= 1000 else 1

        eval_tree = GradientBoostingClassifier(
            n_estimators=420,
            learning_rate=0.04,
            max_depth=4,
            min_samples_leaf=4,
            subsample=0.85,
            random_state=42,
        )
        eval_tree.fit(X[train_idx], y[train_idx])

        eval_text = make_pipeline(
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                max_features=6000,
                sublinear_tf=True,
                min_df=min_df,
            ),
            LogisticRegression(C=3.0, max_iter=1000, random_state=42),
        )
        eval_text.fit([urls[i] for i in train_idx], y[train_idx])
        eval_clf = HybridUrlClassifier(eval_tree, eval_text, tree_weight=0.60)

        test_prob = eval_clf.predict_url_prob(X[test_idx], [urls[i] for i in test_idx])
        metrics = _compute_metrics(y[test_idx], test_prob, threshold=self.suspicious_threshold)
        metrics_phishing = _compute_metrics(y[test_idx], test_prob, threshold=self.phishing_threshold)
        metrics["phishing_threshold"] = self.phishing_threshold
        metrics["suspicious_threshold"] = self.suspicious_threshold
        metrics["strict_precision"] = metrics_phishing["precision"]
        metrics["strict_recall"] = metrics_phishing["recall"]
        metrics["strict_fpr"] = metrics_phishing["false_positive_rate"]

        test_fps = [
            {"url": urls[i], "score": round(float(p), 4)}
            for i, p in zip(test_idx, test_prob)
            if y[i] == 0 and p >= self.suspicious_threshold
        ]
        metrics["heldout_false_positives"] = test_fps[:25]

        final_min_df = 2 if len(urls) >= 1000 else 1
        final_tree = GradientBoostingClassifier(
            n_estimators=420,
            learning_rate=0.04,
            max_depth=4,
            min_samples_leaf=4,
            subsample=0.85,
            random_state=42,
        )
        final_tree.fit(X, y)

        final_text = make_pipeline(
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                max_features=6000,
                sublinear_tf=True,
                min_df=final_min_df,
            ),
            LogisticRegression(C=3.0, max_iter=1000, random_state=42),
        )
        final_text.fit(urls, y)
        final_clf = HybridUrlClassifier(final_tree, final_text, tree_weight=0.60)

        benign_mask = y == 0
        benign_ref = (
            np.median(X[benign_mask], axis=0).tolist()
            if np.any(benign_mask)
            else np.median(X, axis=0).tolist()
        )

        importances = sorted(
            [
                {"feature": name, "importance": round(float(imp), 4)}
                for name, imp in zip(FEATURE_NAMES, final_tree.feature_importances_)
            ],
            key=lambda x: x["importance"],
            reverse=True,
        )
        metrics["top_features"] = importances[:8]

        stage_dir = self.models_dir / "staged" / ver
        stage_dir.mkdir(parents=True, exist_ok=True)
        meta = {
            "version": ver,
            "algorithm": "Hybrid GBDT + CharNgram LR",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "training_samples": int(len(y)),
            "phishing_samples": int(np.sum(y == 1)),
            "benign_samples": int(np.sum(y == 0)),
            "source_summary": {**counts, "warnings": warnings},
            "metrics": metrics,
            "benign_reference": [round(float(v), 4) for v in benign_ref],
            "feature_names": FEATURE_NAMES,
        }
        joblib.dump(final_clf, stage_dir / "model.joblib")
        (stage_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

        return self.db.record_model_version(
            version=ver,
            status="staged",
            artifact_path=str(stage_dir),
            training_samples=meta["training_samples"],
            phishing_samples=meta["phishing_samples"],
            benign_samples=meta["benign_samples"],
            source_summary=meta["source_summary"],
            metrics=metrics,
        )

    def activate_model(self, version: str) -> dict[str, Any]:
        """Promote a staged or archived model version to active and reload it atomically."""
        ver = validate_model_version(version)
        record = self.db.get_model_version(ver)
        if not record:
            raise KeyError(f"Model version '{ver}' not found")
        source_dir = Path(record["artifact_path"])
        if not (source_dir / "model.joblib").exists():
            raise FileNotFoundError(f"Missing model artifact in {source_dir}")

        active_dir = self.models_dir / "active"
        with self._lock:
            prev_ver = self._active_meta["version"] if self._active_meta else None
            if prev_ver and prev_ver != ver and active_dir.exists():
                archive_dir = self.models_dir / "archived" / prev_ver
                archive_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(active_dir / "model.joblib", archive_dir / "model.joblib")
                shutil.copy2(active_dir / "metadata.json", archive_dir / "metadata.json")
                self.db.update_model_artifact_path(prev_ver, str(archive_dir))

            active_dir.mkdir(parents=True, exist_ok=True)
            if source_dir.resolve() != active_dir.resolve():
                shutil.copy2(source_dir / "model.joblib", active_dir / "model.joblib")
                shutil.copy2(source_dir / "metadata.json", active_dir / "metadata.json")

            new_model = joblib.load(active_dir / "model.joblib")
            new_meta = json.loads((active_dir / "metadata.json").read_text(encoding="utf-8"))
            updated = self.db.activate_model_version(ver)
            self._active_model = new_model
            self._active_meta = new_meta
            return updated

    def predict(self, url: str) -> dict[str, Any]:
        """Run active classifier and produce plain-English per-feature reasons."""
        model, meta = self.active_model_and_meta()
        vec, ctx = extract_url_features(url)

        if "baseline_feature_indices" in meta:
            idx = meta["baseline_feature_indices"]
            X_in = np.asarray([[vec[i] for i in idx]], dtype=float)
            prob = float(model.predict_proba(X_in)[0, 1])
            verdict = (
                "phishing"
                if prob >= self.phishing_threshold
                else ("suspicious" if prob >= self.suspicious_threshold else "safe")
            )
            reasons = [
                {
                    "feature": "baseline",
                    "label": "Baseline Model Score",
                    "value": round(prob, 4),
                    "contribution": round(prob, 4),
                    "sentence": f"Baseline model estimated {round(prob * 100)}% phishing likelihood.",
                }
            ]
        else:
            meta_features = meta.get("feature_names") or FEATURE_NAMES
            if len(meta_features) == len(FEATURE_NAMES):
                X_in = np.asarray([vec], dtype=float)
                tree_model = model.tree_model if isinstance(model, HybridUrlClassifier) else model
                if isinstance(model, HybridUrlClassifier):
                    prob = float(model.predict_url_prob(X_in, [ctx["canonical_url"]])[0])
                    text_prob = float(model.text_pipeline.predict_proba([ctx["canonical_url"]])[0, 1])
                else:
                    prob = float(model.predict_proba(X_in)[0, 1])
                    text_prob = 0.0
                if prob >= self.phishing_threshold:
                    verdict = "phishing"
                elif prob >= self.suspicious_threshold:
                    verdict = "suspicious"
                else:
                    verdict = "safe"
                reasons = explain_prediction(
                    model=tree_model,
                    features=vec,
                    context=ctx,
                    reference=meta["benign_reference"],
                    score=prob,
                    verdict=verdict,
                )
                if verdict in ("phishing", "suspicious") and text_prob >= 0.70:
                    text_reason = {
                        "feature": "url_lexical_pattern",
                        "label": "URL Text Pattern",
                        "value": round(text_prob, 4),
                        "contribution": round(0.40 * text_prob, 4),
                        "sentence": "The phrasing and path structure closely match phishing links seen in public threat feeds.",
                    }
                    if reasons and reasons[0]["feature"] == "combined_signals":
                        reasons = [text_reason]
                    elif len(reasons) < 3:
                        reasons.append(text_reason)
            else:
                idx = [FEATURE_NAMES.index(f) for f in meta_features if f in FEATURE_NAMES]
                X_in = np.asarray([[vec[i] for i in idx]], dtype=float)
                prob = float(model.predict_proba(X_in)[0, 1])
                if prob >= self.phishing_threshold:
                    verdict = "phishing"
                elif prob >= self.suspicious_threshold:
                    verdict = "suspicious"
                else:
                    verdict = "safe"
                reasons = [
                    {
                        "feature": "legacy_model",
                        "label": "Archived Model Score",
                        "value": round(prob, 4),
                        "contribution": round(prob, 4),
                        "sentence": f"Archived model estimated {round(prob * 100)}% phishing likelihood.",
                    }
                ]

        return {
            "canonical_url": ctx["canonical_url"],
            "domain": ctx["hostname"],
            "registered_domain": ctx["registered_domain"],
            "verdict": verdict,
            "score": round(prob, 4),
            "model_version": meta["version"],
            "reasons": reasons,
            "features": vec,
            "context": ctx,
        }
