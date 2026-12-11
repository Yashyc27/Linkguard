"""Audit held-out false positives across thresholds to tune Day 5 precision/recall balance."""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit

from linkguard.config import get_settings
from linkguard.features import canonicalize_url, extract_url_features
from linkguard.feeds import load_csv_dataset


def main() -> None:
    settings = get_settings()
    rows = load_csv_dataset(settings.data_dir / "seed_urls.csv")
    seen: dict[str, int] = {}
    for url, lbl, _ in rows:
        try:
            seen[canonicalize_url(url)] = lbl
        except ValueError:
            continue

    urls = list(seen.keys())
    y = np.asarray([seen[u] for u in urls], dtype=int)
    feats = [extract_url_features(u) for u in urls]
    X = np.asarray([f[0] for f in feats], dtype=float)
    groups = [f[1]["registered_domain"] or f[1]["hostname"] for f in feats]

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    train_idx, test_idx = next(splitter.split(X, y, groups=groups))

    clf = GradientBoostingClassifier(
        n_estimators=420,
        learning_rate=0.04,
        max_depth=4,
        min_samples_leaf=4,
        subsample=0.85,
        random_state=42,
    )
    clf.fit(X[train_idx], y[train_idx])
    probs = clf.predict_proba(X[test_idx])[:, 1]
    y_test = y[test_idx]

    print("Threshold Sweep on Held-Out Unseen Domains (n =", len(y_test), "):")
    print(f"{'Thresh':<8} {'Prec':<8} {'Recall':<8} {'F1':<8} {'FPR':<8} {'FP':<5} {'FN':<5}")
    for th in (0.35, 0.40, 0.45, 0.50, 0.55, 0.65, 0.70, 0.75):
        pred = (probs >= th).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_test, pred, labels=[0, 1]).ravel()
        fpr = fp / max(1, fp + tn)
        print(
            f"{th:<8.2f} {precision_score(y_test, pred):<8.4f} "
            f"{recall_score(y_test, pred):<8.4f} {f1_score(y_test, pred):<8.4f} "
            f"{fpr:<8.4f} {fp:<5d} {fn:<5d}"
        )

    print("\nFalse positives at 0.45:")
    for idx, p in zip(test_idx, probs):
        if y[idx] == 0 and p >= 0.45:
            print(f"  p={p:.4f}  {urls[idx]}")


if __name__ == "__main__":
    main()
