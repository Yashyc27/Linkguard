"""Collect live public phishing feeds and benign top-sites into data/seed_urls.csv and train Day 1/2 models."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from linkguard.config import get_settings
from linkguard.db import Database
from linkguard.feeds import collect_live_training_data
from linkguard.model_service import ModelManager


def main() -> None:
    settings = get_settings()
    seed_csv = settings.data_dir / "seed_urls.csv"
    sample_feed = settings.data_dir / "sample_public_feed.txt"

    print("Collecting live phishing feeds (OpenPhish, Phishing.Database, PhishTank) and top-sites (Tranco)...")
    stats = collect_live_training_data(seed_csv, sample_feed_txt=sample_feed)
    print("Collection summary:", json.dumps(stats, indent=2))

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "train.db")
        db.init_schema()
        manager = ModelManager(
            models_dir=settings.models_dir,
            db=db,
            phishing_threshold=settings.phishing_threshold,
            suspicious_threshold=settings.suspicious_threshold,
        )

        baseline = manager.train_baseline(seed_csv=seed_csv, version="v0.1.0-baseline")
        print("\nDay 1 Baseline Metrics (LogisticRegression, 6 basic features):")
        print(json.dumps(baseline["metrics"], indent=2))

        candidate = manager.train_candidate(
            seed_csv=seed_csv,
            feed_sources=[],
            include_console_feedback=False,
            version="v1.2.0",
        )
        print("\nFinal Model Metrics (HybridUrlClassifier, 28 URL features):")
        print(json.dumps(candidate["metrics"], indent=2))

        manager.activate_model("v1.2.0")
        print(f"\nActivated model v1.2.0 -> {settings.models_dir / 'active'}")


if __name__ == "__main__":
    main()
