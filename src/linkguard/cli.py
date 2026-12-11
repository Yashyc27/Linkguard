"""Command-line interface for running LinkGuard, managing keys, and retraining models."""

from __future__ import annotations

import argparse
import dataclasses
import sys
from pathlib import Path
from typing import Sequence

import uvicorn

from linkguard.app import create_app, write_bootstrap_notice
from linkguard.config import Settings, get_settings
from linkguard.db import Database
from linkguard.feeds import DEFAULT_PHISHING_FEEDS, build_seed_dataset
from linkguard.model_service import ModelManager


def _init_runtime(settings: Settings) -> tuple[Database, ModelManager]:
    db = Database(settings.db_path)
    db.init_schema()
    bootstrap = db.ensure_bootstrap_credentials(
        admin_user=settings.admin_user,
        admin_password=settings.admin_password,
        extension_key=settings.extension_key,
    )
    write_bootstrap_notice(settings, bootstrap)
    mgr = ModelManager(
        models_dir=settings.models_dir,
        db=db,
        phishing_threshold=settings.phishing_threshold,
        suspicious_threshold=settings.suspicious_threshold,
    )
    return db, mgr


def _format_metric(val: float | None) -> str:
    return f"{val * 100:.2f}%" if isinstance(val, (int, float)) else "-"


def _print_comparison(active: dict | None, candidate: dict) -> None:
    am = active["metrics"] if active else {}
    cm = candidate["metrics"]
    active_name = active["version"] if active else "(none)"
    print(f"\nModel Comparison: {active_name} -> {candidate['version']}")
    print("-" * 64)
    print(f"{'Metric':<24} {'Active':<18} {'Candidate (staged)':<18}")
    print("-" * 64)
    for key, label in (
        ("accuracy", "Accuracy"),
        ("precision", "Precision"),
        ("recall", "Recall"),
        ("f1", "F1 Score"),
        ("roc_auc", "ROC-AUC"),
        ("false_positive_rate", "False Positive Rate"),
    ):
        print(f"{label:<24} {_format_metric(am.get(key)):<18} {_format_metric(cm.get(key)):<18}")
    print("-" * 64)
    print(
        f"Samples: {candidate['training_samples']} total "
        f"({candidate['phishing_samples']} phishing, {candidate['benign_samples']} benign)"
    )
    print(f"Sources: {candidate['source_summary']}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="linkguard", description="LinkGuard Phishing Link Checker CLI")
    parser.add_argument("--base-dir", type=Path, default=None, help="Project/runtime directory")
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Start the LinkGuard API and Admin Console server")
    serve_p.add_argument("--host", default=None)
    serve_p.add_argument("--port", type=int, default=None)

    ret_p = sub.add_parser("retrain", help="Retrain a candidate model from console feedback and public feeds")
    ret_p.add_argument("--feed", action="append", default=[], help="Public feed URL or local file path (repeatable)")
    ret_p.add_argument("--use-default-feeds", action="store_true", help="Fetch default public phishing feeds")
    ret_p.add_argument("--no-console", action="store_true", help="Exclude admin console lists/reports feedback")
    ret_p.add_argument("--version", default=None, help="Explicit version tag for candidate model")
    mode = ret_p.add_mutually_exclusive_group()
    mode.add_argument("--activate", action="store_true", help="Activate the new model immediately after preview")
    mode.add_argument("--stage-only", action="store_true", help="Save candidate as staged without prompting")

    model_p = sub.add_parser("model", help="List or activate trained model versions")
    model_sub = model_p.add_subparsers(dest="model_cmd", required=True)
    model_sub.add_parser("list", help="List all model versions and status")
    act_p = model_sub.add_parser("activate", help="Activate a staged or archived model version")
    act_p.add_argument("version")

    keys_p = sub.add_parser("keys", help="Manage REST API keys")
    keys_sub = keys_p.add_subparsers(dest="keys_cmd", required=True)
    keys_sub.add_parser("list", help="List API keys")
    kc_p = keys_sub.add_parser("create", help="Create a new API key")
    kc_p.add_argument("--name", required=True)
    kc_p.add_argument("--role", choices=["extension", "admin"], default="extension")
    kr_p = keys_sub.add_parser("revoke", help="Revoke an API key by ID")
    kr_p.add_argument("key_id")

    args = parser.parse_args(list(argv) if argv is not None else None)
    settings = get_settings(base_dir=args.base_dir)

    if args.command == "serve":
        host = args.host or settings.host
        port = args.port or settings.port
        runtime_settings = dataclasses.replace(settings, host=host, port=port)
        app = create_app(runtime_settings)
        boot = app.state.bootstrap
        print(f"LinkGuard starting on http://{host}:{port}")
        print(f"Admin Console: http://{host}:{port}/admin")
        if boot.get("admin_created") or boot.get("extension_key_created"):
            print("First-run credentials written to:", runtime_settings.data_dir / "first_run_credentials.txt")
            if boot.get("admin_password"):
                print(f"  Admin login: {boot['admin_user']} / {boot['admin_password']}")
            if boot.get("extension_key"):
                print(f"  Extension X-API-Key: {boot['extension_key']}")
        uvicorn.run(app, host=host, port=port, log_level="info")
        return 0

    db, mgr = _init_runtime(settings)

    if args.command == "retrain":
        seed_csv = settings.data_dir / "seed_urls.csv"
        if not seed_csv.exists():
            build_seed_dataset(seed_csv)
        feeds = list(args.feed)
        if args.use_default_feeds:
            feeds.extend(DEFAULT_PHISHING_FEEDS)
        elif not feeds:
            sample_feed = settings.data_dir / "sample_public_feed.txt"
            if sample_feed.exists():
                feeds.append(str(sample_feed))

        active_before = db.get_active_model_record()
        candidate = mgr.train_candidate(
            seed_csv=seed_csv,
            feed_sources=feeds,
            include_console_feedback=not args.no_console,
            version=args.version,
        )
        _print_comparison(active_before, candidate)

        if args.activate:
            mgr.activate_model(candidate["version"])
            print(f"Activated candidate model: {candidate['version']}")
        elif args.stage_only:
            print(f"Staged candidate model '{candidate['version']}'. Activate in Admin Console or via 'linkguard model activate {candidate['version']}'.")
        else:
            answer = input(f"Activate model '{candidate['version']}' now? [y/N]: ").strip().lower()
            if answer in ("y", "yes"):
                mgr.activate_model(candidate["version"])
                print(f"Activated candidate model: {candidate['version']}")
            else:
                print(f"Left '{candidate['version']}' staged (active model remains '{mgr.active_version}').")
        return 0

    if args.command == "model":
        if args.model_cmd == "list":
            for mv in db.list_model_versions():
                m = mv["metrics"]
                print(
                    f"{mv['version']:<20} status={mv['status']:<8} "
                    f"acc={_format_metric(m.get('accuracy'))} f1={_format_metric(m.get('f1'))} "
                    f"auc={_format_metric(m.get('roc_auc'))}"
                )
            return 0
        if args.model_cmd == "activate":
            mgr.activate_model(args.version)
            print(f"Activated model: {args.version}")
            return 0

    if args.command == "keys":
        if args.keys_cmd == "list":
            for k in db.list_api_keys():
                print(f"{k['id']}  {k['role']:<9} active={bool(k['active'])}  {k['key_prefix']}...  {k['name']}")
            return 0
        if args.keys_cmd == "create":
            raw, rec = db.create_api_key(args.name, role=args.role)
            print(f"Created {rec['role']} key '{rec['name']}' (id={rec['id']}): {raw}")
            return 0
        if args.keys_cmd == "revoke":
            if not db.revoke_api_key(args.key_id):
                print("Key not found", file=sys.stderr)
                return 1
            print(f"Revoked key {args.key_id}")
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
