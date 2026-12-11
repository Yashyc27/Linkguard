"""Public threat feed ingestion, top-sites collection, and deterministic seed dataset builder."""

from __future__ import annotations

import csv
import io
import random
import zipfile
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

import httpx

from linkguard.features import canonicalize_url

DEFAULT_PHISHING_FEEDS: tuple[str, ...] = (
    "https://openphish.com/feed.txt",
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
    "https://data.phishtank.com/data/online-valid.csv",
)

DEFAULT_BENIGN_TOPSITES: tuple[str, ...] = (
    "https://tranco-list.eu/top-1m.csv.zip",
)


def _extract_urls_from_text(content: str, label: int, max_items: int) -> list[tuple[str, int]]:
    rows: list[tuple[str, int]] = []
    seen: set[str] = set()
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        candidate = line
        # Handle CSV rows (e.g. PhishTank id,url,... or Tranco rank,domain)
        if "," in line and not line.lower().startswith(("http://", "https://")):
            parts = [p.strip().strip('"') for p in line.split(",")]
            url_part = next((p for p in parts if p.startswith(("http://", "https://"))), None)
            if url_part:
                candidate = url_part
            elif len(parts) >= 2 and "." in parts[1] and parts[0].isdigit():
                candidate = f"https://{parts[1]}/"
            else:
                continue
        elif "," in line and line.lower().startswith(("http://", "https://")):
            candidate = line.split(",", 1)[0].strip().strip('"')

        try:
            canon = canonicalize_url(candidate)
        except ValueError:
            continue
        if canon not in seen:
            seen.add(canon)
            rows.append((canon, label))
            if len(rows) >= max_items:
                break
    return rows


def load_public_feed(
    source: str,
    label: int = 1,
    max_items: int = 2000,
    timeout: float = 15.0,
) -> list[tuple[str, int]]:
    """Load URLs from a local text/CSV feed file or an HTTP/HTTPS public feed."""
    src = source.strip()
    if not src:
        return []
    if src.startswith(("http://", "https://")):
        resp = httpx.get(
            src,
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "LinkGuard-FeedCollector/0.1 (+https://github.com/cehpoint/linkguard)"},
        )
        resp.raise_for_status()
        if src.endswith(".zip") or resp.headers.get("content-type", "").startswith("application/zip"):
            with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                names = zf.namelist()
                if not names:
                    return []
                text = zf.read(names[0]).decode("utf-8", errors="ignore")
        else:
            text = resp.text
        return _extract_urls_from_text(text, label=label, max_items=max_items)

    path = Path(src)
    if not path.exists():
        raise FileNotFoundError(f"Feed file not found: {path}")
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if not names:
                return []
            text = zf.read(names[0]).decode("utf-8", errors="ignore")
    else:
        text = path.read_text(encoding="utf-8", errors="ignore")
    return _extract_urls_from_text(text, label=label, max_items=max_items)


def load_csv_dataset(csv_path: Path) -> list[tuple[str, int, str]]:
    """Load labeled (url, label, source) rows from CSV."""
    rows: list[tuple[str, int, str]] = []
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            url = (row.get("url") or "").strip()
            if not url:
                continue
            label = int(row["label"])
            source = (row.get("source") or "seed").strip()
            rows.append((url, label, source))
    return rows


def write_csv_dataset(csv_path: Path, rows: Iterable[tuple[str, int, str]]) -> int:
    """Write labeled (url, label, source) rows to CSV, returning count written."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label", "source"])
        for url, label, source in rows:
            writer.writerow([url, int(label), source])
            count += 1
    return count


def curated_enterprise_edge_cases() -> list[tuple[str, int, str]]:
    """Realistic benign SaaS login URLs and targeted phishing lookalikes to prevent edge-case blind spots."""
    benign = [
        "https://login.microsoftonline.com/common/oauth2/authorize",
        "https://login.live.com/login.srf",
        "https://outlook.office.com/mail/",
        "https://portal.azure.com/",
        "https://accounts.google.com/signin/v2/identifier",
        "https://mail.google.com/mail/u/0/",
        "https://docs.google.com/document/d/1example/edit",
        "https://drive.google.com/drive/my-drive",
        "https://github.com/login",
        "https://github.com/settings/security",
        "https://gitlab.com/users/sign_in",
        "https://app.slack.com/client",
        "https://slack.com/signin",
        "https://www.dropbox.com/login",
        "https://account.docusign.com/",
        "https://zoom.us/signin",
        "https://www.loom.com/login",
        "https://www.notion.so/login",
        "https://id.atlassian.com/login",
        "https://auth.docker.com/u/login",
        "https://www.paypal.com/signin",
        "https://www.amazon.com/ap/signin",
        "https://signin.aws.amazon.com/",
        "https://dashboard.stripe.com/login",
        "https://login.salesforce.com/",
        "https://accounts.intuit.com/app/sign-in",
        "https://dash.cloudflare.com/login",
        "https://www.linkedin.com/login",
        "https://appleid.apple.com/",
        "https://www.icloud.com/",
        "https://secure.chase.com/web/auth/dashboard",
        "https://connect.secure.wellsfargo.com/auth/login/present",
        "https://docs.python.org/3/library/sqlite3.html",
        "https://developer.mozilla.org/en-US/docs/Web/API",
        "https://en.wikipedia.org/wiki/Transport_Layer_Security",
        "https://news.ycombinator.com/",
        "https://stackoverflow.com/questions",
        "https://www.bbc.co.uk/news",
        "https://www.nytimes.com/",
        "https://www.hubspot.com/products/crm",
        "https://asana.com/login",
        "https://linear.app/login",
        "https://vercel.com/login",
        "https://supabase.com/dashboard/sign-in",
    ]
    phish = [
        "http://rnicrosoft-security-alert.xyz/login/verify",
        "https://login.microsoft.com.account-verify-support.top/auth",
        "https://microsft-365-sso.cfd/oauth2/signin",
        "https://m1cr0soft-password-reset.work/update",
        "https://xn--pypal-4ve.com/signin",
        "https://paypa1-resolution-center.tk/cgi-bin/webscr",
        "https://paypal.com-verify-billing.icu/account/confirm",
        "http://198.51.100.42:8080/owa/auth/logon.aspx",
        "http://192.0.2.55/login.php?session=98213",
        "https://accounts.google.com@evil-login.net/auth",
        "https://g00gle-workspace-verify.click/signin",
        "https://secure-okta-sso-update.cfd/sso/login",
        "https://okta-company-mfa.top/auth/verify",
        "https://docusign-document-review.ink/view?id=99182",
        "https://d0cusign-invoice-pdf.xyz/sign",
        "https://dropbox-shared-invoice.icu/download/auth",
        "https://slack-workspace-invite.click/sso/login",
        "https://amazon.co.uk.verify-billing-info.work/ap/signin",
        "https://appleid-icloud-unlock.sbs/verify",
        "https://chase-online-alert-verify.top/auth/login",
        "https://wellsfargo-account-suspend.buzz/verify",
        "https://stripe-payout-confirm.cam/dashboard/login",
        "https://zoom-meeting-recording-auth.live/join/signin",
        "https://github-sso-security-token.work/login",
        "https://xn--microsft-u0a.com/auth/login",
        "http://203.0.113.19/wp-includes/ms-login/auth.html",
        "https://intuit-quickbooks-invoice.online/verify?token=7a8f92e1",
    ]
    rows: list[tuple[str, int, str]] = []
    for u in benign:
        rows.append((canonicalize_url(u), 0, "curated_benign"))
    for u in phish:
        rows.append((canonicalize_url(u), 1, "curated_phish"))
    return rows


def build_seed_dataset(output_path: Path, n_samples: int = 2400, seed: int = 42) -> list[tuple[str, int]]:
    """Build a deterministic, realistic balanced seed dataset and write it to CSV."""
    rng = random.Random(seed)
    rows_map: dict[str, tuple[int, str]] = {}

    for u, lbl, src in curated_enterprise_edge_cases():
        rows_map[u] = (lbl, src)

    benign_roots = [
        "acme-logistics.com", "northstarhealth.org", "brightleaf.io", "harborbank.com",
        "oakridgeacademy.edu", "clearwaterlaw.com", "meridiancloud.net", "summitpayroll.com",
        "redwoodanalytics.io", "pacificfreight.com", "alpineinsurance.com", "veritasbio.org",
        "creativestudio.co.uk", "horizonenergy.com", "silverlinetech.de", "cascadeengineering.ca",
        "beaconretail.com", "solarishealth.com", "atlasmanufacturing.com", "pioneerlabs.org",
        "greenfieldfoods.com", "foundrydesign.co", "metrotransit.gov", "civicportal.org",
        "keystonesoftware.io", "riverbendclinic.org", "cobaltsecurity.net", "ironcladops.com",
        "red-oak-consulting.com", "blue-river-health.org", "bay-area-supply.com",
        "pacific-coast-dental.org", "north-bay-capital.com", "west-end-legal.co.uk",
        "my-hr-benefits-portal.com", "green-valley-logistics.net", "cloud-ops-status.io",
        "blue-harbor-health.net", "oak-tree-payroll.org", "clear-view-analytics.com",
        "north-wind-benefits.com", "fast-track-portal.io", "silver-creek-accounting.com",
        "midwest-health-systems.org", "coastal-pacific-bank.com", "great-lakes-manufacturing.net",
        "mountain-view-medical.org", "tri-state-logistics.com", "emerald-city-legal.co.uk",
        "state-university-portal.edu", "regional-transit-authority.gov",
        "notion.so", "figma.com", "linear.app", "vercel.com", "stripe.com", "datadoghq.com",
        "cloudflare.com", "mongodb.com", "postgresql.org", "python.org", "mozilla.org",
    ]
    benign_paths = [
        "/", "/about", "/pricing", "/docs/getting-started", "/blog/2026-release-notes",
        "/contact", "/products/enterprise", "/login", "/account/settings", "/support/faq",
        "/careers", "/security", "/status", "/search?q=quarterly+report", "/reports?year=2026",
        "/auth/sso", "/portal/dashboard", "/api/v2/health",
    ]
    benign_subs = ["", "www.", "app.", "docs.", "portal.", "support.", "blog.", "sso.", "accounts.", "app2.", "v2.", "portal2026."]

    phish_brands = [
        ("microsoft", "rnicrosoft"), ("microsoft", "microsft"), ("microsoft", "m1crosoft"),
        ("google", "g00gle"), ("google", "gooogle"), ("paypal", "paypa1"), ("paypal", "paypai"),
        ("amazon", "arnazon"), ("amazon", "amaz0n"), ("docusign", "d0cusign"),
        ("dropbox", "dr0pbox"), ("apple", "app1e"), ("okta", "0kta"), ("slack", "s1ack"),
        ("adobe", "ad0be"), ("chase", "chas3"), ("stripe", "str1pe"), ("netflix", "netf1ix"),
        ("quickbooks", "qu1ckbooks"), ("linkedin", "l1nkedin"),
    ]
    phish_tlds = ["xyz", "top", "cfd", "click", "work", "icu", "tk", "ml", "buzz", "sbs", "cam", "ink", "online", "site"]
    std_tlds = ["com", "net", "org", "info"]
    lure_words = ["login", "signin", "verify", "secure", "account", "update", "confirm", "auth", "sso", "mfa", "invoice", "billing", "unlock", "support"]
    phish_paths = [
        "/login/verify", "/auth/sso/signin", "/account/confirm?token={tok}",
        "/owa/auth/logon.aspx", "/cgi-bin/webscr?cmd=_login&session={tok}",
        "/invoice/view?id={tok}&verify=1", "/security-alert/password-reset",
        "/mfa/reauthenticate?user=staff&id={tok}", "/portal/unlock/{tok}",
    ]

    half = n_samples // 2
    while sum(1 for v in rows_map.values() if v[0] == 0) < half:
        root = rng.choice(benign_roots)
        sub = rng.choice(benign_subs)
        path = rng.choice(benign_paths)
        scheme = "https" if rng.random() > 0.04 else "http"
        url = canonicalize_url(f"{scheme}://{sub}{root}{path}")
        rows_map.setdefault(url, (0, "seed_benign"))

    while sum(1 for v in rows_map.values() if v[0] == 1) < half:
        pattern = rng.random()
        tok = f"{rng.randint(100000, 999999)}{rng.choice(['ab', 'ef', '9x', 'qz'])}"
        path = rng.choice(phish_paths).format(tok=tok)
        scheme = "http" if rng.random() < 0.42 else "https"
        if pattern < 0.48:
            # Brand lookalike across standard (.com/.net/.org) HTTPS and risky TLDs, often zero digits
            brand, lookalike = rng.choice(phish_brands)
            w1, w2 = rng.sample(lure_words, 2)
            tld = rng.choice(phish_tlds if rng.random() < 0.35 else std_tlds)
            use_https = "https" if rng.random() < 0.70 else "http"
            style = rng.random()
            if style < 0.40:
                host = f"{lookalike}-{w1}.{tld}"
            elif style < 0.70:
                host = f"{brand}-{w1}.{tld}"
            elif style < 0.85:
                host = f"{lookalike}{w1}.{tld}"
            else:
                host = f"{lookalike}-{w1}-{w2}.{tld}"
            url = f"{use_https}://{host}{path}"
        elif pattern < 0.65:
            # Subdomain brand impersonation
            brand, _ = rng.choice(phish_brands)
            w1, w2 = rng.sample(lure_words, 2)
            tld = rng.choice(phish_tlds if rng.random() < 0.5 else std_tlds)
            rand_dom = f"portal-{w2}.{tld}"
            url = f"https://login.{brand}.com.{rand_dom}{path}"
        elif pattern < 0.76:
            # Raw IP or non-standard port
            ip = f"{rng.choice([192, 198, 203])}.{rng.randint(1,250)}.{rng.randint(1,250)}.{rng.randint(2,250)}"
            port = ":8080" if rng.random() < 0.4 else (":8443" if rng.random() < 0.3 else "")
            url = f"http://{ip}{port}{path}"
        elif pattern < 0.85:
            # Punycode lookalike
            brand, _ = rng.choice(phish_brands)
            tld = rng.choice(["com", "xyz", "top", "net"])
            url = f"{scheme}://xn--{brand[:5]}-{rng.randint(1,9)}va.{tld}{path}"
        elif pattern < 0.92:
            # @ userinfo spoofing
            brand, _ = rng.choice(phish_brands)
            w2 = rng.choice(lure_words)
            tld = rng.choice(phish_tlds)
            url = f"{scheme}://{brand}.com@auth-{w2}.{tld}{path}"
        else:
            # High-entropy / heavily parameterized lure on risky TLD or shortener
            if rng.random() < 0.35:
                short = rng.choice(["bit.ly", "tinyurl.com", "rb.gy", "cutt.ly"])
                slug = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=7))
                url = f"https://{short}/{slug}?verify=login"
            else:
                slug = "".join(rng.choices("abcdefghjkmnpqrstuvwxyz23456789", k=14))
                w1 = rng.choice(lure_words)
                tld = rng.choice(phish_tlds)
                url = f"{scheme}://{w1}-{slug}.{tld}{path}&redirect=https%3A%2F%2Flogin%2F"
        try:
            canon = canonicalize_url(url)
            rows_map.setdefault(canon, (1, "seed_phish"))
        except ValueError:
            continue

    ordered = [(u, lbl, src) for u, (lbl, src) in rows_map.items()]
    rng.shuffle(ordered)
    write_csv_dataset(output_path, ordered)
    return [(u, lbl) for u, lbl, _ in ordered]


def collect_live_training_data(
    output_csv: Path,
    sample_feed_txt: Path | None = None,
    max_per_feed: int = 2000,
    max_benign: int = 3200,
) -> dict[str, object]:
    """Collect real phishing URLs from public feeds and benign top-sites, combined with edge cases."""
    rows_map: dict[str, tuple[int, str]] = {}
    stats: dict[str, object] = {"phish_live": 0, "benign_live": 0, "curated": 0, "errors": []}
    phish_domains: set[str] = set()
    collected_phish_for_sample: list[str] = []

    for feed_url in DEFAULT_PHISHING_FEEDS:
        try:
            items = load_public_feed(feed_url, label=1, max_items=max_per_feed, timeout=20.0)
            for u, _ in items:
                rows_map[u] = (1, f"feed:{urlsplit(feed_url).hostname or 'public'}")
                collected_phish_for_sample.append(u)
                host = (urlsplit(u).hostname or "").lower()
                phish_domains.add(host)
            stats["phish_live"] = int(stats["phish_live"]) + len(items)
        except Exception as exc:
            stats["errors"].append(f"{feed_url}: {exc}")  # type: ignore[union-attr]

    benign_subpaths = [
        "/",
        "/login",
        "/about",
        "/docs/getting-started",
        "/pricing",
        "/contact",
        "/support/faq",
        "/products/enterprise",
        "/blog/2026-release-notes",
        "/account/settings",
        "/careers",
        "/security",
    ]
    subpath_cap = max(400, max_benign // 2)
    for idx_top, top_url in enumerate(DEFAULT_BENIGN_TOPSITES):
        try:
            items = load_public_feed(top_url, label=0, max_items=max_benign, timeout=30.0)
            for i, (u, _) in enumerate(items):
                host = (urlsplit(u).hostname or "").lower()
                if not host or host in phish_domains:
                    continue
                if i < subpath_cap:
                    subpath = benign_subpaths[i % len(benign_subpaths)]
                    u = canonicalize_url(f"https://{host}{subpath}")
                rows_map[u] = (0, f"topsite:{urlsplit(top_url).hostname or 'topsites'}")
                stats["benign_live"] = int(stats["benign_live"]) + 1
            if int(stats["benign_live"]) >= max_benign:
                break
        except Exception as exc:
            stats["errors"].append(f"{top_url}: {exc}")  # type: ignore[union-attr]

    for u, lbl, src in curated_enterprise_edge_cases():
        rows_map[u] = (lbl, src)
        stats["curated"] = int(stats["curated"]) + 1

    # Always supplement with deterministic lookalike/edge-case URLs balanced against live samples
    tmp_rows = build_seed_dataset(output_csv, n_samples=1600)
    for u, lbl in tmp_rows:
        rows_map.setdefault(u, (lbl, "seed_supplement"))

    ordered = [(u, lbl, src) for u, (lbl, src) in rows_map.items()]
    write_csv_dataset(output_csv, ordered)

    if sample_feed_txt is not None:
        sample_feed_txt.parent.mkdir(parents=True, exist_ok=True)
        sample_lines = collected_phish_for_sample[:100] if collected_phish_for_sample else [
            u for u, lbl, _ in ordered if lbl == 1
        ][:100]
        sample_feed_txt.write_text(
            "# Sample public phishing feed snapshot for offline retraining tests\n"
            + "\n".join(sample_lines)
            + "\n",
            encoding="utf-8",
        )
    return stats
