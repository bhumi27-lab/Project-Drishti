"""Download MITRE ATT&CK Enterprise (STIX 2.1) and keep the live techniques.

Writes:
  data/mitre/enterprise-attack.json   the bundle as downloaded (git-ignored, ~45 MB)
  data/mitre/techniques.json          techniques + sub-techniques, not revoked or deprecated (git-ignored)
  data/mitre/attack_version.yaml      ATT&CK version, source URL, SHA-256 and counts (kept in git)

Run from the repo root:
  backend\\.venv\\Scripts\\python.exe scripts\\download_mitre.py                 # latest release
  backend\\.venv\\Scripts\\python.exe scripts\\download_mitre.py --version 18.1  # a pinned release
  backend\\.venv\\Scripts\\python.exe scripts\\download_mitre.py --from-file data\\mitre\\enterprise-attack.json
"""

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import httpx
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.rag.mitre_data import BUNDLE_PATH, TECHNIQUES_PATH, VERSION_PATH, parse_bundle, save_techniques, stix_url  # noqa: E402


def download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".part")
    with httpx.stream("GET", url, timeout=httpx.Timeout(30.0, read=120.0), follow_redirects=True,
                      headers={"User-Agent": "drishti-mitre-download"}) as r:
        r.raise_for_status()
        with tmp.open("wb") as f:
            for chunk in r.iter_bytes(1 << 16):
                f.write(chunk)
    tmp.replace(dest)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", help="ATT&CK release to pin, e.g. 18.1 (default: latest)")
    ap.add_argument("--from-file", type=Path, help="use a bundle already on disk instead of downloading")
    args = ap.parse_args()

    if args.from_file:
        bundle_path, source = args.from_file, str(args.from_file)
    else:
        source = stix_url(args.version)
        print(f"downloading {source}")
        download(source, BUNDLE_PATH)
        bundle_path = BUNDLE_PATH

    raw = bundle_path.read_bytes()
    release = parse_bundle(json.loads(raw))
    save_techniques(release, TECHNIQUES_PATH)

    subs = sum(t.is_subtechnique for t in release.techniques)
    info = {
        "domain": "enterprise-attack",
        "attack_version": release.attack_version,
        "stix_spec_version": release.spec_version,
        "collection_modified": release.modified,
        "source": source,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "downloaded_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "kept": {"techniques": len(release.techniques) - subs, "sub_techniques": subs, "total": len(release.techniques)},
        "filter": "attack-pattern with a mitre-attack T-id; not revoked, not x_mitre_deprecated",
    }
    VERSION_PATH.write_text(
        "# Written by scripts/download_mitre.py; the bundle and techniques.json are git-ignored.\n"
        + yaml.safe_dump(info, sort_keys=False),
        encoding="utf-8",
    )
    print(f"ATT&CK Enterprise v{release.attack_version}: kept {info['kept']['techniques']} techniques "
          f"+ {subs} sub-techniques = {len(release.techniques)}")
    print(f"wrote {TECHNIQUES_PATH.relative_to(ROOT)} and {VERSION_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
