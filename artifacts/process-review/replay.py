"""Recalculate both bundled examples; no network or Streamlit installation needed."""

import argparse
from pathlib import Path

from process_review.analyze import assess
from process_review.evidence import Bundle
from process_review.export import html_report, json_report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--out",
        type=Path,
        default=Path("reports"),
        help="каталог, в который записать HTML и JSON",
    )
    args = p.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for d in sorted((Path(__file__).resolve().parent / "examples").iterdir()):
        if not (d / "manifest.json").is_file():
            continue
        r = assess(Bundle.load(d))
        (args.out / (d.name + ".html")).write_bytes(html_report(r))
        (args.out / (d.name + ".json")).write_bytes(json_report(r))
        print(r["settings"]["repo"], r["settings"]["ref"], "—", r["verdict"])


if __name__ == "__main__":
    main()
