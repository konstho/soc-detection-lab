import argparse
from pathlib import Path

from .parser import parse_auth_log
from .detection_rules import run_all_rules
from .report import render_markdown

def main():
    ap = argparse.ArgumentParser(description="Mini SOC log detection lab (auth.log).")
    ap.add_argument("--log", required=True, help="Path to auth.log")
    ap.add_argument("--year", type=int, default=None, help="Year to assume for timestamps (optional).")
    ap.add_argument("--out", default="report/findings.md", help="Output markdown report path.")
    args = ap.parse_args()

    log_path = Path(args.log)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with log_path.open("r", encoding="utf-8", errors="ignore") as f:
        events = parse_auth_log(f.readlines(), year=args.year)

    alerts = run_all_rules(events)

    md = render_markdown(alerts)
    out_path.write_text(md, encoding="utf-8")

    print(f"Parsed events: {len(events)}")
    print(f"Generated alerts: {len(alerts)}")
    print(f"Wrote report: {out_path}")

if __name__ == "__main__":
    main()
