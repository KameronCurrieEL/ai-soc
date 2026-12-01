"""Ask VARDR a question from the terminal.

    make ask Q="what happened this week?"
    python -m soc.brain "who is 203.0.113.7?" [--db data/outputs/soc.db]

The database is opened read-only at the SQLite level: a second guarantee on top of the
read-only tools. The model's text is printed with control characters stripped (it can echo
log content, and terminal escape sequences could rewrite what you see).
"""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
from pathlib import Path

from soc.agent.store import DB_PATH
from soc.ai.llm import llm_from_env
from soc.brain.ask import Answer, ask
from soc.checks import load_env

_CONTROL_KEEP_NEWLINE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def open_readonly(path: Path) -> sqlite3.Connection:
    if not path.exists():
        raise FileNotFoundError(f"{path} not found: run the pipeline first (make soc ARGS=\"run --last 24h\")")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def render(a: Answer) -> str:
    lines = []
    for i, t in enumerate(a.trace, 1):
        args = ", ".join(f"{k}={v}" for k, v in t.args.items())
        retry = " (after a retry)" if t.attempts > 1 else ""
        result = ("ERROR " + "; ".join(t.errors)) if t.errors else t.note
        lines.append(f"  › {i}. {t.tool}({args}){retry} -> {result}")
    lines += ["", "VARDR › " + _CONTROL_KEEP_NEWLINE.sub(" ", a.text or "(no answer)").replace("\n", "\n        "), ""]
    for n in a.evidence:
        mark = "*" if n.label in a.cited else " "
        lines.append(f" {mark}{n.label:>4} [{n.item.kind}] {n.item.text[:110]}\n        {n.item.url}")
    for w in a.warnings:
        lines.append(f"  ! {w}")
    lines.append(f"\n  {a.model_calls} model calls, {a.duration_s:.1f} s. * = cited in the answer")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m soc.brain", description="Ask VARDR a question.")
    parser.add_argument("question")
    parser.add_argument("--db", type=Path, default=DB_PATH)
    args = parser.parse_args(argv)
    try:
        conn = open_readonly(args.db)
        llm = llm_from_env(load_env())
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"VARDR is looking into: {args.question}", file=sys.stderr)
    answer = ask(conn, llm, args.question)
    print(render(answer))
    return 0 if answer.text and not answer.invalid_citations else 1


if __name__ == "__main__":
    sys.exit(main())
