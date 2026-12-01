"""ask(): VARDR's agent loop, in plain Python (no framework, decision D2).

    question -> [planner picks a tool -> drop unrequested filters -> run it (read-only)
                 -> number new evidence] x up to 3
             -> structured answer, each sentence citing [E#] -> citations checked against the evidence

Every model output is untrusted: tool calls are validated, answers' citations verified.
Nothing here can change state; the loop only reads.
"""

from __future__ import annotations

import sqlite3
import time
import urllib.error
from dataclasses import dataclass, field

from soc.ai.assistant import MAX_QUESTION_CHARS, clean
from soc.ai.llm import LLM
from soc.brain.answer import Numbered, Sentence, check_citations, evidence_block, render, write_answer
from soc.brain.planner import ground_filters, next_step
from soc.brain.tools import Evidence, lookup_evidence, run_tool

MAX_CALLS = 3           # tool calls per question: each planner round costs ~4-8 s on a laptop CPU


@dataclass
class TraceStep:
    tool: str
    args: dict
    note: str = ""
    errors: list[str] = field(default_factory=list)
    attempts: int = 1


@dataclass
class Answer:
    question: str
    text: str = ""                                              # rendered: "sentence [E1][E2]" per line
    sentences: list[Sentence] = field(default_factory=list)     # each sentence with its own evidence
    evidence: list[Numbered] = field(default_factory=list)
    trace: list[TraceStep] = field(default_factory=list)
    cited: list[str] = field(default_factory=list)
    invalid_citations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    model_calls: int = 0
    duration_s: float = 0.0


class _Evidence:
    """Numbers evidence E1, E2, ... across tool calls; the same item keeps its first label."""

    def __init__(self) -> None:
        self.items: list[Numbered] = []
        self._by_ref: dict[tuple[str, str], int] = {}

    def add(self, items: list[Evidence]) -> None:
        for ev in items:
            key = (ev.kind, ev.ref)
            if key in self._by_ref:                      # seen before: keep label, keep the richer text
                i = self._by_ref[key]
                if len(ev.text) > len(self.items[i].item.text):
                    self.items[i] = Numbered(self.items[i].label, ev)
                continue
            self._by_ref[key] = len(self.items)
            self.items.append(Numbered(f"E{len(self.items) + 1}", ev))


def _history(trace: list[TraceStep]) -> str:
    lines = []
    for i, t in enumerate(trace, 1):
        args = ", ".join(f"{k}={clean(v, 60)}" for k, v in t.args.items())
        outcome = ("ERROR: " + "; ".join(t.errors)) if t.errors else t.note
        lines.append(f"{i}. {clean(t.tool, 40)}({args}) -> {clean(outcome, 200)}")
    return "\n".join(lines)


def ask(conn: sqlite3.Connection, llm: LLM, question: str, max_calls: int = MAX_CALLS) -> Answer:
    q = clean(question, MAX_QUESTION_CHARS)
    out, ev = Answer(q), _Evidence()
    start = time.monotonic()
    try:
        made: set[str] = set()
        while len(out.trace) < max_calls:
            step = next_step(llm, q, _history(out.trace), evidence_block(ev.items, ""), allow_answer=bool(out.trace))
            out.model_calls += step.attempts
            if step.errors:                  # two bad replies: costs a round; the model sees why next round
                out.trace.append(TraceStep(step.tool or "?", step.args, errors=step.errors, attempts=step.attempts))
                continue
            if step.action != "call":
                break
            args, dropped = ground_filters(step.tool, step.args, q)
            key = f"{step.tool}:{sorted(args.items())}"
            if key in made:                                      # the model is going in circles
                break
            made.add(key)
            result = run_tool(conn, step.tool, args)
            note = result.note + (f" (dropped unrequested filter: {', '.join(dropped)})" if dropped else "")
            out.trace.append(TraceStep(step.tool, result.args, note, result.errors, step.attempts))
            if not result.errors:
                ev.add([lookup_evidence(result), *result.evidence])
        out.evidence = ev.items
        draft = write_answer(llm, q, ev.items, _history(out.trace))
        out.model_calls += draft.attempts
        out.sentences, out.text = draft.sentences, render(draft.sentences)
        if draft.errors:
            out.warnings.append("the model gave no valid answer: " + "; ".join(draft.errors))
        if draft.cut_off:
            out.warnings.append("the answer was cut off by the token limit")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        out.evidence = ev.items
        out.warnings.append(f"model call failed: {exc}")
        out.duration_s = time.monotonic() - start
        return out
    out.duration_s = time.monotonic() - start
    out.cited, out.invalid_citations = check_citations(out.text, len(out.evidence))
    if not out.text:
        pass
    elif not out.evidence:
        out.warnings.append("no evidence was found, so this answer is not grounded in your data")
    elif not out.cited:
        out.warnings.append("the answer has no citations: treat it as unverified")
    if out.invalid_citations:
        out.warnings.append("the answer cites evidence that does not exist: " + ", ".join(out.invalid_citations))
    return out
