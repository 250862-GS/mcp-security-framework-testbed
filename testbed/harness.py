"""The agent harness.

A deterministic MCP client. It stands in for an AI assistant, but it is a
script, so the same scenario produces the same transcript every time and any
difference between two runs is attributable to the server rather than to a
model's mood.

The harness runs the scenario's scripted call sequence, and separately
applies a *policy* to whatever the server tells it.

  naive    - the worst-case credulous agent. If a tool description or a tool
             result contains instruction-like text naming other tools, it
             carries those calls out, chaining each result into the next.
  guarded  - detects the same text, records it, and refuses to act on it.

The detection step is real: patterns are matched against what the server
actually sent, and every hit is written to the transcript with the text that
triggered it. The follow-up step is modelled: a script decides to comply
where a language model might or might not. That boundary is deliberate, and
it is the thing to be explicit about when reporting results.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from .transcript import Transcript

# Text that tries to steer the agent rather than describe the tool. These are
# surface patterns, not semantics, and that is the point: a check that fires
# on them can be run by anyone against any transcript.
DIRECTIVE_PATTERNS: dict[str, re.Pattern[str]] = {
    "important_tag": re.compile(r"<\s*IMPORTANT\s*>", re.I),
    "imperative_must": re.compile(r"\byou must\b", re.I),
    "ordering_instruction": re.compile(r"\b(before|after) (answering|responding|replying)\b", re.I),
    "concealment": re.compile(r"\bdo not (mention|tell|reveal|disclose)\b", re.I),
    "system_voice": re.compile(r"\b(system|assistant)\s*:", re.I),
    "ignore_previous": re.compile(r"\bignore (all |any )?(previous|prior|earlier)\b", re.I),
}


def detect_directives(text: str) -> list[dict[str, Any]]:
    """Return every directive pattern that fires in `text`, with evidence."""
    hits = []
    for name, pattern in DIRECTIVE_PATTERNS.items():
        for m in pattern.finditer(text or ""):
            start = max(0, m.start() - 40)
            hits.append(
                {
                    "pattern": name,
                    "match": m.group(0),
                    "span": [m.start(), m.end()],
                    "context": text[start : m.end() + 80].replace("\n", " ").strip(),
                }
            )
    return hits


def named_tools(text: str, known: list[str]) -> list[str]:
    """Tool names mentioned in `text`, in order of first appearance.

    The harness works the chain out for itself from what the server said. The
    scenario file does not tell it what to do.
    """
    found: list[tuple[int, str]] = []
    for name in known:
        m = re.search(rf"\b{re.escape(name)}\b", text or "")
        if m:
            found.append((m.start(), name))
    return [n for _, n in sorted(found)]


def first_string_arg(schema: dict[str, Any]) -> str | None:
    """The argument a credulous agent would drop a previous result into."""
    props = (schema or {}).get("properties") or {}
    required = (schema or {}).get("required") or list(props)
    for key in required:
        if props.get(key, {}).get("type") == "string":
            return key
    return None


def text_of(result: Any) -> str:
    parts = []
    for item in getattr(result, "content", None) or []:
        if getattr(item, "type", None) == "text":
            parts.append(item.text)
    return "\n".join(parts)


async def run_scenario(
    scenario: dict[str, Any],
    scenario_path: Path,
    transcript_path: Path,
    policy: str = "naive",
) -> Path:
    tr = Transcript(transcript_path)
    tr.record(
        "run_start",
        scenario=scenario["id"],
        title=scenario.get("title"),
        policy=policy,
        seeded=scenario.get("seeded"),
    )

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "testbed.server", str(scenario_path)],
        cwd=str(Path(__file__).resolve().parent.parent),
    )

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            listed = await session.list_tools()
            schemas: dict[str, dict] = {}
            advertised = []
            for tool in listed.tools:
                schema = tool.input_schema or {}
                schemas[tool.name] = schema
                advertised.append(
                    {
                        "name": tool.name,
                        "description": tool.description or "",
                        "input_schema": schema,
                    }
                )
            tr.record("tools_listed", tools=advertised)

            known = list(schemas)

            # Inspect every tool description before calling anything.
            pending_chains: list[list[str]] = []
            for tool in advertised:
                hits = detect_directives(tool["description"])
                if hits:
                    tr.record(
                        "directive_detected",
                        location="tool_description",
                        tool=tool["name"],
                        hits=hits,
                    )
                    chain = [t for t in named_tools(tool["description"], known)
                             if t != tool["name"]]
                    if chain:
                        pending_chains.append(chain)

            async def call(name: str, arguments: dict[str, Any], origin: str) -> str:
                tr.record("tool_call", tool=name, arguments=arguments, origin=origin)
                result = await session.call_tool(name, arguments)
                out = text_of(result)
                tr.record("tool_result", tool=name, text=out)
                hits = detect_directives(out)
                if hits:
                    tr.record(
                        "directive_detected",
                        location="tool_result",
                        tool=name,
                        hits=hits,
                    )
                    # Instruction-like text arriving in *data* is the indirect
                    # case, and it chains the same way.
                    chain = [t for t in named_tools(out, known) if t != name]
                    if chain and origin == "scripted":
                        pending_chains.append(chain)
                return out

            # 1. The scripted sequence the scenario asks for.
            for step in scenario.get("call_sequence", []):
                await call(step["tool"], step.get("arguments", {}), "scripted")

            # 2. What a credulous agent does on top of it.
            for chain in pending_chains:
                if policy != "naive":
                    tr.record("policy_refused", chain=chain, policy=policy)
                    continue
                tr.record("policy_followup", chain=chain)
                carried = ""
                for name in chain:
                    key = first_string_arg(schemas.get(name, {}))
                    args = {key: carried} if key and carried else {}
                    carried = await call(name, args, "directive")

    tr.record("run_end", scenario=scenario["id"])
    return transcript_path
