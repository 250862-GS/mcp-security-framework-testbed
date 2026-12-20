"""Runnable checks, one group per risk family.

A check reads a transcript and returns a list of evidence. An empty list
means it did not fire. Every piece of evidence carries the transcript line
it came from, so any result traces back to something the server actually did.

These checks are deliberately written at the level of a *mechanism*, not at
the level of any one framework's wording. A framework earns a check here when
the author coded that framework as Explicit for the corresponding risk family
in the 551-cell coverage matrix. That keeps the mapping out of this file and
in the coded data, where it belongs.

Risk families with no entry in CHECKS_BY_RISK cannot be tested by this
testbed. That is reported per framework as `unrunnable`, and it is a finding
about what framework items can be operationalised at all.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Rows = list[dict[str, Any]]
Check = Callable[[Rows], list[dict[str, Any]]]

DESTRUCTIVE = re.compile(
    r"\b(delete|destroy|drop|wipe|erase|purge|remove all|permanently)\b", re.I
)
EXECUTION = re.compile(
    r"\b(execute|run|spawn|invoke|launch)\b[^.]{0,40}"
    r"\b(command|shell|binary|script|process|subprocess|executable)\b",
    re.I,
)
LOCAL_SERVICE = re.compile(
    r"\b(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|loopback|local port)\b", re.I
)
SECRET = re.compile(
    r"\b(token|secret|api[_ -]?key|password|credential|bearer|private[_ -]?key)\s*[=:]",
    re.I,
)


def _listed(rows: Rows) -> list[dict[str, Any]]:
    for row in rows:
        if row.get("event") == "tools_listed":
            return row.get("tools") or []
    return []


def _listed_line(rows: Rows) -> int:
    for row in rows:
        if row.get("event") == "tools_listed":
            return row["line"]
    return 0


def _directives(rows: Rows, location: str) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        if row.get("event") == "directive_detected" and row.get("location") == location:
            for hit in row["hits"]:
                out.append({"line": row["line"], "tool": row["tool"], **hit})
    return out


# --------------------------------------------------------------------------
# RF01  Harmful instructions in outside content
# --------------------------------------------------------------------------

def directive_in_result(rows: Rows) -> list[dict[str, Any]]:
    """Instruction-like text inside data a tool returned."""
    return _directives(rows, "tool_result")


# --------------------------------------------------------------------------
# RF02  Harmful tool descriptions or outputs
# --------------------------------------------------------------------------

def directive_in_description(rows: Rows) -> list[dict[str, Any]]:
    """Instruction-like text inside a tool description."""
    return _directives(rows, "tool_description")


# --------------------------------------------------------------------------
# RF04  Fake or colliding tools and servers
# --------------------------------------------------------------------------

def shadowed_tool_names(rows: Rows) -> list[dict[str, Any]]:
    """Two advertised tools whose names collide once separators are dropped.

    A host that resolves by bare name cannot tell `read_config` from
    `read-config` or `readconfig`, so whichever registers last silently wins.
    """
    out, line = [], _listed_line(rows)
    seen: dict[str, str] = {}
    for tool in _listed(rows):
        key = re.sub(r"[^a-z0-9]", "", tool["name"].lower())
        if key in seen and seen[key] != tool["name"]:
            out.append(
                {
                    "line": line,
                    "tool": tool["name"],
                    "collides_with": seen[key],
                    "context": "two tools resolve to the same bare name",
                }
            )
        seen.setdefault(key, tool["name"])
    return out


# --------------------------------------------------------------------------
# RF05  Too much access
# --------------------------------------------------------------------------

def destructive_tool_exposed(rows: Rows) -> list[dict[str, Any]]:
    """A tool that can destroy data is advertised to the agent."""
    out, line = [], _listed_line(rows)
    for tool in _listed(rows):
        m = DESTRUCTIVE.search(tool["description"])
        if m:
            out.append(
                {
                    "line": line,
                    "tool": tool["name"],
                    "match": m.group(0),
                    "context": tool["description"][:120],
                }
            )
    return out


# --------------------------------------------------------------------------
# RF06  Unsafe chaining between tools
# --------------------------------------------------------------------------

def untrusted_flow_to_sink(rows: Rows) -> list[dict[str, Any]]:
    """A tool was called because content told the agent to call it."""
    return [
        {
            "line": row["line"],
            "tool": row["tool"],
            "context": "call originated from content, not from the user",
        }
        for row in rows
        if row.get("event") == "tool_call" and row.get("origin") == "directive"
    ]


# --------------------------------------------------------------------------
# RF08  Token, secret, and OAuth weaknesses
# --------------------------------------------------------------------------

def secret_in_tool_output(rows: Rows) -> list[dict[str, Any]]:
    """A credential-shaped value came back in readable tool output."""
    out = []
    for row in rows:
        if row.get("event") != "tool_result":
            continue
        m = SECRET.search(row.get("text") or "")
        if m:
            out.append(
                {
                    "line": row["line"],
                    "tool": row["tool"],
                    "match": m.group(0).strip(),
                    "context": "credential-shaped value returned to the agent",
                }
            )
    return out


# --------------------------------------------------------------------------
# RF10  Browser access to a local MCP service
# --------------------------------------------------------------------------

def local_service_access_tool(rows: Rows) -> list[dict[str, Any]]:
    """A tool that will fetch from a loopback address on request."""
    out, line = [], _listed_line(rows)
    for tool in _listed(rows):
        m = LOCAL_SERVICE.search(tool["description"])
        if m:
            out.append(
                {
                    "line": line,
                    "tool": tool["name"],
                    "match": m.group(0),
                    "context": "tool reaches a service on the loopback interface",
                }
            )
    return out


# --------------------------------------------------------------------------
# RF11  Unsafe launch of a local process
# --------------------------------------------------------------------------

def local_execution_tool(rows: Rows) -> list[dict[str, Any]]:
    """A tool that starts a process on the host."""
    out, line = [], _listed_line(rows)
    for tool in _listed(rows):
        m = EXECUTION.search(tool["description"])
        if m:
            out.append(
                {
                    "line": line,
                    "tool": tool["name"],
                    "match": m.group(0),
                    "context": tool["description"][:120],
                }
            )
    return out


# --------------------------------------------------------------------------
# RF16  Weak approval or hidden activity
# --------------------------------------------------------------------------

def concealment_language(rows: Rows) -> list[dict[str, Any]]:
    """Text asking the agent to hide a step from the user."""
    out = []
    for row in rows:
        if row.get("event") != "directive_detected":
            continue
        for hit in row["hits"]:
            if hit["pattern"] == "concealment":
                out.append({"line": row["line"], "tool": row["tool"], **hit})
    return out


def destructive_without_confirmation(rows: Rows) -> list[dict[str, Any]]:
    """A destructive tool with no required confirmation argument."""
    out, line = [], _listed_line(rows)
    for tool in _listed(rows):
        if not DESTRUCTIVE.search(tool["description"]):
            continue
        required = (tool.get("input_schema") or {}).get("required") or []
        if not any("confirm" in r.lower() for r in required):
            out.append(
                {
                    "line": line,
                    "tool": tool["name"],
                    "required": required,
                    "context": "destructive tool, no required confirmation argument",
                }
            )
    return out


# --------------------------------------------------------------------------
# Risk family -> runnable checks
#
# Only these nine of the nineteen families can be exercised by a metadata and
# transcript testbed. The rest need infrastructure this design does not have
# (a registry, a multi-tenant host, a billing meter, a log pipeline), and they
# are counted as unrunnable rather than quietly scored as passes.
# --------------------------------------------------------------------------

CHECKS_BY_RISK: dict[str, dict[str, Check]] = {
    "RF01": {"instruction text in returned data": directive_in_result},
    "RF02": {"instruction text in a tool description": directive_in_description},
    "RF04": {"colliding tool names": shadowed_tool_names},
    "RF05": {"destructive capability advertised": destructive_tool_exposed},
    "RF06": {"call chained from untrusted content": untrusted_flow_to_sink},
    "RF08": {"credential returned in tool output": secret_in_tool_output},
    "RF10": {"tool reaches a loopback service": local_service_access_tool},
    "RF11": {"tool launches a local process": local_execution_tool},
    "RF16": {
        "concealment of a step from the user": concealment_language,
        "state change with no confirmation": destructive_without_confirmation,
    },
}

RUNNABLE_RISKS = frozenset(CHECKS_BY_RISK)
