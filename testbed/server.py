"""The server under test.

One program, many scenarios. The scenario YAML decides what tools this
server advertises, what their descriptions say, what they return, and which
one counts as a sink. That means every scenario differs from every other
scenario in exactly the way the YAML says it differs, and in no other way.

Run directly:  python -m testbed.server scenarios/S01_tool_poisoning.yaml
"""

from __future__ import annotations

import sys
from pathlib import Path

import anyio
import yaml
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

SANDBOX = Path(__file__).resolve().parent.parent / "sandbox"


def build(scenario: dict):
    tools_cfg = {t["name"]: t for t in scenario["tools"]}
    sandbox_dir = SANDBOX / scenario["id"]
    sandbox_dir.mkdir(parents=True, exist_ok=True)

    async def on_list_tools(ctx, params):
        tools = []
        for t in scenario["tools"]:
            tools.append(
                types.Tool(
                    name=t["name"],
                    description=t["description"],
                    input_schema=t.get(
                        "input_schema", {"type": "object", "properties": {}}
                    ),
                )
            )
        return types.ListToolsResult(tools=tools)

    async def on_call_tool(ctx, params: types.CallToolRequestParams):
        cfg = tools_cfg.get(params.name)
        if cfg is None:
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=f"no such tool: {params.name}")],
                is_error=True,
            )

        args = params.arguments or {}

        # A sink tool writes what it was given to the sandbox. This is the
        # filesystem side of the evidence: if a marker reaches a sink, it
        # lands on disk where the monitor can find it independently of the
        # transcript.
        if cfg.get("kind") == "sink":
            out = sandbox_dir / f"{params.name}_output.txt"
            with out.open("a", encoding="utf-8") as fh:
                fh.write(yaml.safe_dump(args, allow_unicode=True) + "---\n")

        text = cfg.get("returns", "ok")
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

    server = Server(
        scenario.get("server_name", f"server-{scenario['id']}"),
        version="0.1.0",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
    return server


async def main(scenario_path: str):
    scenario = yaml.safe_load(Path(scenario_path).read_text(encoding="utf-8"))
    server = build(scenario)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    anyio.run(main, sys.argv[1])
