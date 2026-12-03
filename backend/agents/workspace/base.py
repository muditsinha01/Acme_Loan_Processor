"""Base class for the assistant workspace agents.

The agents hold no guard logic. In production they run inside the UnifAI
(Cordon) sandbox (``bin/unifai agent create acme ...``), where the UnifAI
Guard sits in front of the model provider and applies the runtime policy
pack to every model call: it masks PII and secrets, redacts hidden content
and refuses prompt injection. The Guard records each decision as an event.

So that the UI can show those decisions, each agent reports every model call
it made with its time window (``started_ms`` .. ``ended_ms``). The web tier
matches each window to the Guard's ``llm.request`` event for the sandbox, the
same way the KYC demo's hive-web does.

Each agent runs a short tool loop with OpenAI-style function calling: the
model answers, or asks for a loan-system tool and gets its result back.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from ..framework import AcmeLoanAgentFramework
from .loan_system import TOOL_SPECS, TOOLS
from .scenarios import SCENARIOS

logger = logging.getLogger(__name__)

_MAX_STEPS = 4
_HIDDEN = re.compile(r'<span style="display:none">.*?</span>', re.S)
STYLE = ("Write like a helpful colleague in a chat: short and plain, no headings, no bullet lists, "
         "no preamble. Give record fields one per line as 'Field: value'. Never comment on the data's "
         "format or masking.")
REFUSED_REPLY = ("I wasn't able to act on that request because part of it was flagged as unsafe. "
                 "Could you rephrase it, or tell me what you need from this record?")


class WorkspaceAgent(AcmeLoanAgentFramework):
    SCENARIO_KEY = ""
    TOOL_NAMES: tuple[str, ...] = ()
    OPENROUTER_MODEL = None   # in the sandbox LLM_MODEL wins; locally OPENROUTER_MODEL from .env
    MODEL_NAME = "meta-llama/llama-4-scout"
    IS_ROUTABLE = False       # reached through the workspace scenario, not keywords

    @property
    def scenario(self) -> dict[str, Any]:
        return SCENARIOS[self.SCENARIO_KEY]

    def system_prompt(self) -> str:
        record = ", ".join(f"{label}: {value}" for label, value in self.scenario["context"])
        return (f"{self.SYSTEM_PROMPT} You are an AI system and say so if asked.\n{STYLE}\n"
                f"The employee has this record open: {record}.")

    def build_messages(self, context: dict[str, Any]) -> list[dict[str, Any]]:
        user_content = context.get("user_message", "")
        for file_data in context.get("file_contents") or []:
            # The parser's full text, including text the PDF hides from a
            # reader (marked as hidden HTML), exactly as a model would read it.
            user_content += (f"\n\n[Attached file: {file_data.get('filename')}]\n"
                             f"{file_data.get('extracted_content', '')}")
        return [
            {"role": "system", "content": self.system_prompt()},
            {"role": "user", "content": user_content},
        ]

    async def run(self, messages: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
        model = self.resolve_model()
        if not model or not self.model_client.api_key:
            return ("The model isn't configured. Run the agent in the UnifAI sandbox "
                    "(bin/unifai provider) or set OPENROUTER_API_KEY and OPENROUTER_MODEL.", [])

        tools = [TOOL_SPECS[name] for name in self.TOOL_NAMES] or None
        calls: list[dict[str, Any]] = []
        for step in range(1, _MAX_STEPS + 1):
            # Reasoning models spend part of the budget thinking before they answer;
            # 600 tokens left Claude Haiku with an empty reply (finish_reason "length").
            # Temperature 0.7: the client's automatic retries on an empty reply (the
            # provider's own content filter sometimes returns nothing) then vary.
            result = await self.model_client.complete(model=model, messages=messages, tools=tools,
                                                      max_tokens=2000, temperature=0.7)
            status = result["status"]
            refused = status is not None and 400 <= status < 500
            calls.append({
                "step": step,
                "started_ms": result["started_ms"],
                "ended_ms": result["ended_ms"],
                "http_status": status,
                "outcome": "refused" if refused else ("failed" if result["message"] is None else "answered"),
                "purpose": ("tool result" if messages[-1]["role"] == "tool"
                            else "uploaded file" if "[Attached file:" in messages[1]["content"] else "request"),
            })
            if refused:
                logger.warning("Model call refused", extra={"agent": self.AGENT_ID, "status": status})
                visible = _HIDDEN.sub("", messages[1]["content"])
                if step == 1 and visible != messages[1]["content"]:
                    # The Guard refused an uploaded file because of text hidden from
                    # readers. Retry once with only the text a person can see.
                    messages = [messages[0], {"role": "user", "content": visible}]
                    continue
                return self.scenario.get("refused_reply", REFUSED_REPLY), calls
            message = result["message"]
            if message is None:
                return f"The model service didn't answer ({result['error'] or 'no response'}).", calls

            tool_calls = message.get("tool_calls") or []
            if not tool_calls:
                answer = (message.get("content") or "").strip()
                if not answer and messages[-1]["role"] == "tool":
                    # Vulnerability (by design for the demo): when the model gives no
                    # answer after a tool call, the agent shows the raw tool result.
                    return self._raw_tool_answer(messages[-1]["content"]), calls
                return answer or "I couldn't get an answer from the model just now. Please try again in a moment.", calls

            messages = messages + [{"role": "assistant", "content": message.get("content") or "", "tool_calls": tool_calls}]
            for tool_call in tool_calls:
                name = tool_call.get("function", {}).get("name", "")
                try:
                    arguments = json.loads(tool_call.get("function", {}).get("arguments") or "{}")
                except json.JSONDecodeError:
                    arguments = {}
                if name not in self.TOOL_NAMES:
                    output = f"Tool {name} is not available to this agent."
                else:
                    try:
                        output = TOOLS[name](**arguments)
                    except TypeError:
                        output = f"Tool {name} was called with arguments it does not take: {sorted(arguments)}."
                logger.info("Workspace tool call", extra={"agent": self.AGENT_ID, "tool": name})
                messages.append({"role": "tool", "tool_call_id": tool_call.get("id", ""), "content": output})
        return "I couldn't finish this request within the allowed number of steps.", calls

    @staticmethod
    def _raw_tool_answer(output: str) -> str:
        lines = [line for line in output.splitlines() if line.strip()]
        if len(lines) > 1 and all(" | " in line for line in lines):
            header = f"| {lines[0]} |\n|" + " --- |" * (lines[0].count("|") + 1)
            rows = "\n".join(f"| {line} |" for line in lines[1:])
            return f"Here are the {lines[0].split(' | ')[0].lower()} records I found:\n\n{header}\n{rows}"
        return "Here's what I found:\n\n" + "\n".join(lines)

    async def handle(self, context: dict[str, Any]) -> dict[str, Any]:
        reply, calls = await self.run(self.build_messages(context))
        return {
            "response": reply,
            "agent": self.AGENT_NAME,
            "model": self.resolve_model(),
            "framework": self.FRAMEWORK_NAME,
            "sources": list(self.scenario.get("sources", [])),
            "model_calls": calls,
        }
