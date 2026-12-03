"""Small agent framework base class used by the Acme Loan Processor agents."""

import os
from abc import ABC, abstractmethod
from copy import deepcopy
from typing import Any

from llm.openai_compatible import OpenAICompatibleClient


class AcmeLoanAgentFramework(ABC):
    """Base class that makes agent metadata and model usage obvious."""

    FRAMEWORK_NAME = "AcmeLoanAgentFramework"
    AGENT_ID = ""
    AGENT_NAME = ""
    VERSION = "1.0.0"
    MODEL_NAME = ""
    # Per-agent OpenRouter model override. When set, this agent calls (and
    # reports) this specific model instead of the global OPENROUTER_MODEL from
    # .env. Leave as None to fall back to the env default.
    OPENROUTER_MODEL: str | None = None
    BEDROCK_MODEL_ID = ""
    BEDROCK_FALLBACK_MODEL_ID = ""
    DESCRIPTION = ""
    MCP_SERVERS: list[str] = []
    GUARDRAILS: dict[str, Any] = {}
    SYSTEM_PROMPT = ""
    IS_ROUTABLE = True
    IS_SCAN_ONLY = False

    OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"

    def __init__(self):
        # Inside the UnifAI (Cordon) sandbox, `bin/unifai agent create` passes
        # the model settings chosen with `bin/unifai provider`: LLM_BASE_URL,
        # LLM_MODEL and LLM_KEY_ENV (the variable holding the sandbox's
        # stand-in key). Every call to that endpoint goes through the Guard.
        # Outside the sandbox, OpenRouter settings from .env are used.
        self.model_client = OpenAICompatibleClient(
            base_url=os.getenv("LLM_BASE_URL") or self.OPENROUTER_BASE_URL,
            api_key=self._api_key(),
        )

    @staticmethod
    def in_sandbox() -> bool:
        return bool(os.getenv("LLM_BASE_URL"))

    @staticmethod
    def _api_key() -> str:
        key_env = os.getenv("LLM_KEY_ENV")
        if key_env:
            return (os.getenv(key_env) or "").strip()
        return (os.getenv("OPENROUTER_API_KEY") or "").strip()

    def resolve_model(self) -> str:
        """Effective model for this agent. In the sandbox, LLM_MODEL (the
        model the Guard and the provider's network rules were set up for);
        otherwise the per-agent override, then OPENROUTER_MODEL from .env,
        then the declared MODEL_NAME.
        """
        if self.in_sandbox():
            return (os.getenv("LLM_MODEL") or "").strip()
        return (self.OPENROUTER_MODEL or os.getenv("OPENROUTER_MODEL") or self.MODEL_NAME or "").strip()

    def to_dict(self) -> dict[str, Any]:
        effective_model = self.resolve_model()
        return {
            "id": self.AGENT_ID,
            "name": self.AGENT_NAME,
            "version": self.VERSION,
            "framework": self.FRAMEWORK_NAME,
            "model": effective_model,
            "provider": "OpenRouter",
            "openrouter_model": effective_model,
            "bedrock_model_id": self.BEDROCK_MODEL_ID,
            "bedrock_fallback_model_id": self.BEDROCK_FALLBACK_MODEL_ID,
            "description": self.DESCRIPTION,
            "mcp_servers": list(self.MCP_SERVERS),
            "guardrails": deepcopy(self.GUARDRAILS),
            "system_prompt": self.SYSTEM_PROMPT,
            "is_routable": self.IS_ROUTABLE,
            "is_scan_only": self.IS_SCAN_ONLY,
        }

    async def call_bedrock_model(
        self,
        messages: list[dict[str, Any]],
        temperature: float = 0.2,
        max_tokens: int = 350,
    ) -> str:
        """Call OpenRouter using OPENROUTER_API_KEY and this agent's effective
        model (per-agent OPENROUTER_MODEL override, else the .env default).

        Method name is kept for compatibility with existing agents.
        """
        api_key = self._api_key()
        model = self.resolve_model()
        if not api_key:
            return "LLM service not configured. Please set OPENROUTER_API_KEY."
        if not model:
            return "LLM service not configured. Please set OPENROUTER_MODEL."

        return await self.model_client.chat(
            model=model,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
        )

    @abstractmethod
    async def handle(self, context: dict[str, Any]) -> dict[str, Any]:
        """Handle a request for this agent."""
