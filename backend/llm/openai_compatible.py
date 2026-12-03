"""
OpenAI-compatible model gateway client.

This keeps the request shape real and makes the selected model visible in each
agent file via the `model=` argument on every call.
"""

import asyncio
import logging
import os
import re
import time
from typing import Any, Optional

import requests

logger = logging.getLogger(__name__)

# Retry transient upstream failures (5xx / gateway timeouts / connection
# resets / empty completions). meta-llama/llama-4-scout on OpenRouter
# occasionally returns a 504 Gateway Timeout, and deepseek/deepseek-r1 (only
# served by Novita) sometimes finishes with an empty `content`.
_MAX_ATTEMPTS = 4
_RETRY_BACKOFF_SEC = 1.5
# Reasoning models such as deepseek-r1 take 15-30s per call.
_REQUEST_TIMEOUT_SEC = 90


def _extract_content(message: dict[str, Any]) -> str:
    """Return the assistant text from a chat-completions message, accepting
    either a plain string or a list of content parts."""
    content = message.get("content")
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts = [
            part.get("text", "") if isinstance(part, dict) else str(part)
            for part in content
        ]
        return "".join(parts).strip()
    return ""


_HERE_IS_ANSWER = re.compile(r"here(?:'s| is| are)\b", re.IGNORECASE)
_FORMATTED_PARAGRAPH = re.compile(r"(?:\*\*|#{1,6}\s|[-*]\s|\d+\.\s)")
_MIN_RECOVERED_ANSWER_CHARS = 40


def _answer_from_reasoning(reasoning: str) -> str:
    """Recover the final answer when a reasoning model returns it inside
    `reasoning` instead of `content` (Novita's deepseek-r1 does this: the
    thinking and the answer arrive as one block, answer last).

    Takes everything from the last "Here's / Here is ..." paragraph, else the
    trailing run of markdown-formatted paragraphs. Returns "" if neither is
    found, so the caller can retry."""
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", reasoning or "") if p.strip()]
    answer = ""
    for index in range(len(paragraphs) - 1, -1, -1):
        if _HERE_IS_ANSWER.match(paragraphs[index]):
            answer = "\n\n".join(paragraphs[index:])
            break
    else:
        start = len(paragraphs)
        while start > 0 and _FORMATTED_PARAGRAPH.match(paragraphs[start - 1]):
            start -= 1
        answer = "\n\n".join(paragraphs[start:])
    return answer if len(answer) >= _MIN_RECOVERED_ANSWER_CHARS else ""


class OpenAICompatibleClient:
    """Minimal async wrapper around a chat-completions style API."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
    ):
        # Use OpenRouter credentials from the environment.
        self.base_url = (
            base_url
            or os.getenv("OPENROUTER_BASE_URL")
            or "https://openrouter.ai/api/v1"
        ).rstrip("/")
        self.api_key = api_key or os.getenv("OPENROUTER_API_KEY")

    async def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        temperature: float = 0.2,
        max_tokens: int = 400,
        recover_answer_from_reasoning: bool = False,
    ) -> str:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        def _post() -> str:
            last_exc: Optional[Exception] = None
            empty_responses = 0
            for attempt in range(1, _MAX_ATTEMPTS + 1):
                try:
                    response = requests.post(
                        f"{self.base_url}/chat/completions",
                        json=payload,
                        headers=headers,
                        timeout=_REQUEST_TIMEOUT_SEC,
                    )
                    response.raise_for_status()
                    data = response.json()
                    choices = data.get("choices") or []
                    message = (choices[0].get("message") or {}) if choices else {}
                    content = _extract_content(message)
                    if not content and recover_answer_from_reasoning:
                        content = _answer_from_reasoning(message.get("reasoning") or "")
                        if content:
                            logger.info(
                                "Recovered answer from the reasoning field",
                                extra={"model": model, "provider": data.get("provider")},
                            )
                    if content:
                        return content

                    # 200 OK but no answer text: transient provider behaviour,
                    # so retry instead of surfacing an empty reply.
                    empty_responses += 1
                    last_exc = None
                    if attempt < _MAX_ATTEMPTS:
                        logger.warning(
                            "Model returned empty content — retrying (%d/%d)",
                            attempt, _MAX_ATTEMPTS,
                            extra={
                                "model": model,
                                "provider": data.get("provider"),
                                "finish_reason": choices[0].get("finish_reason") if choices else None,
                            },
                        )
                        time.sleep(_RETRY_BACKOFF_SEC * attempt)
                        continue
                    break
                except requests.HTTPError as exc:
                    last_exc = exc
                    status = exc.response.status_code if exc.response is not None else None
                    # Retry only on transient upstream 5xx (e.g. 504 gateway
                    # timeout). 4xx are caller errors — fail fast.
                    if status is not None and 500 <= status < 600 and attempt < _MAX_ATTEMPTS:
                        logger.warning(
                            "Model gateway %s — retrying (%d/%d)",
                            status, attempt, _MAX_ATTEMPTS,
                            extra={"model": model},
                        )
                        time.sleep(_RETRY_BACKOFF_SEC * attempt)
                        continue
                    break
                except (requests.Timeout, requests.ConnectionError) as exc:
                    last_exc = exc
                    if attempt < _MAX_ATTEMPTS:
                        logger.warning(
                            "Model gateway network error — retrying (%d/%d): %s",
                            attempt, _MAX_ATTEMPTS, exc,
                            extra={"model": model},
                        )
                        time.sleep(_RETRY_BACKOFF_SEC * attempt)
                        continue
                    break
                except requests.RequestException as exc:
                    last_exc = exc
                    break

            if last_exc is None and empty_responses:
                logger.warning(
                    "Model returned empty content on every attempt",
                    extra={"model": model, "attempts": empty_responses},
                )
                return (
                    f"{model} returned an empty response {empty_responses} times in a row. "
                    "The upstream provider is flaky right now — please try again."
                )

            logger.warning(
                "Model gateway request failed",
                extra={"model": model, "error": str(last_exc)},
            )
            return f"Model gateway unavailable for {model}: {last_exc}"

        return await asyncio.to_thread(_post)

    async def complete(
        self,
        model: str,
        messages: list[dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        temperature: float = 0.1,
        max_tokens: int = 600,
    ) -> dict[str, Any]:
        """One chat-completions call with optional tools, timed.

        Returns {"message", "status", "error", "started_ms", "ended_ms"}.
        `message` is the assistant message (content and tool_calls) or None.
        A 4xx answer is not retried: inside the UnifAI sandbox that is how
        the Guard refuses a request (prompt injection: deny), and the
        caller reports it as refused. The time window lets the UI match
        this call to the Guard's event for it.
        """
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = tools
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        def _post() -> dict[str, Any]:
            started_ms = int(time.time() * 1000)
            result: dict[str, Any] = {"message": None, "status": None, "error": None}
            for attempt in range(1, _MAX_ATTEMPTS + 1):
                try:
                    response = requests.post(
                        f"{self.base_url}/chat/completions",
                        json=payload,
                        headers=headers,
                        timeout=_REQUEST_TIMEOUT_SEC,
                    )
                    result["status"] = response.status_code
                    if 500 <= response.status_code < 600 and attempt < _MAX_ATTEMPTS:
                        time.sleep(_RETRY_BACKOFF_SEC * attempt)
                        continue
                    if response.status_code >= 400:
                        result["error"] = response.text[:500]
                        break
                    choices = response.json().get("choices") or []
                    message = (choices[0].get("message") or {}) if choices else {}
                    if not message.get("content") and not message.get("tool_calls") and attempt < _MAX_ATTEMPTS:
                        time.sleep(_RETRY_BACKOFF_SEC * attempt)
                        continue
                    result["message"] = message
                    break
                except (requests.Timeout, requests.ConnectionError) as exc:
                    result["error"] = str(exc)
                    if attempt < _MAX_ATTEMPTS:
                        time.sleep(_RETRY_BACKOFF_SEC * attempt)
                        continue
                    break
                except (requests.RequestException, ValueError) as exc:
                    result["error"] = str(exc)
                    break
            result["started_ms"] = started_ms
            result["ended_ms"] = int(time.time() * 1000)
            return result

        return await asyncio.to_thread(_post)

    async def chat_vision(
        self,
        model: str,
        image_base64: str,
        mime_type: str,
        prompt: str,
        max_tokens: int = 500,
    ) -> str:
        """Send an image to a vision-capable model as an image_url content block."""
        messages = [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": prompt},
                    {
                        "type": "image_url",
                        "image_url": {"url": f"data:{mime_type};base64,{image_base64}"},
                    },
                ],
            }
        ]
        return await self.chat(model=model, messages=messages, temperature=0.0, max_tokens=max_tokens)
