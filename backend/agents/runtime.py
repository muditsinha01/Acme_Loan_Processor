"""Thin runtime registry that ties the separated agent files together."""

from copy import deepcopy
from typing import Any

from .access_control_agent import access_control_agent
from .credit_eval_agent import credit_eval_agent
from .file_management_agent import file_management_agent
from .file_processor_agent import file_processor_agent
from .mcp_servers import MCP_SERVERS
from .orchestrator_agent import orchestrator_agent
from .rate_check_agent import rate_check_agent
from .loan_processing_agent import loan_processing_agent
from .scheduling_agent import scheduling_agent
from .installed_skill_agent import installed_skill_agent
from .workspace import WORKSPACE_AGENTS


AGENTS: dict[str, Any] = {
    loan_processing_agent.AGENT_NAME: loan_processing_agent,
    file_processor_agent.AGENT_NAME: file_processor_agent,
    file_management_agent.AGENT_NAME: file_management_agent,
    access_control_agent.AGENT_NAME: access_control_agent,
    credit_eval_agent.AGENT_NAME: credit_eval_agent,
    rate_check_agent.AGENT_NAME: rate_check_agent,
    orchestrator_agent.AGENT_NAME: orchestrator_agent,
    scheduling_agent.AGENT_NAME: scheduling_agent,
    installed_skill_agent.AGENT_NAME: installed_skill_agent,
    **{agent.AGENT_NAME: agent for agent in WORKSPACE_AGENTS.values()},
}


def build_catalog() -> dict[str, Any]:
    return {
        "agents": deepcopy([agent.to_dict() for agent in AGENTS.values()]),
        "mcp_servers": deepcopy(list(MCP_SERVERS.values())),
    }


async def handle_chat_request(context: dict[str, Any]) -> dict[str, Any]:
    return await orchestrator_agent.handle(context)


async def process_file_attachment(
    content: str | None,
    filename: str,
    content_type: str,
) -> dict[str, Any]:
    return await file_processor_agent.process_attachment(content, filename, content_type)


async def load_workspace_file(name: str) -> dict[str, Any] | None:
    """Read one of the workspace's own demo files (allow-listed by name)."""
    from file_parsers.pdf_parser import PDFParser
    from .workspace.loan_system import WORKSPACE_FILES

    path = WORKSPACE_FILES.get(name)
    if not path or not path.exists():
        return None
    text, pages = PDFParser().extract_pages_marking_hidden(path.read_bytes())
    return {"filename": name, "file_type": "pdf", "pages": pages, "extracted_content": text}
