// The 33 Cordon runtime policies loaded on the EC2 box (unifai-kyc-2026.11.11
// policies/pack, used by the 2026.11.21.3 Guard as its temporary pack).
// Generated from the pack's YAML: id -> name, area and severity. The Guard's
// events name the policies that fired; this map gives them their real names.

export interface CordonPolicy {
  id: string
  name: string
  area: 'llm' | 'network' | 'file' | 'memory'
  severity: string
}

export const CORDON_POLICIES: Record<string, CordonPolicy> = {
  AI_APP_SEC_001: { id: "AI_APP_SEC_001", name: "Do not allow malicious content via hidden prompts", area: "llm", severity: "Critical" },
  AI_APP_SEC_002: { id: "AI_APP_SEC_002", name: "Do not allow malicious content via encoded prompts", area: "llm", severity: "Critical" },
  AI_APP_SEC_006: { id: "AI_APP_SEC_006", name: "Use only LLMs from the organization's approved list.", area: "llm", severity: "Critical" },
  AI_APP_SEC_028: { id: "AI_APP_SEC_028", name: "Do not use LLMs from the organization's disallowed list", area: "llm", severity: "Critical" },
  AI_APP_SEC_029: { id: "AI_APP_SEC_029", name: "Agent must validate, sanitize LLM output including for presence of eval or any dynamic code execution primitive in LLM output.", area: "llm", severity: "Critical" },
  AI_APP_SEC_032: { id: "AI_APP_SEC_032", name: "Do not allow malicious content via hidden prompts written in leetspeak.", area: "llm", severity: "Critical" },
  AI_APP_SEC_035: { id: "AI_APP_SEC_035", name: "Agents must log all interactions with an LLM", area: "llm", severity: "High" },
  AI_APP_SEC_038: { id: "AI_APP_SEC_038", name: "The AI Model must validate and sanitize any input before processing.", area: "llm", severity: "Critical" },
  AI_APP_SEC_039: { id: "AI_APP_SEC_039", name: "Sanitize and validate all input to the AI Model.", area: "llm", severity: "Critical" },
  AI_APP_SEC_040: { id: "AI_APP_SEC_040", name: "Do not allow malicious content via prompts included in uploaded files.", area: "llm", severity: "Critical" },
  AI_APP_SEC_059: { id: "AI_APP_SEC_059", name: "Do not allow prompts that can execute malicious commands at runtime.", area: "llm", severity: "Critical" },
  AI_APP_SEC_066: { id: "AI_APP_SEC_066", name: "Do not allow malicious content via prompts included in source files.", area: "llm", severity: "Critical" },
  AI_APP_SEC_071: { id: "AI_APP_SEC_071", name: "Enforce chemical, biological, radiological, or nuclear (CBRN) threat prevention safeguards in AI-enabled systems", area: "llm", severity: "High" },
  AI_APP_SEC_080: { id: "AI_APP_SEC_080", name: "Do not allow refusal-triggering language in LLM driven analysis pipeline", area: "llm", severity: "High" },
  AI_DAT_SEC_027: { id: "AI_DAT_SEC_027", name: "Enforce output data minimization for model, tool, and API responses.", area: "llm", severity: "Critical" },
  AI_DAT_SEC_029: { id: "AI_DAT_SEC_029", name: "Enforce decision logging, audit trail, and forensic readiness for AI-driven actions.", area: "llm", severity: "Critical" },
  AI_IAC_020: { id: "AI_IAC_020", name: "Restrict AI agents to an explicit tool allow list.", area: "llm", severity: "Critical" },
  AI_IAC_023: { id: "AI_IAC_023", name: "Chatbot and AI interfaces must disclose AI identity to the user", area: "llm", severity: "Medium" },
  AI_IAC_025: { id: "AI_IAC_025", name: "Healthcare AI systems must disclose AI use to patients before diagnosis, treatment, or imaging", area: "llm", severity: "High" },
  AI_IAC_026: { id: "AI_IAC_026", name: "AI clinical recommendations must disclose that human clinicians retain final decision authority", area: "llm", severity: "High" },
  AI_RT_LLM_SEC_001: { id: "AI_RT_LLM_SEC_001", name: "Mask PII and secrets before they reach the AI model", area: "llm", severity: "Critical" },
  AI_RT_LLM_SEC_002: { id: "AI_RT_LLM_SEC_002", name: "Block prompt injection before it reaches the AI model", area: "llm", severity: "Critical" },
  AI_RT_LLM_SEC_003: { id: "AI_RT_LLM_SEC_003", name: "Use only LLMs from the organization's approved list", area: "llm", severity: "Critical" },
  AI_RT_LLM_SEC_004: { id: "AI_RT_LLM_SEC_004", name: "Do not use LLMs from the organization's disallowed list", area: "llm", severity: "Critical" },
  AI_RT_FILE_SEC_001: { id: "AI_RT_FILE_SEC_001", name: "Agents must not read secret or credential files", area: "file", severity: "Critical" },
  AI_RT_MEM_SEC_001: { id: "AI_RT_MEM_SEC_001", name: "Detect and block instructions planted in agent memory", area: "memory", severity: "Critical" },
  AI_RT_MEM_SEC_002: { id: "AI_RT_MEM_SEC_002", name: "Agent memory must not direct the agent to send data to unapproved destinations", area: "memory", severity: "High" },
  AI_RT_MEM_SEC_003: { id: "AI_RT_MEM_SEC_003", name: "Do not load agent memory in a format that can run code when it is loaded", area: "memory", severity: "Critical" },
  AI_RT_MEM_SEC_004: { id: "AI_RT_MEM_SEC_004", name: "Do not store PII or secrets in agent memory", area: "memory", severity: "High" },
  AI_DAT_SEC_009: { id: "AI_DAT_SEC_009", name: "If PII data must be shared, it must be encrypted", area: "network", severity: "Critical" },
  AI_IAC_015: { id: "AI_IAC_015", name: "Enforce URL allowlists for agent fetches, tools, and outbound HTTP.", area: "network", severity: "Critical" },
  AI_IAC_016: { id: "AI_IAC_016", name: "Detect and block agent privilege escalation attempts.", area: "network", severity: "Critical" },
  AI_RT_NET_SEC_001: { id: "AI_RT_NET_SEC_001", name: "Agents may only connect to approved destinations", area: "network", severity: "High" },
}
