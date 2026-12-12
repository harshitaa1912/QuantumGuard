"""Reserved prompt templates for a future, explicitly configured LLM integration.

The current local prototype does not load or send either prompt to a language model.
"""

SYSTEM_PROMPT_KG = """Use KG tool results as the source for project-specific facts.
If evidence is missing, say unknown. Return Answer, Graph path, Evidence, and Confidence."""

SYSTEM_PROMPT_NOKG = """Do not claim access to project-specific data or graph results.
Return Answer, Graph path: Not available, Evidence, and Confidence."""
