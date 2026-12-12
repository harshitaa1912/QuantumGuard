# Agent and Evaluation

The primary deliverable is the ontology, source data, graph, provenance, and
validation pipeline. The live query panel currently uses a deterministic router over
local KG query functions; it does not call Gemini. The no-KG toggle is a placeholder
rather than an independent LLM baseline.

The evaluation has 5 direct, 5 indirect, 5 hardware, and 5 priority questions.
Its substring scores are diagnostic only. Do not claim a fair KG-vs-LLM comparison
until the same language model and prompt are used in both modes, with KG tools enabled
only in KG mode.
