<!-- WHY: describe synthetic provider responses without requiring paid calls. -->
# Provider wire fixtures

WHY: replay fixed synthetic tool-call responses through the production HTTPS adapters without model calls. These are locally authored wire recordings, not captured paid responses. The transport tests count every received request, including errors, and require explicit runner tool results before a second turn.

`openai-text-turn.json` is the completed no-tool chat-completions answer served by the first-run onboarding checker. The production decoder also checks this fixture, including the required `finish_reason: "stop"`.
