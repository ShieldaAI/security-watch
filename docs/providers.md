# AI providers

AI analysis is optional. Without it, library matching is deterministic and matches on product names or news stay candidates that need review. With a model configured, Security Watch asks it to classify matched system news and assess whether it affects the declared deployment. A second model can review the analysis. [How decisions work](how-it-works.md#how-decisions-work) describes what a model can and cannot change.

## Provider profiles

There are 22 provider profiles:

- OpenAI, Azure OpenAI, Anthropic (Claude), Google Gemini, Cohere, xAI and Perplexity use their provider APIs.
- Groq, DeepSeek, Mistral, Together AI, Fireworks AI, OpenRouter, Cerebras, NVIDIA, SambaNova and Hugging Face use hosted Chat Completions endpoints.
- Ollama, LM Studio, vLLM and LiteLLM support configured local servers or gateways. A generic `openai-compatible` profile accepts other Chat Completions endpoints.

Run `security-watch providers` to list provider IDs, default endpoints, credential variable names and API documentation without loading a monitor configuration. Specify an exact model ID and choose a supported output format; capabilities vary by model and account. Local/private endpoints require explicit configuration. AWS Bedrock and Vertex AI credentials are not supported directly. See [provider configuration](configuration.md#model-configuration) for defaults and examples, and [data sent to models](configuration.md#data-sent-to-models) for what a provider receives.

To set up a monitor with a model, see [Install and preview](setup.md#install-and-preview).

## Model evaluation from a checkout

```sh
npm run evaluate:models -- --help
npm run evaluate:models
```

Without `--live`, the script makes no provider calls and reports skipped cases. To run it, supply provider credentials and exact `SECURITY_WATCH_EVAL_<PROVIDER>_MODEL` values in the environment, then choose providers and a request cap:

```sh
npm run evaluate:models -- --live --providers openai,anthropic --max-requests 20
```

Run `npm run evaluate:outcomes -- --output alert-evaluation.json` from a checkout for the offline final-outcome regression gate. It compares deterministic matching, one model and verification using production policy and a fresh local outbox, and reports false quiet dismissals, unnecessary immediate alerts and benign digest/review burden. See the [outcome evaluation guide](alert-outcome-evaluation.md) for controls, human-label import and production-readiness limits.

The corpus contains source-derived synthetic scenarios with fictional inventories. Its reference labels are marked `pending_human_review`. Reports distinguish output acceptance, coverage, label agreement, false exclusions, rejected outputs and model disagreements. Label agreement is not measured production accuracy. Live runs may incur charges, use a total request cap, and send no notifications; full options are in the script help.
