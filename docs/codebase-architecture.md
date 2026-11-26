# REA codebase architecture

This page is a map for readers approaching the REA source repository. It
explains the major responsibilities and how a request moves through the
system; it is not a complete file inventory or a replacement for the
[tool contracts](./mcp-contracts.md), [provider guides](./ghidra-provider.md),
or [tool-design guide](./tool-design.md).

For the detailed source dependency graph, see
[architecture.mermaid](https://github.com/yli147/rea/blob/main/docs/architecture.mermaid).
The graph is intentionally more detailed than the orientation here.

## The mental model

REA can be used directly from a terminal or connected to an AI client over
MCP. An Agent and its Skill are optional callers, not layers required for REA
to run:

- The **Agent** interprets the user's question, chooses investigation steps,
  and explains what the findings mean.
- A **Skill** supplies investigation instructions to a compatible Agent. It
  does not perform binary analysis by itself.
- **REA** runs analysis workflows, calls appropriate providers, and returns
  structured observations, Evidence, limitations, and unknowns.
- A **provider or external engine** performs format- or engine-specific work.
  Its output is evidence to interpret, not automatically a definitive answer.

The CLI can run without an Agent. When an Agent is involved, it can connect
through MCP or use the CLI when that is the appropriate interface.

## Repository map

| Area                                                                                                     | Responsibility                                                                                                                                                            |
| -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `.agents/skills/`                                                                                        | Authored Skill instructions for compatible Agents.                                                                                                                        |
| `.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, and related manifests                            | Client-specific installation and connection metadata. These distribute REA; they are not separate analysis implementations.                                               |
| `scripts/`                                                                                               | Executable dispatch, build and packaging helpers, code generation, verification, and release automation. `scripts/rea.mjs` dispatches the installed CLI and MCP commands. |
| `src/main.ts` and `src/cli.ts`                                                                           | Runtime entry modules for the MCP server and CLI command surface.                                                                                                         |
| `src/server/` and `src/cli/`                                                                             | Translate MCP requests and terminal commands, respectively, into REA operations and deliver results through their respective protocols.                                   |
| `src/contracts/` and `src/domain/`                                                                       | Caller-visible input/output contracts, shared concepts, Evidence semantics, and errors.                                                                                   |
| `src/application/` and `src/composition/`                                                                | Reusable investigation workflows and the factories/services that assemble them with providers.                                                                            |
| `src/ghidra/`, `src/javascript/`, `src/android/`, `src/firmware/`, and other domain/provider directories | Target-format analysis and integrations with selected analysis engines.                                                                                                   |
| `bridge/` and `native/`                                                                                  | Helper programs and native integrations used where an external engine or operating-system API requires a different runtime or language.                                   |
| `tests/`                                                                                                 | Unit, integration, conformance, and evaluation tests; fixtures support the relevant boundaries.                                                                           |
| `.github/` and `.husky/`                                                                                 | Repository automation and local Git hooks. They validate or publish REA; they are not part of an analysis request's runtime path.                                         |
| `docs/`                                                                                                  | User guides, provider behavior, contracts, development references, and the documentation site.                                                                            |

These are responsibility boundaries, not a rule that every request passes
through every directory. A JavaScript package inspection, for example, need
not start Ghidra.

## Two ways into shared analysis

### Direct CLI

```text
shell command
  -> scripts/rea.mjs dispatches the command
  -> src/cli.ts and src/cli/ parse and route it
  -> shared application/composition selects the workflow and provider
  -> provider and, if needed, a bridge or external engine inspect the target
  -> REA returns Evidence and the CLI formats the result
```

Each CLI invocation is normally a separate process. Results can be written to
files and passed to a later command; see [CLI and Evidence](./cli.md).

### MCP from an Agent

```text
Agent (optionally guided by a Skill)
  -> MCP client sends a tool request
  -> src/main.ts starts the MCP runtime; src/server/ validates and routes it
  -> shared application/composition selects the workflow and provider
  -> provider and, if needed, a bridge or external engine inspect the target
  -> REA returns a tool result and Evidence to the MCP client
  -> Agent decides whether to investigate further and explains the findings
```

The MCP server is a long-lived process, so it can manage a session and retain
Evidence across tool calls. The default transport is stdio; HTTP is an
optional transport. See [MCP contracts](./mcp-contracts.md) and
[Agent prompts](./mcp-prompts.md).

The two interfaces share analysis behavior, but their lifecycle and output
handling differ: CLI commands produce terminal or file output and an exit
status; MCP calls use tool schemas, protocol results, and server-session
management.

## Where analysis and interpretation happen

The TypeScript code is not just a collection of launch scripts. It implements
target admission, workflow composition, parsing and normalization, provider
selection, resource ownership, Evidence handling, and deterministic
format-specific analysis. Some providers delegate specialized work to tools
such as Ghidra; `bridge/` contains code that runs in those tools' environments.

This is different from the Agent's open-ended reasoning. REA can compute
structured facts and relationships, but the Agent generally decides which
question to pursue next and how to synthesize findings for the user. Both
should preserve the distinction between an observed fact, a derived result,
an inference, and an unknown.

At a high level, dependencies point toward shared semantics and capabilities:
CLI/MCP adapters call application workflows; workflows use composed services
and providers; providers rely on domain contracts and process/resource
primitives. A request travels inward to analysis and its result travels back
out through the calling interface.

## Evidence, confidence, and residual unknowns

These are related, but their logic has different owners:

- [`src/domain/evidence.ts`](https://github.com/yli147/rea/blob/main/src/domain/evidence.ts)
  defines and validates the canonical Evidence record and creates its
  semantic ID. The record carries target/provider identity, operation and
  parameters, raw and normalized results, locations, links, limitations,
  coverage, authority, and confidence.
- Evidence-envelope `confidence` is a categorical claim:
  `observed`, `derived`, or `inferred`. It is **not a probability or a
  model's self-rated certainty**. Some domain-specific result schemas have
  their own confidence scales; interpret those by their own contract.
- [`src/domain/evidenceBundle.ts`](https://github.com/yli147/rea/blob/main/src/domain/evidenceBundle.ts)
  validates and packages Evidence with its manifests and residual-unknown
  history. [`src/application/investigation/EvidenceLedger.ts`](https://github.com/yli147/rea/blob/main/src/application/investigation/EvidenceLedger.ts)
  owns the session's immutable records, deduplication, integrity checks,
  imports/exports, and atomic evidence-plus-unknown updates. A `verified`
  unknown resolution must cite supporting, non-mutation Evidence that meets
  the unknown's required authority, minimum confidence, and environment; the
  ledger also rejects remaining contradictory Evidence. This validates the
  recorded evidence criteria, not factual truth independently of that Evidence.
- [`src/domain/residualUnknown.ts`](https://github.com/yli147/rea/blob/main/src/domain/residualUnknown.ts)
  defines an unresolved question's identity, status, severity, supporting and
  contradicting Evidence, required authority/confidence/environment, proposed
  probes, and resolution. It validates revision digests and legal state
  consistency; it does not independently prove a resolution true.
- [`src/application/investigation/InvestigationRecords.ts`](https://github.com/yli147/rea/blob/main/src/application/investigation/InvestigationRecords.ts)
  connects those domain records to the investigation/session owner.
  [`UnknownEvidence.ts`](https://github.com/yli147/rea/blob/main/src/application/investigation/UnknownEvidence.ts)
  records unknown-registry mutations as Evidence, and
  [`WorkflowUnknown.ts`](https://github.com/yli147/rea/blob/main/src/application/investigation/WorkflowUnknown.ts)
  can bind a workflow's unresolved question to the Evidence that produced it.
- [`src/server/registerSessionRecordTools.ts`](https://github.com/yli147/rea/blob/main/src/server/registerSessionRecordTools.ts)
  exposes the ledger operations over MCP: `list_unknowns`,
  `record_unknown`, `update_unknown`, and `verify_unknown_resolution`.

The flow is: providers/workflows produce Evidence; the investigation owner
validates and retains it; a remaining question can be recorded with links to
supporting or contradicting Evidence; later revisions append mutation Evidence.
The [MCP contracts](./mcp-contracts.md) describe caller-visible behavior and
retention.

## A practical reading path

1. Read [`src/cli.ts`](https://github.com/yli147/rea/blob/main/src/cli.ts) and
   [`src/main.ts`](https://github.com/yli147/rea/blob/main/src/main.ts) to see
   the two runtime entry modules.
2. Follow the relevant command in `src/cli/` or tool registration in
   `src/server/`.
3. Trace the shared operation through `src/application/` and
   `src/composition/`.
4. Follow the selected provider under `src/` and any required helper under
   `bridge/`.
5. Check the relevant contract, Evidence semantics, and provider guide before
   drawing conclusions about coverage or limitations.

For development, continue with [testing](./testing.md),
[client verification](./client-verification.md), and
[releasing](./releasing.md). For a specific analysis engine, use its provider
guide rather than inferring behavior from the directory name alone.
