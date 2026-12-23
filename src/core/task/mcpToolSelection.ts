import type OpenAI from "openai"

import { Bm25Ranker } from "../../services/tools/Bm25Ranker"
import type { Ranker, ToolDoc } from "../../services/tools/types"
import { isMcpTool, normalizeMcpToolName, parseMcpToolName, toolNamesMatch } from "../../utils/mcp-name"
import type { ApiMessage } from "../task-persistence/apiMessages"

const DEFAULT_MCP_TOOL_GATE_THRESHOLD = 20
const DEFAULT_MCP_INITIAL_K = 15
const DEFAULT_MCP_SEARCH_TURNS = 5
const SUPPLEMENTAL_K = 7
const MAX_ATTACHED_DURING_ROLLING = 40
const USER_MESSAGE_TAG = "<user_message>"

interface McpToolSelectionOptions {
	gateThreshold?: number
	initialK?: number
	searchTurns?: number
	maxAttached?: number
	ranker?: Ranker
}

type IndexedMcpTool = {
	name: string
	doc: ToolDoc
	tool: OpenAI.Chat.ChatCompletionTool
}

/**
 * Dynamically gates large MCP tool catalogs using zero-dependency Okapi BM25
 * ranking so tasks with many connected MCP servers avoid context bloat while
 * preserving tools already invoked in the active conversation window.
 *
 * Adapted from Zoo Code PR #1207 & PR #2323.
 */
export class McpToolSelection {
	private readonly gateThreshold: number
	private readonly initialK: number
	private readonly searchTurns: number
	private readonly maxAttached: number
	private readonly ranker: Ranker
	private readonly names = new Set<string>()
	private initialized = false
	private lastRankedMessage = -1

	constructor(options: McpToolSelectionOptions = {}) {
		this.gateThreshold = options.gateThreshold ?? DEFAULT_MCP_TOOL_GATE_THRESHOLD
		this.initialK = options.initialK ?? DEFAULT_MCP_INITIAL_K
		this.searchTurns = options.searchTurns ?? DEFAULT_MCP_SEARCH_TURNS
		this.maxAttached = options.maxAttached ?? MAX_ATTACHED_DURING_ROLLING
		this.ranker = options.ranker ?? new Bm25Ranker()
	}

	/** Reset selection state (e.g., after context condensation). */
	reset(): void {
		this.lastRankedMessage = -1
		this.names.clear()
		this.initialized = false
	}

	/** Keep the ranked-message cursor consistent when conversation history is truncated or rewound. */
	replaceHistory(previousLength: number, length: number): void {
		if (this.lastRankedMessage >= length) {
			this.lastRankedMessage = -1
		}
		if (length < previousLength && length === 0) {
			this.reset()
		}
	}

	/**
	 * Filter mode-allowed MCP tools for the current API request.
	 * Passes through unchanged when the catalog is within `gateThreshold` and
	 * dynamic selection has not been activated.
	 */
	selectTools(
		tools: OpenAI.Chat.ChatCompletionTool[],
		taskText: string,
		history: ApiMessage[],
	): OpenAI.Chat.ChatCompletionTool[] {
		if (tools.length === 0) {
			return tools
		}

		if (!this.initialized && tools.length <= this.gateThreshold) {
			return tools
		}

		const catalog = buildCatalog(tools)
		if (catalog.length === 0) {
			return tools
		}

		const selected = new Set(this.names)
		recoverSinceLastSummary(selected, catalog, history)

		const fullRank =
			!this.initialized || (this.names.size > 0 && !catalog.some((entry) => this.names.has(entry.name)))

		const { messageIndex, text, turnsSinceSummary } = readUserHistory(history)
		const query = text || (fullRank ? taskText.trim() : "")

		const supplement =
			!fullRank &&
			this.searchTurns > 1 &&
			query !== "" &&
			messageIndex !== this.lastRankedMessage &&
			turnsSinceSummary <= this.searchTurns

		if (fullRank || supplement) {
			const k = fullRank ? this.initialK : this.supplementalK(selected.size)
			const candidates = fullRank ? catalog : catalog.filter((entry) => !selected.has(entry.name))

			if (k > 0 && candidates.length > 0) {
				const rankedNames = this.rankCandidates(candidates, query, k, fullRank)
				for (const name of rankedNames) {
					selected.add(name)
				}
			}

			this.lastRankedMessage = messageIndex
		}

		for (const name of selected) {
			this.names.add(name)
		}
		this.initialized = true

		return catalog.filter((entry) => this.names.has(entry.name)).map((entry) => entry.tool)
	}

	private supplementalK(selectedCount: number): number {
		const room = Math.max(0, this.maxAttached - selectedCount)
		return Math.min(SUPPLEMENTAL_K, room)
	}

	private rankCandidates(candidates: IndexedMcpTool[], query: string, k: number, fallbackToLeading: boolean): string[] {
		const docs = candidates.map((entry) => entry.doc)
		const docToName = new Map<ToolDoc, string>()
		for (const entry of candidates) {
			docToName.set(entry.doc, entry.name)
		}

		if (query) {
			const ranked = this.ranker.rank(query, docs, k)
			if (ranked.length > 0) {
				return ranked.map((doc) => docToName.get(doc)!).filter(Boolean)
			}
		}

		return fallbackToLeading ? candidates.slice(0, k).map((entry) => entry.name) : []
	}
}

function buildCatalog(tools: OpenAI.Chat.ChatCompletionTool[]): IndexedMcpTool[] {
	const catalog: IndexedMcpTool[] = []

	for (const tool of tools) {
		if (tool.type !== "function") {
			continue
		}

		const name = tool.function.name
		const parsed = parseMcpToolName(name)
		const doc: ToolDoc = {
			serverName: parsed?.serverName ?? "",
			toolName: parsed?.toolName ?? name,
			description: tool.function.description ?? "",
		}

		catalog.push({ name, doc, tool })
	}

	return catalog
}

/** Re-attach MCP tools already called since the last summary so active history stays valid. */
function recoverSinceLastSummary(additions: Set<string>, catalog: IndexedMcpTool[], history: ApiMessage[]): void {
	for (let i = history.length - 1; i >= 0 && !history[i].isSummary; i--) {
		const message = history[i]
		if (message.role !== "assistant" || !Array.isArray(message.content)) {
			continue
		}

		for (const block of message.content) {
			if (block.type === "tool_use" && typeof block.name === "string" && isMcpTool(block.name)) {
				const normalized = normalizeMcpToolName(block.name)
				const matched = catalog.find((entry) => toolNamesMatch(entry.name, normalized))
				additions.add(matched?.name ?? normalized)
			}
		}
	}
}

function readUserHistory(history: ApiMessage[]): { messageIndex: number; text: string; turnsSinceSummary: number } {
	let messageIndex = -1
	let text = ""
	let turnsSinceSummary = 0
	let seenSummary = false

	for (let i = history.length - 1; i >= 0; i--) {
		if (history[i].isSummary) {
			seenSummary = true
		} else {
			const candidate = userText(history[i])
			if (candidate) {
				if (messageIndex === -1) {
					messageIndex = i
					text = candidate
				}
				if (!seenSummary) {
					turnsSinceSummary++
				}
			}
		}

		if (seenSummary && messageIndex !== -1) {
			break
		}
	}

	return { messageIndex, text, turnsSinceSummary }
}

function userText(message: ApiMessage): string | undefined {
	if (message.role !== "user") {
		return undefined
	}

	const blocks = textBlocks(message.content)
	const tagged = blocks.filter((text) => text.startsWith(USER_MESSAGE_TAG)).pop()
	if (tagged) {
		return tagged.trim()
	}

	// Fallback for plain user text turns (excluding tool_result-only messages)
	const hasToolResult =
		Array.isArray(message.content) && message.content.some((block) => block.type === "tool_result")
	if (hasToolResult) {
		return undefined
	}

	const lastText = blocks
		.map((text) => text.trim())
		.filter(Boolean)
		.pop()
	return lastText || undefined
}

function textBlocks(content: ApiMessage["content"]): string[] {
	if (typeof content === "string") {
		return [content]
	}
	return content.flatMap((block) => (block.type === "text" ? [block.text] : []))
}
