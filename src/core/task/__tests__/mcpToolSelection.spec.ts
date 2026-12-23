import { describe, expect, it } from "vitest"
import type OpenAI from "openai"

import { McpToolSelection } from "../mcpToolSelection"
import type { ApiMessage } from "../../task-persistence/apiMessages"

function makeMcpTool(server: string, tool: string, description: string): OpenAI.Chat.ChatCompletionTool {
	return {
		type: "function",
		function: {
			name: `mcp--${server}--${tool}`,
			description,
			parameters: { type: "object", properties: {} },
		},
	}
}

function toolNames(tools: OpenAI.Chat.ChatCompletionTool[]): string[] {
	return tools.map((t) => (t as OpenAI.Chat.ChatCompletionFunctionTool).function.name)
}

describe("McpToolSelection", () => {
	it("passes all tools through unchanged when catalog size is within gateThreshold", () => {
		const selection = new McpToolSelection({ gateThreshold: 5, initialK: 2 })
		const catalog = [
			makeMcpTool("github", "create_issue", "Create a GitHub issue"),
			makeMcpTool("slack", "post_message", "Send a Slack message"),
			makeMcpTool("postgres", "query", "Run SQL query"),
		]

		const result = selection.selectTools(catalog, "send a slack message", [])
		expect(result).toEqual(catalog)
	})

	it("gates large MCP catalogs using BM25 relevance ranking", () => {
		const selection = new McpToolSelection({ gateThreshold: 3, initialK: 2 })
		const catalog = [
			makeMcpTool("postgres", "query", "Execute SQL query on Postgres database"),
			makeMcpTool("jira", "create_ticket", "Create a Jira ticket"),
			makeMcpTool("slack", "post_message", "Send a Slack message to a channel"),
			makeMcpTool("github", "list_prs", "List GitHub pull requests"),
			makeMcpTool("slack", "list_channels", "List Slack channels"),
		]

		const selected = selection.selectTools(catalog, "post a slack message to channel", [])
		expect(selected).toHaveLength(2)
		expect(toolNames(selected)).toEqual(["mcp--slack--post_message", "mcp--slack--list_channels"])
	})

	it("recovers MCP tools already used since the last summary including underscore-normalized names", () => {
		const selection = new McpToolSelection({ gateThreshold: 2, initialK: 1 })
		const catalog = [
			makeMcpTool("postgres", "query", "Execute SQL query"),
			makeMcpTool("slack", "post_message", "Send Slack message"),
			makeMcpTool("github", "create_issue", "Open GitHub issue"),
		]

		const history: ApiMessage[] = [
			{
				role: "assistant",
				content: [
					{
						type: "tool_use",
						id: "call_old",
						name: "mcp--github--create_issue",
						input: {},
					},
				],
			},
			{
				role: "user",
				content: "Summary of earlier conversation",
				isSummary: true,
			},
			{
				role: "assistant",
				content: [
					{
						type: "tool_use",
						id: "call_recent",
						name: "mcp__postgres__query",
						input: {},
					},
				],
			},
			{
				role: "user",
				content: "<user_message>Send a Slack message</user_message>",
			},
		]

		const selected = selection.selectTools(catalog, "", history)
		expect(toolNames(selected)).toEqual(["mcp--postgres--query", "mcp--slack--post_message"])
	})

	it("supplements newly relevant tools on later user turns up to maxAttached", () => {
		const selection = new McpToolSelection({ gateThreshold: 2, initialK: 1, searchTurns: 5, maxAttached: 2 })
		const catalog = [
			makeMcpTool("postgres", "query", "Run SQL query on Postgres"),
			makeMcpTool("slack", "post_message", "Send a Slack message"),
			makeMcpTool("github", "create_issue", "Create a GitHub issue"),
		]

		const history1: ApiMessage[] = [{ role: "user", content: "<user_message>Send a Slack message</user_message>" }]
		const first = selection.selectTools(catalog, "", history1)
		expect(toolNames(first)).toEqual(["mcp--slack--post_message"])

		const history2: ApiMessage[] = [
			...history1,
			{ role: "assistant", content: "Sent!" },
			{ role: "user", content: "<user_message>Now query the Postgres database</user_message>" },
		]
		const second = selection.selectTools(catalog, "", history2)
		expect(toolNames(second)).toEqual(["mcp--postgres--query", "mcp--slack--post_message"])

		// Cap reached (maxAttached = 2): third turn should not add a 3rd tool
		const history3: ApiMessage[] = [
			...history2,
			{ role: "assistant", content: "Done!" },
			{ role: "user", content: "<user_message>Open a GitHub issue</user_message>" },
		]
		const third = selection.selectTools(catalog, "", history3)
		expect(toolNames(third)).toEqual(["mcp--postgres--query", "mcp--slack--post_message"])
	})

	it("resets cleanly after condensation and falls back to leading tools when query has no matches", () => {
		const selection = new McpToolSelection({ gateThreshold: 2, initialK: 2 })
		const catalog = [
			makeMcpTool("alpha", "one", "First tool"),
			makeMcpTool("beta", "two", "Second tool"),
			makeMcpTool("gamma", "three", "Third tool"),
		]

		const fallback = selection.selectTools(catalog, "completely unrelated query xyz", [])
		expect(toolNames(fallback)).toEqual(["mcp--alpha--one", "mcp--beta--two"])

		selection.reset()
		const afterReset = selection.selectTools(catalog, "third gamma", [])
		expect(toolNames(afterReset)).toEqual(["mcp--gamma--three"])
	})
})
