import { Anthropic } from "@anthropic-ai/sdk"
import OpenAI from "openai"

import { isRetiredProvider, type ProviderSettings, type ModelInfo } from "@roo-code/types"

import { ApiStream } from "./transform/stream"

// Providers are loaded lazily inside buildApiHandler() via CommonJS require()
// so heavy vendor SDKs (AWS Bedrock, Google GenAI, Anthropic, Mistral, etc.)
// are only evaluated when that provider is actually selected.

export interface SingleCompletionHandler {
	completePrompt(prompt: string): Promise<string>
}

export interface ApiHandlerCreateMessageMetadata {
	/**
	 * Task ID used for tracking and provider-specific features:
	 * - Roo: Sent as X-Roo-Task-ID header
	 * - Requesty: Sent as trace_id
	 */
	taskId: string
	/**
	 * Current mode slug for provider-specific tracking:
	 * - Requesty: Sent in extra metadata
	 */
	mode?: string
	suppressPreviousResponseId?: boolean
	/**
	 * Controls whether the response should be stored for 30 days in OpenAI's Responses API.
	 * When true (default), responses are stored and can be referenced in future requests
	 * using the previous_response_id for efficient conversation continuity.
	 * Set to false to opt out of response storage for privacy or compliance reasons.
	 * @default true
	 */
	store?: boolean
	/**
	 * Optional array of tool definitions to pass to the model.
	 * For OpenAI-compatible providers, these are ChatCompletionTool definitions.
	 */
	tools?: OpenAI.Chat.ChatCompletionTool[]
	/**
	 * Controls which (if any) tool is called by the model.
	 * Can be "none", "auto", "required", or a specific tool choice.
	 */
	tool_choice?: OpenAI.Chat.ChatCompletionCreateParams["tool_choice"]
	/**
	 * Controls whether the model can return multiple tool calls in a single response.
	 * When true (default), parallel tool calls are enabled (OpenAI's parallel_tool_calls=true).
	 * When false, only one tool call is returned per response.
	 */
	parallelToolCalls?: boolean
	/**
	 * Optional array of tool names that the model is allowed to call.
	 * When provided, all tool definitions are passed to the model (so it can reference
	 * historical tool calls), but only the specified tools can actually be invoked.
	 * This is used when switching modes to prevent model errors from missing tool
	 * definitions while still restricting callable tools to the current mode's permissions.
	 * Only applies to providers that support function calling restrictions (e.g., Gemini).
	 */
	allowedFunctionNames?: string[]
}

export interface ApiHandler {
	createMessage(
		systemPrompt: string,
		messages: Anthropic.Messages.MessageParam[],
		metadata?: ApiHandlerCreateMessageMetadata,
	): ApiStream

	getModel(): { id: string; info: ModelInfo }

	/**
	 * Counts tokens for content blocks
	 * All providers extend BaseProvider which provides a default tiktoken implementation,
	 * but they can override this to use their native token counting endpoints
	 *
	 * @param content The content to count tokens for
	 * @returns A promise resolving to the token count
	 */
	countTokens(content: Array<Anthropic.Messages.ContentBlockParam>): Promise<number>
}

export function buildApiHandler(configuration: ProviderSettings): ApiHandler {
	const { apiProvider, ...options } = configuration

	if (apiProvider && isRetiredProvider(apiProvider)) {
		const retiredProviderMessage =
			apiProvider === "roo"
				? "As part of our decision to sunset the Roo Code extension, we also ended the Roo Code Router, which only existed to support the extension. Sorry about the hassle."
				: "This provider is no longer supported."

		throw new Error(`${retiredProviderMessage}\n\nPlease select a different provider in your API profile settings.`)
	}

	switch (apiProvider) {
		case "anthropic": {
			const { AnthropicHandler } = require("./providers/anthropic") as typeof import("./providers/anthropic")
			return new AnthropicHandler(options)
		}
		case "openrouter": {
			const { OpenRouterHandler } = require("./providers/openrouter") as typeof import("./providers/openrouter")
			return new OpenRouterHandler(options)
		}
		case "bedrock": {
			const { AwsBedrockHandler } = require("./providers/bedrock") as typeof import("./providers/bedrock")
			return new AwsBedrockHandler(options)
		}
		case "vertex": {
			if (options.apiModelId?.startsWith("claude")) {
				const { AnthropicVertexHandler } =
					require("./providers/anthropic-vertex") as typeof import("./providers/anthropic-vertex")
				return new AnthropicVertexHandler(options)
			}
			const { VertexHandler } = require("./providers/vertex") as typeof import("./providers/vertex")
			return new VertexHandler(options)
		}
		case "openai": {
			const { OpenAiHandler } = require("./providers/openai") as typeof import("./providers/openai")
			return new OpenAiHandler(options)
		}
		case "ollama": {
			const { NativeOllamaHandler } =
				require("./providers/native-ollama") as typeof import("./providers/native-ollama")
			return new NativeOllamaHandler(options)
		}
		case "lmstudio": {
			const { LmStudioHandler } = require("./providers/lm-studio") as typeof import("./providers/lm-studio")
			return new LmStudioHandler(options)
		}
		case "gemini": {
			const { GeminiHandler } = require("./providers/gemini") as typeof import("./providers/gemini")
			return new GeminiHandler(options)
		}
		case "openai-codex": {
			const { OpenAiCodexHandler } =
				require("./providers/openai-codex") as typeof import("./providers/openai-codex")
			return new OpenAiCodexHandler(options)
		}
		case "openai-native": {
			const { OpenAiNativeHandler } =
				require("./providers/openai-native") as typeof import("./providers/openai-native")
			return new OpenAiNativeHandler(options)
		}
		case "deepseek": {
			const { DeepSeekHandler } = require("./providers/deepseek") as typeof import("./providers/deepseek")
			return new DeepSeekHandler(options)
		}
		case "qwen-code": {
			const { QwenCodeHandler } = require("./providers/qwen-code") as typeof import("./providers/qwen-code")
			return new QwenCodeHandler(options)
		}
		case "moonshot": {
			const { MoonshotHandler } = require("./providers/moonshot") as typeof import("./providers/moonshot")
			return new MoonshotHandler(options)
		}
		case "vscode-lm": {
			const { VsCodeLmHandler } = require("./providers/vscode-lm") as typeof import("./providers/vscode-lm")
			return new VsCodeLmHandler(options)
		}
		case "mistral": {
			const { MistralHandler } = require("./providers/mistral") as typeof import("./providers/mistral")
			return new MistralHandler(options)
		}
		case "requesty": {
			const { RequestyHandler } = require("./providers/requesty") as typeof import("./providers/requesty")
			return new RequestyHandler(options)
		}
		case "unbound": {
			const { UnboundHandler } = require("./providers/unbound") as typeof import("./providers/unbound")
			return new UnboundHandler(options)
		}
		case "fake-ai": {
			const { FakeAIHandler } = require("./providers/fake-ai") as typeof import("./providers/fake-ai")
			return new FakeAIHandler(options)
		}
		case "xai": {
			const { XAIHandler } = require("./providers/xai") as typeof import("./providers/xai")
			return new XAIHandler(options)
		}
		case "litellm": {
			const { LiteLLMHandler } = require("./providers/lite-llm") as typeof import("./providers/lite-llm")
			return new LiteLLMHandler(options)
		}
		case "sambanova": {
			const { SambaNovaHandler } = require("./providers/sambanova") as typeof import("./providers/sambanova")
			return new SambaNovaHandler(options)
		}
		case "zai": {
			const { ZAiHandler } = require("./providers/zai") as typeof import("./providers/zai")
			return new ZAiHandler(options)
		}
		case "fireworks": {
			const { FireworksHandler } = require("./providers/fireworks") as typeof import("./providers/fireworks")
			return new FireworksHandler(options)
		}
		case "vercel-ai-gateway": {
			const { VercelAiGatewayHandler } =
				require("./providers/vercel-ai-gateway") as typeof import("./providers/vercel-ai-gateway")
			return new VercelAiGatewayHandler(options)
		}
		case "minimax": {
			const { MiniMaxHandler } = require("./providers/minimax") as typeof import("./providers/minimax")
			return new MiniMaxHandler(options)
		}
		case "baseten": {
			const { BasetenHandler } = require("./providers/baseten") as typeof import("./providers/baseten")
			return new BasetenHandler(options)
		}
		case "poe": {
			const { PoeHandler } = require("./providers/poe") as typeof import("./providers/poe")
			return new PoeHandler(options)
		}
		default: {
			const { AnthropicHandler } = require("./providers/anthropic") as typeof import("./providers/anthropic")
			return new AnthropicHandler(options)
		}
	}
}
