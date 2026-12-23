import { describe, it, expect, vi, beforeEach } from "vitest"
import { presentAssistantMessage } from "../presentAssistantMessage"

vi.mock("vscode", () => ({
	window: {
		showInformationMessage: vi.fn(),
		showErrorMessage: vi.fn(),
		createTextEditorDecorationType: vi.fn(() => ({ dispose: vi.fn() })),
	},
	workspace: {
		getConfiguration: vi.fn(() => ({
			get: vi.fn(),
		})),
		workspaceFolders: [],
	},
}))

vi.mock("@roo-code/core", () => ({
	customToolRegistry: {
		has: vi.fn(() => true),
		get: vi.fn(() => ({
			name: "test_custom_tool",
			description: "Should never execute",
			execute: vi.fn(),
		})),
	},
}))

import { customToolRegistry } from "@roo-code/core"

describe("presentAssistantMessage - Custom Tools Security Disable", () => {
	let mockTask: any

	beforeEach(() => {
		vi.clearAllMocks()

		mockTask = {
			taskId: "test-task-id",
			instanceId: "test-instance-id",
			abort: false,
			presentAssistantMessageLocked: false,
			presentAssistantMessageHasPendingUpdates: false,
			currentStreamingContentIndex: 0,
			assistantMessageContent: [],
			userMessageContent: [],
			didCompleteReadingStream: false,
			didRejectTool: false,
			didAlreadyUseTool: false,
			consecutiveMistakeCount: 0,
			consecutiveMistakeLimit: 3,
			cwd: "/test/cwd",
			say: vi.fn().mockResolvedValue(undefined),
			ask: vi.fn().mockResolvedValue({ response: "yesButtonClicked" }),
			recordToolError: vi.fn(),
			recordToolUsage: vi.fn(),
			pushToolResultToUserContent: vi.fn(),
			providerRef: {
				deref: vi.fn().mockReturnValue({
					getState: vi.fn().mockResolvedValue({
						mode: "code",
						customModes: [],
						experiments: {
							customTools: true,
						},
					}),
				}),
			},
			diffViewProvider: {
				isEditing: false,
				revertChanges: vi.fn(),
				reset: vi.fn(),
			},
			api: {
				getModel: vi.fn().mockReturnValue({
					id: "test-model",
					info: { supportsImages: false },
				}),
			},
		}
	})

	it("never invokes customToolRegistry even when experiments.customTools is true", async () => {
		mockTask.assistantMessageContent = [
			{
				type: "tool_use",
				id: "tool-1",
				name: "test_custom_tool",
				params: { arg: "value" },
				partial: false,
			},
		]

		await presentAssistantMessage(mockTask)

		expect(customToolRegistry.has).not.toHaveBeenCalled()
		expect(customToolRegistry.get).not.toHaveBeenCalled()
		expect(mockTask.pushToolResultToUserContent).toHaveBeenCalledWith(
			expect.objectContaining({
				type: "tool_result",
				is_error: true,
			}),
		)
	})
})
