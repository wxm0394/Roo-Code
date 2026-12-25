import { describe, expect, it } from "vitest"
import { buildOpenAiRequestOptions } from "../abort-signal"

describe("buildOpenAiRequestOptions", () => {
	it.each([undefined, 0, -1, -100, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY])(
		"ignores unusable timeoutMs=%s and returns base options unchanged",
		(timeoutMs) => {
			expect(buildOpenAiRequestOptions({ timeoutMs })).toBeUndefined()

			const base = { path: "/chat/completions" }
			expect(buildOpenAiRequestOptions({ timeoutMs }, base)).toBe(base)
		},
	)

	it("rounds fractional positive timeoutMs up and clamps at 2^31 - 1", () => {
		expect(buildOpenAiRequestOptions({ timeoutMs: 100.2 })).toEqual({ timeout: 101 })
		expect(buildOpenAiRequestOptions({ timeoutMs: 60_000 })).toEqual({ timeout: 60_000 })
		expect(buildOpenAiRequestOptions({ timeoutMs: 9_999_999_999 })).toEqual({ timeout: 2_147_483_647 })
	})

	it("merges abortSignal and timeoutMs onto base options", () => {
		const signal = new AbortController().signal
		const base = { headers: { "x-custom": "1" } }

		expect(buildOpenAiRequestOptions({ abortSignal: signal, timeoutMs: 12_345.1 }, base)).toEqual({
			headers: { "x-custom": "1" },
			timeout: 12_346,
			signal,
		})
	})

	it("forwards abortSignal alone when timeoutMs is unusable", () => {
		const signal = new AbortController().signal
		const options = buildOpenAiRequestOptions({ abortSignal: signal, timeoutMs: Number.NaN })

		expect(options).toEqual({ signal })
		expect(options).not.toHaveProperty("timeout")
	})

	it("adds Connection: close header on retryAttempt > 0 to avoid stale keep-alive 502s", () => {
		expect(buildOpenAiRequestOptions({ retryAttempt: 0 })).toBeUndefined()
		expect(buildOpenAiRequestOptions({ retryAttempt: 1 }, { headers: { "x-custom": "1" } })).toEqual({
			headers: { "x-custom": "1", Connection: "close" },
		})
	})
})
