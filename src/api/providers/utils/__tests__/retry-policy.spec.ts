import { describe, expect, it } from "vitest"
import {
	computeBackoffDelaySeconds,
	extractRetryAfterFromError,
	isTransientApiError,
	parseRetryAfterSeconds,
	sanitizeGatewayErrorMessage,
} from "../retry-policy"

describe("retry-policy", () => {
	describe("parseRetryAfterSeconds", () => {
		it("parses numeric Retry-After and retry-after-ms from Web Headers", () => {
			const h1 = new Headers({ "Retry-After": "12" })
			expect(parseRetryAfterSeconds(h1)).toBe(12)

			const h2 = new Headers({ "retry-after-ms": "2500" })
			expect(parseRetryAfterSeconds(h2)).toBe(3)
		})

		it("parses HTTP-date Retry-After from plain header objects", () => {
			const now = Date.UTC(2026, 11, 24, 10, 0, 0)
			const future = new Date(now + 18_000).toUTCString()
			expect(parseRetryAfterSeconds({ "Retry-After": future }, now)).toBe(18)

			const past = new Date(now - 5_000).toUTCString()
			expect(parseRetryAfterSeconds({ "Retry-After": past }, now)).toBeUndefined()
		})

		it("clamps extreme Retry-After values and ignores invalid headers", () => {
			expect(parseRetryAfterSeconds({ "retry-after": "9999" })).toBe(300)
			expect(parseRetryAfterSeconds({ "retry-after": "0" })).toBeUndefined()
			expect(parseRetryAfterSeconds({ "retry-after": "not-a-date" })).toBeUndefined()
			expect(parseRetryAfterSeconds(undefined)).toBeUndefined()
		})
	})

	describe("extractRetryAfterFromError", () => {
		it("reads preserved retryAfterSeconds, headers, and Google RPC RetryInfo on 503/429", () => {
			expect(extractRetryAfterFromError({ status: 503, retryAfterSeconds: 9 })).toBe(9)
			expect(extractRetryAfterFromError({ status: 503, headers: new Headers({ "Retry-After": "7" }) })).toBe(7)
			expect(
				extractRetryAfterFromError({
					status: 503,
					errorDetails: [{ "@type": "type.googleapis.com/google.rpc.RetryInfo", retryDelay: "14s" }],
				}),
			).toBe(14)
		})
	})

	describe("isTransientApiError", () => {
		it("detects HTTP 503, 502, 504, 529, 429 and Switchyard no_healthy_route errors", () => {
			expect(isTransientApiError({ status: 503, message: "Service Unavailable" })).toBe(true)
			expect(isTransientApiError({ status: 502, message: "Bad Gateway" })).toBe(true)
			expect(isTransientApiError({ status: 529, message: "Overloaded" })).toBe(true)
			expect(isTransientApiError({ status: 429, message: "Rate limited" })).toBe(true)
			expect(
				isTransientApiError({
					errorType: "no_healthy_route",
					code: "no_route_available",
					message: "没有可用或健康的候选模型。",
				}),
			).toBe(true)
			expect(isTransientApiError({ code: "ECONNRESET", message: "socket hang up" })).toBe(true)
			expect(isTransientApiError(new Error("OpenAI completion error: 503 Service Unavailable"))).toBe(true)
		})

		it("rejects non-retryable 4xx errors and user cancellations", () => {
			expect(isTransientApiError({ status: 400, message: "Bad Request" })).toBe(false)
			expect(isTransientApiError({ status: 401, message: "Invalid API key" })).toBe(false)
			expect(isTransientApiError({ status: 403, message: "Forbidden" })).toBe(false)
			expect(isTransientApiError({ status: 404, message: "Model not found" })).toBe(false)

			const abortErr = new Error("Request cancelled by user")
			abortErr.name = "AbortError"
			expect(isTransientApiError(abortErr)).toBe(false)
		})
	})

	describe("computeBackoffDelaySeconds", () => {
		it("prefers server Retry-After with +1s safety margin", () => {
			expect(
				computeBackoffDelaySeconds({
					retryAttempt: 0,
					baseDelaySeconds: 5,
					isTransient: true,
					retryAfterSeconds: 11,
				}),
			).toBe(12)
		})

		it("uses faster bounded exponential backoff with jitter for transient 503 errors", () => {
			// random() = 0.5 -> jitterFactor = 1.0 (exact midpoint)
			expect(
				computeBackoffDelaySeconds({
					retryAttempt: 0,
					baseDelaySeconds: 5,
					isTransient: true,
					random: () => 0.5,
				}),
			).toBe(3)
			expect(
				computeBackoffDelaySeconds({
					retryAttempt: 1,
					baseDelaySeconds: 5,
					isTransient: true,
					random: () => 0.5,
				}),
			).toBe(6)
			// Capped at 30s even on high retry attempts
			expect(
				computeBackoffDelaySeconds({
					retryAttempt: 6,
					baseDelaySeconds: 5,
					isTransient: true,
					random: () => 0.5,
				}),
			).toBe(30)
		})

		it("applies ±25% jitter and respects rate-limit floor", () => {
			const low = computeBackoffDelaySeconds({
				retryAttempt: 2,
				baseDelaySeconds: 5,
				isTransient: true,
				random: () => 0,
			})
			const high = computeBackoffDelaySeconds({
				retryAttempt: 2,
				baseDelaySeconds: 5,
				isTransient: true,
				random: () => 1,
			})
			expect(low).toBe(9) // 12 * 0.75
			expect(high).toBe(15) // 12 * 1.25

			expect(
				computeBackoffDelaySeconds({
					retryAttempt: 0,
					baseDelaySeconds: 5,
					isTransient: true,
					rateLimitDelaySeconds: 20,
					random: () => 0,
				}),
			).toBe(20)
		})

		it("uses faster 2s initial retry for 502 Bad Gateway blips", () => {
			expect(
				computeBackoffDelaySeconds({
					retryAttempt: 0,
					baseDelaySeconds: 5,
					isTransient: true,
					statusCode: 502,
					random: () => 0.5,
				}),
			).toBe(2)
		})
	})

	describe("sanitizeGatewayErrorMessage", () => {
		it("collapses Nginx/Cloudflare 502 HTML pages and extracts status", () => {
			const res = sanitizeGatewayErrorMessage("<!DOCTYPE html><html><head><title>502 Bad Gateway</title></head><body>nginx</body></html>")
			expect(res.inferredStatus).toBe(502)
			expect(res.message).toBe("502 Bad Gateway (upstream gateway returned HTML error page)")
		})

		it("leaves plain JSON/text errors untouched", () => {
			const res = sanitizeGatewayErrorMessage("upstream timeout")
			expect(res).toEqual({ message: "upstream timeout" })
		})
	})
})
