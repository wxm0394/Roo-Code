const MAX_RETRY_AFTER_SECONDS = 300
const DEFAULT_MAX_TRANSIENT_DELAY_SECONDS = 30
const DEFAULT_MAX_BACKOFF_SECONDS = 600
const DEFAULT_JITTER_RATIO = 0.25

const TRANSIENT_HTTP_STATUSES = new Set([408, 429, 500, 502, 503, 504, 520, 522, 524, 529])
const FAST_RETRY_GATEWAY_STATUSES = new Set([502, 504, 520, 522, 524])
const NON_RETRYABLE_HTTP_STATUSES = new Set([400, 401, 402, 403, 404, 405, 410, 413, 415, 422])

const TRANSIENT_ERROR_CODES = new Set([
	// Switchyard / OpenAI-compatible gateway & upstream codes
	"overloaded_error",
	"no_healthy_route",
	"no_route_available",
	"service_unavailable",
	"rate_limit_error",
	"rate_limit_exceeded",
	"server_error",
	"bad_gateway",
	"gateway_timeout",
	"upstream_timeout",
	"upstream_reset",
	"temporarily_unavailable",
	// Node / undici network & stream codes
	"econnreset",
	"econnaborted",
	"etimedout",
	"econnrefused",
	"epipe",
	"eai_again",
	"err_stream_premature_close",
	"und_err_connect_timeout",
	"und_err_headers_timeout",
	"und_err_body_timeout",
	"und_err_socket",
])

const TRANSIENT_MESSAGE_PATTERN =
	/\b(?:502|503|504|520|522|524|529)\b|service unavailable|overloaded|temporarily unavailable|bad gateway|gateway timeout|no_healthy_route|no_route_available|没有可用或健康的候选模型|socket hang up|fetch failed|econnreset|econnaborted|etimedout|connection reset|other side closed|premature close|unexpected end of|reply ended before it was complete|did not stream|upstream.*(?:timeout|unavailable|error)/i

const HTML_ERROR_PAGE_PATTERN = /<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]/i
const HTML_TITLE_PATTERN = /<title[^>]*>([^<]{1,120})<\/title>/i
const GATEWAY_STATUS_IN_TEXT_PATTERN = /\b(500|502|503|504|520|522|524|529)\b/

/**
 * Detect raw HTML error pages returned by reverse proxies (Nginx, Cloudflare,
 * Caddy, Envoy, etc.) on 502/503/504 responses, extract any HTTP status code,
 * and collapse the HTML dump into a concise single-line message.
 */
export function sanitizeGatewayErrorMessage(message: string): { message: string; inferredStatus?: number } {
	if (!message || !HTML_ERROR_PAGE_PATTERN.test(message)) {
		return { message }
	}

	const titleMatch = message.match(HTML_TITLE_PATTERN)
	const title = titleMatch?.[1]?.replace(/\s+/g, " ").trim()
	const statusMatch = (title ?? message).match(GATEWAY_STATUS_IN_TEXT_PATTERN)
	const inferredStatus = statusMatch ? Number(statusMatch[1]) : undefined

	const summary = title
		? `${title} (upstream gateway returned HTML error page)`
		: inferredStatus
			? `${inferredStatus} Gateway Error (upstream gateway returned HTML error page)`
			: "Upstream gateway returned HTML error page"

	return { message: summary, inferredStatus }
}

function readHeader(headers: unknown, name: string): string | undefined {
	if (!headers || typeof headers !== "object") {
		return undefined
	}

	const lowerName = name.toLowerCase()

	// Web Fetch Headers / Map-like interface
	if (typeof (headers as { get?: unknown }).get === "function") {
		const value = (headers as { get: (k: string) => unknown }).get(lowerName)
		if (typeof value === "string" && value.trim()) {
			return value.trim()
		}
		const exact = (headers as { get: (k: string) => unknown }).get(name)
		if (typeof exact === "string" && exact.trim()) {
			return exact.trim()
		}
		return undefined
	}

	// Plain object record (case-insensitive)
	for (const [key, rawValue] of Object.entries(headers as Record<string, unknown>)) {
		if (key.toLowerCase() !== lowerName) {
			continue
		}
		if (typeof rawValue === "string" && rawValue.trim()) {
			return rawValue.trim()
		}
		if (Array.isArray(rawValue) && typeof rawValue[0] === "string" && rawValue[0].trim()) {
			return rawValue[0].trim()
		}
	}

	return undefined
}

/**
 * Parse `retry-after-ms` or standard HTTP `Retry-After` (seconds or HTTP-date)
 * into a bounded positive number of seconds.
 */
export function parseRetryAfterSeconds(headers: unknown, nowMs: number = Date.now()): number | undefined {
	const retryAfterMsRaw = readHeader(headers, "retry-after-ms")
	if (retryAfterMsRaw !== undefined) {
		const parsedMs = Number(retryAfterMsRaw)
		if (Number.isFinite(parsedMs) && parsedMs > 0) {
			return Math.min(Math.ceil(parsedMs / 1000), MAX_RETRY_AFTER_SECONDS)
		}
	}

	const retryAfterRaw = readHeader(headers, "retry-after")
	if (retryAfterRaw === undefined) {
		return undefined
	}

	const numericSeconds = Number(retryAfterRaw)
	if (Number.isFinite(numericSeconds) && numericSeconds > 0) {
		return Math.min(Math.ceil(numericSeconds), MAX_RETRY_AFTER_SECONDS)
	}

	const parsedDateMs = Date.parse(retryAfterRaw)
	if (Number.isFinite(parsedDateMs)) {
		const deltaSeconds = Math.ceil((parsedDateMs - nowMs) / 1000)
		if (deltaSeconds > 0) {
			return Math.min(deltaSeconds, MAX_RETRY_AFTER_SECONDS)
		}
	}

	return undefined
}

/**
 * Extract a server-suggested retry delay (in seconds) from an API error:
 * checks preserved `retryAfterSeconds`, raw `headers`, and Google RPC `RetryInfo`.
 */
export function extractRetryAfterFromError(error: unknown, nowMs: number = Date.now()): number | undefined {
	if (!error || typeof error !== "object") {
		return undefined
	}

	const anyErr = error as Record<string, any>

	if (
		typeof anyErr.retryAfterSeconds === "number" &&
		Number.isFinite(anyErr.retryAfterSeconds) &&
		anyErr.retryAfterSeconds > 0
	) {
		return Math.min(Math.ceil(anyErr.retryAfterSeconds), MAX_RETRY_AFTER_SECONDS)
	}

	const fromHeaders = parseRetryAfterSeconds(anyErr.headers, nowMs)
	if (fromHeaders !== undefined) {
		return fromHeaders
	}

	// Google RPC RetryInfo (supports both 429 and 503)
	if (Array.isArray(anyErr.errorDetails)) {
		const retryInfo = anyErr.errorDetails.find(
			(d: any) => d && d["@type"] === "type.googleapis.com/google.rpc.RetryInfo",
		)
		const match = typeof retryInfo?.retryDelay === "string" ? retryInfo.retryDelay.match(/^(\d+(?:\.\d+)?)s$/) : null
		if (match) {
			const seconds = Math.ceil(Number(match[1]))
			if (Number.isFinite(seconds) && seconds > 0) {
				return Math.min(seconds, MAX_RETRY_AFTER_SECONDS)
			}
		}
	}

	return undefined
}

function isAbortLikeError(error: unknown): boolean {
	if (!error || typeof error !== "object") {
		return false
	}
	const anyErr = error as Record<string, any>
	if (anyErr.name === "AbortError" || anyErr.name === "APIUserAbortError") {
		return true
	}
	const message = typeof anyErr.message === "string" ? anyErr.message : ""
	return /request cancelled by user|aborted by user/i.test(message)
}

/**
 * Classify whether an API failure is a transient upstream/gateway/network error
 * (e.g. HTTP 502/503/504/520/522/524/529/429, Switchyard `no_healthy_route`/`overloaded_error`,
 * or truncated streams / socket drops) that should be retried automatically with jittered backoff.
 */
export function isTransientApiError(error: unknown): boolean {
	if (!error || isAbortLikeError(error)) {
		return false
	}

	const anyErr = error as Record<string, any>
	const status =
		typeof anyErr.status === "number"
			? anyErr.status
			: typeof anyErr.error?.status === "number"
				? anyErr.error.status
				: undefined

	if (status !== undefined) {
		if (TRANSIENT_HTTP_STATUSES.has(status)) {
			return true
		}
		if (NON_RETRYABLE_HTTP_STATUSES.has(status)) {
			return false
		}
	}

	const rawCodes = [
		anyErr.code,
		anyErr.errorType,
		anyErr.type,
		anyErr.error?.code,
		anyErr.error?.type,
		anyErr.cause?.code,
	]
	for (const candidate of rawCodes) {
		if (typeof candidate === "string" && TRANSIENT_ERROR_CODES.has(candidate.toLowerCase())) {
			return true
		}
	}

	const message = typeof anyErr.message === "string" ? anyErr.message : typeof error === "string" ? error : ""
	return TRANSIENT_MESSAGE_PATTERN.test(message)
}

interface ComputeBackoffOptions {
	retryAttempt: number
	baseDelaySeconds: number
	isTransient: boolean
	statusCode?: number
	retryAfterSeconds?: number
	rateLimitDelaySeconds?: number
	maxTransientDelaySeconds?: number
	maxDelaySeconds?: number
	jitterRatio?: number
	random?: () => number
}

/**
 * Compute retry delay in whole seconds with:
 * - Server-provided `Retry-After` / `RetryInfo` precedence (+1s safety margin)
 * - Fast initial retry (<= 2s) for 502/504 gateway blips & <= 3s for 503/429, capped at 30s
 * - Symmetric jitter (±25%) to prevent synchronized thundering-herd retries
 * - Provider rate-limit floor enforcement
 */
export function computeBackoffDelaySeconds(options: ComputeBackoffOptions): number {
	const {
		retryAttempt,
		baseDelaySeconds,
		isTransient,
		statusCode,
		retryAfterSeconds,
		rateLimitDelaySeconds = 0,
		maxTransientDelaySeconds = DEFAULT_MAX_TRANSIENT_DELAY_SECONDS,
		maxDelaySeconds = DEFAULT_MAX_BACKOFF_SECONDS,
		jitterRatio = DEFAULT_JITTER_RATIO,
		random = Math.random,
	} = options

	const safeAttempt = Math.max(0, Math.floor(retryAttempt))
	const safeBase = Number.isFinite(baseDelaySeconds) && baseDelaySeconds > 0 ? baseDelaySeconds : 5

	let delaySeconds: number
	if (typeof retryAfterSeconds === "number" && Number.isFinite(retryAfterSeconds) && retryAfterSeconds > 0) {
		delaySeconds = Math.min(Math.ceil(retryAfterSeconds) + 1, maxDelaySeconds)
	} else {
		const isFastGatewayBlip = typeof statusCode === "number" && FAST_RETRY_GATEWAY_STATUSES.has(statusCode)
		const effectiveBase = isFastGatewayBlip ? Math.min(safeBase, 2) : isTransient ? Math.min(safeBase, 3) : safeBase
		const cap = isTransient ? Math.min(maxTransientDelaySeconds, maxDelaySeconds) : maxDelaySeconds
		const rawExponential = Math.min(effectiveBase * Math.pow(2, safeAttempt), cap)
		const clampedJitter = Math.max(0, Math.min(0.5, jitterRatio))
		const jitterFactor = 1 - clampedJitter + random() * (2 * clampedJitter)
		delaySeconds = Math.max(1, Math.min(Math.ceil(rawExponential * jitterFactor), cap))
	}

	return Math.max(delaySeconds, Math.max(0, Math.ceil(rateLimitDelaySeconds)))
}
