import type OpenAI from "openai"

/**
 * Maximum delay accepted by Node's 32-bit signed timer APIs (2^31 - 1 ms).
 */
const MAX_SDK_TIMEOUT_MS = 2_147_483_647

/**
 * Whether a timeout value is usable as an SDK `timeout` option: a finite
 * number greater than zero.
 *
 * The value `0` means "no explicit timeout" (the SDKs turn `timeout: 0` into an
 * immediate abort), and negative, `NaN`, or `Infinity` values make the SDK's
 * own validation throw — so none of them may be forwarded.
 */
function hasUsableTimeout(timeoutMs?: number): timeoutMs is number {
	return typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0
}

/**
 * Convert a positive timeout into a safe integer millisecond value for SDKs.
 */
function toSdkTimeoutMs(timeoutMs: number): number {
	return Math.min(Math.ceil(timeoutMs), MAX_SDK_TIMEOUT_MS)
}

/**
 * Merge caller-owned `abortSignal` and `timeoutMs` from request metadata onto
 * optional base OpenAI SDK `RequestOptions`.
 *
 * Returns `base` unchanged when neither a usable timeout nor an abort signal
 * is present, keeping call signatures identical for existing callers/tests.
 */
export function buildOpenAiRequestOptions(
	metadata?: { abortSignal?: AbortSignal; timeoutMs?: number },
	base?: OpenAI.RequestOptions,
): OpenAI.RequestOptions | undefined {
	const hasTimeout = hasUsableTimeout(metadata?.timeoutMs)
	const signal = metadata?.abortSignal

	if (!hasTimeout && !signal) {
		return base
	}

	return {
		...base,
		...(hasTimeout ? { timeout: toSdkTimeoutMs(metadata!.timeoutMs!) } : {}),
		...(signal ? { signal } : {}),
	}
}
