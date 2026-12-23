import { analyzeCommand } from "../../shared/parse-command"

/**
 * Detect dangerous parameter substitutions, command-position substitutions,
 * FunSub expressions, process substitutions, or unparseable shell syntax
 * that could lead to unintended command execution.
 *
 * These patterns are never auto-approved and always require explicit user approval.
 */
export function containsDangerousSubstitution(source: string): boolean {
	if (!source?.trim()) {
		return false
	}

	const analysis = analyzeCommand(source)

	return (
		analysis.hasUnparseableSyntax ||
		analysis.hasCommandPositionSubstitution ||
		analysis.hasNestedSubstitution ||
		analysis.hasFunSub ||
		analysis.hasDangerousConstructs
	)
}

/**
 * Check whether `trimmedCommand` matches `lowerPrefix` at a proper command/token boundary.
 *
 * Examples:
 * - matchesPrefixWithBoundary("git status", "git") => true
 * - matchesPrefixWithBoundary("git", "git") => true
 * - matchesPrefixWithBoundary("gitfoo", "git") => false (prevents prefix collision)
 * - matchesPrefixWithBoundary("git push origin", "git push") => true
 * - matchesPrefixWithBoundary("./scripts/build.sh", "./scripts/") => true
 */
function matchesPrefixWithBoundary(trimmedCommand: string, lowerPrefix: string): boolean {
	if (lowerPrefix === "*") {
		return true
	}

	if (!trimmedCommand.startsWith(lowerPrefix)) {
		return false
	}

	// Exact match
	if (trimmedCommand.length === lowerPrefix.length) {
		return true
	}

	// If prefix already ends with whitespace or path separator, boundary is satisfied
	if (/[\s/\\]$/.test(lowerPrefix)) {
		return true
	}

	// Next character in command must be whitespace (token boundary)
	const nextChar = trimmedCommand[lowerPrefix.length]
	return /\s/.test(nextChar)
}

/**
 * Find the longest matching prefix from a list of prefixes for a given command.
 * Enforces token-boundary matching so allowlisting "git" does not allow "gitfoo".
 */
export function findLongestPrefixMatch(command: string, prefixes: string[]): string | null {
	if (!command || !prefixes?.length) {
		return null
	}

	const trimmedCommand = command.trim().toLowerCase()
	let longestMatch: string | null = null

	for (const prefix of prefixes) {
		const lowerPrefix = prefix.trim().toLowerCase()
		if (!lowerPrefix) {
			continue
		}

		if (matchesPrefixWithBoundary(trimmedCommand, lowerPrefix)) {
			if (!longestMatch || lowerPrefix.length > longestMatch.length) {
				longestMatch = lowerPrefix
			}
		}
	}

	return longestMatch
}

/**
 * Check if a single command should be auto-approved.
 */
export function isAutoApprovedSingleCommand(
	command: string,
	allowedCommands: string[],
	deniedCommands?: string[],
): boolean {
	if (!command) {
		return true
	}

	if (!allowedCommands?.length) {
		return false
	}

	const hasWildcard = allowedCommands.some((cmd) => cmd.trim().toLowerCase() === "*")

	if (deniedCommands === undefined) {
		return findLongestPrefixMatch(command, allowedCommands) !== null
	}

	const longestDeniedMatch = findLongestPrefixMatch(command, deniedCommands)
	const longestAllowedMatch = findLongestPrefixMatch(command, allowedCommands)

	if (hasWildcard && !longestDeniedMatch) {
		return true
	}

	if (!longestAllowedMatch) {
		return false
	}

	if (!longestDeniedMatch) {
		return true
	}

	return longestAllowedMatch.length > longestDeniedMatch.length
}

/**
 * Check if a single command should be auto-denied.
 */
export function isAutoDeniedSingleCommand(
	command: string,
	allowedCommands: string[],
	deniedCommands?: string[],
): boolean {
	if (!command) return false
	if (!deniedCommands?.length) return false

	const longestDeniedMatch = findLongestPrefixMatch(command, deniedCommands)
	const longestAllowedMatch = findLongestPrefixMatch(command, allowedCommands || [])

	if (!longestDeniedMatch) return false
	if (!longestAllowedMatch) return true

	return longestDeniedMatch.length >= longestAllowedMatch.length
}

/**
 * Command approval decision types
 */
export type CommandDecision = "auto_approve" | "auto_deny" | "ask_user"

/**
 * Unified command validation with strict fail-closed semantics and longest prefix match.
 *
 * Decision order:
 * 1. Parse and analyze the full command via the hardened state-machine lexer.
 * 2. Evaluate every extracted sub-command (including nested substitutions) against denylist & allowlist.
 * 3. If ANY sub-command is auto_deny => immediately return "auto_deny".
 * 4. If syntax is unparseable, subCommands is empty for non-empty input, or any dangerous
 *    construct (FunSub, nested substitution, command-position substitution, process substitution,
 *    unsafe parameter expansion, etc.) was detected => fail-closed and return "ask_user".
 * 5. Only if ALL sub-commands are "auto_approve" => return "auto_approve".
 */
export function getCommandDecision(
	command: string,
	allowedCommands: string[],
	deniedCommands?: string[],
): CommandDecision {
	if (!command?.trim()) {
		return "auto_approve"
	}

	const analysis = analyzeCommand(command)

	// Evaluate every extracted sub-command directly (no regex redirection stripping)
	const decisions: CommandDecision[] = analysis.subCommands.map((cmd) =>
		getSingleCommandDecision(cmd, allowedCommands, deniedCommands),
	)

	// 1. Any explicit denial across outer or nested commands blocks everything
	if (decisions.includes("auto_deny")) {
		return "auto_deny"
	}

	// 2. Fail-closed on empty parse result (e.g. comment-only or syntax that produced no executable)
	if (analysis.subCommands.length === 0) {
		return "ask_user"
	}

	// 3. Fail-closed on unparseable syntax or dangerous constructs
	if (
		analysis.hasUnparseableSyntax ||
		analysis.hasCommandPositionSubstitution ||
		analysis.hasNestedSubstitution ||
		analysis.hasFunSub ||
		analysis.hasProcessSubstitution ||
		analysis.hasDangerousConstructs
	) {
		return "ask_user"
	}

	// 4. Approve only if every extracted sub-command is explicitly allowed
	if (decisions.every((decision) => decision === "auto_approve")) {
		return "auto_approve"
	}

	return "ask_user"
}

/**
 * Get the decision for a single command using longest prefix match rule.
 */
export function getSingleCommandDecision(
	command: string,
	allowedCommands: string[],
	deniedCommands?: string[],
): CommandDecision {
	if (!command?.trim()) return "ask_user"

	const longestAllowedMatch = findLongestPrefixMatch(command, allowedCommands || [])
	const longestDeniedMatch = findLongestPrefixMatch(command, deniedCommands || [])

	if (longestAllowedMatch && !longestDeniedMatch) {
		return "auto_approve"
	}

	if (!longestAllowedMatch && longestDeniedMatch) {
		return "auto_deny"
	}

	if (longestAllowedMatch && longestDeniedMatch) {
		return longestAllowedMatch.length > longestDeniedMatch.length ? "auto_approve" : "auto_deny"
	}

	return "ask_user"
}
