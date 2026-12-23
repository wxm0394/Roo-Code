/**
 * Hardened POSIX / Bash / Zsh command lexer and security analyzer for Roo Code.
 *
 * Replaces fragile regex pre-processing + shell-quote with a single-pass,
 * quote-aware state-machine tokenizer designed to eliminate parser differentials
 * (CWE-436) between approval checks and the executing shell:
 *
 * - CVE-2026-63108: Nested command substitution inside ${...} parameter expansion
 * - CVE-2026-110202: Leading redirection stripping / target-as-command spoofing
 * - CVE-2026-110203: Quote-masking regex desync (escaped \" and single-quoted ")
 * - CVE-2026-110204: Bash 5.3+ / ksh93 FunSub (${ cmd; } / ${| cmd; })
 * - CVE-2026-110205: Glob tokens (* / ?) discarding adjacent command substitutions
 * - CVE-2026-110206: Command substitution or variable expansion in command position
 * - CVE-2026-82536: Omitted bash stderr-pipe operator (|&)
 * - CVE-2026-82537: Mid-word '#' comment boundary mismatch
 */

export type ShellToken = string | { op: string } | { command: string }

export interface CommandAnalysis {
	/** Normalized executable sub-commands extracted from the input (including nested substitutions). */
	subCommands: string[]
	/** True when quotes, braces, or substitutions are unclosed or malformed (fail-closed). */
	hasUnparseableSyntax: boolean
	/** True when a command's executable name itself is produced by substitution or variable expansion. */
	hasCommandPositionSubstitution: boolean
	/** True when command substitution is nested inside ${...}, $((...)), $[...], or here-strings. */
	hasNestedSubstitution: boolean
	/** True when Bash 5.3+ / ksh93 FunSub (${ cmd; } or ${| cmd; }) is detected. */
	hasFunSub: boolean
	/** True when process substitution (<(...), >(...), or zsh =(...)) is detected. */
	hasProcessSubstitution: boolean
	/** True when dangerous parameter expansions, zsh glob qualifiers, or unsafe redirections are detected. */
	hasDangerousConstructs: boolean
	/** Human-readable reasons for any security flags (useful for logging/auditing). */
	reasons: string[]
}

type TokenKind = "word" | "operator" | "redirect"

interface LexToken {
	kind: TokenKind
	value: string
	/** True if this word contains any $(...) or `...` expansion outside single quotes. */
	hasCommandSub: boolean
	/** True if this word contains any unquoted/double-quoted $var or ${...} expansion. */
	hasVarExpansion: boolean
	/** True if the word is a pure shell variable assignment (e.g. FOO=bar or arr=(a b)). */
	isAssignment: boolean
}

const CHAIN_OPERATORS = new Set(["&&", "||", ";", ";;", ";&", ";;&", "|", "|&", "&", "\n"])

const SHELL_KEYWORDS = new Set([
	"if",
	"then",
	"elif",
	"else",
	"fi",
	"for",
	"in",
	"do",
	"done",
	"while",
	"until",
	"case",
	"esac",
	"time",
	"!",
	"{",
	"}",
])

/**
 * Check whether a word is a shell variable or array assignment (e.g. `FOO=bar`, `files=(a b)`).
 */
function isShellAssignmentWord(word: string): boolean {
	return /^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=/.test(word)
}

/**
 * Inspect the inner body of a `${...}` parameter expansion for dangerous patterns:
 * - Bash 5.3+ / ksh93 FunSub: `${ cmd; }`, `${|cmd;}`, `${\ncmd;}`
 * - Indirect reference: `${!var}`
 * - Transformation operators: `${var@P}`, `${var@Q}`, `${var@E}`, `${var@A}`, `${var@a}`
 * - Escape sequences in default/assignment values: `\140`, `\x60`, `\u0060`
 * - Nested `$(...)` or `` `...` `` command substitutions (CVE-2026-63108)
 */
function inspectParameterExpansion(
	inner: string,
	extractedSubCommands: string[],
	flags: Omit<CommandAnalysis, "subCommands">,
): void {
	if (!inner.length) {
		return
	}

	// CVE-2026-110204: Bash 5.3+ / ksh93 FunSub: ${ <cmd>; } or ${|<cmd>;}
	if (/^[\s|]/.test(inner)) {
		flags.hasFunSub = true
		flags.hasDangerousConstructs = true
		flags.reasons.push("funsub_command_substitution")
		const innerCmd = inner.replace(/^[\s|]+/, "").trim()
		if (innerCmd) {
			const nested = analyzeCommand(innerCmd)
			extractedSubCommands.push(...nested.subCommands)
		}
		return
	}

	// Indirect expansion: ${!var}
	if (inner.startsWith("!")) {
		flags.hasDangerousConstructs = true
		flags.reasons.push("indirect_parameter_expansion")
	}

	// Parameter transformation operators: ${var@P}, @Q, @E, @A, @a
	if (/@[PQEAa](?:[^A-Za-z0-9_]|$)/.test(inner)) {
		flags.hasDangerousConstructs = true
		flags.reasons.push("dangerous_parameter_transformation")
	}

	// Assignment / default expansions with octal/hex/unicode escape sequences
	if (
		/[=+\-?].*\\[0-7]{3}/.test(inner) ||
		/[=+\-?].*\\x[0-9a-fA-F]{2}/.test(inner) ||
		/[=+\-?].*\\u[0-9a-fA-F]{4}/.test(inner)
	) {
		flags.hasDangerousConstructs = true
		flags.reasons.push("parameter_expansion_with_escapes")
	}

	// CVE-2026-63108: Scan inside ${...} for nested $(...) or `...`
	const nestedSubs = extractNestedSubstitutionsFromFragment(inner, flags)
	if (nestedSubs.length > 0) {
		flags.hasNestedSubstitution = true
		flags.hasDangerousConstructs = true
		flags.reasons.push("nested_substitution_in_parameter_expansion")
		for (const sub of nestedSubs) {
			const analyzed = analyzeCommand(sub)
			extractedSubCommands.push(...analyzed.subCommands)
			mergeFlags(flags, analyzed)
		}
	}
}

/**
 * Scan an arbitrary shell fragment (inside ${...}, $((...)), $[...]) for nested
 * $(...) or `...` substitutions while respecting single quotes and backslash escapes.
 */
function extractNestedSubstitutionsFromFragment(
	fragment: string,
	flags: Omit<CommandAnalysis, "subCommands">,
): string[] {
	const results: string[] = []
	let i = 0
	let inSingle = false
	let inDouble = false

	while (i < fragment.length) {
		const ch = fragment[i]

		if (inSingle) {
			if (ch === "'") {
				inSingle = false
			}
			i++
			continue
		}

		if (ch === "\\") {
			i += 2
			continue
		}

		if (ch === "'" && !inDouble) {
			inSingle = true
			i++
			continue
		}

		if (ch === '"') {
			inDouble = !inDouble
			i++
			continue
		}

		if (ch === "$" && fragment[i + 1] === "(") {
			if (fragment[i + 2] === "(") {
				const end = findMatchingDoubleParen(fragment, i + 3)
				if (end === -1) {
					flags.hasUnparseableSyntax = true
					flags.reasons.push("unclosed_arithmetic_expansion")
					break
				}
				const arithInner = fragment.slice(i + 3, end)
				results.push(...extractNestedSubstitutionsFromFragment(arithInner, flags))
				i = end + 2
				continue
			}
			const end = findMatchingParen(fragment, i + 2)
			if (end === -1) {
				flags.hasUnparseableSyntax = true
				flags.reasons.push("unclosed_command_substitution")
				break
			}
			results.push(fragment.slice(i + 2, end).trim())
			i = end + 1
			continue
		}

		if (ch === "`") {
			const end = findMatchingBacktick(fragment, i + 1)
			if (end === -1) {
				flags.hasUnparseableSyntax = true
				flags.reasons.push("unclosed_backtick")
				break
			}
			results.push(fragment.slice(i + 1, end).trim())
			i = end + 1
			continue
		}

		if (ch === "$" && fragment[i + 1] === "{") {
			const end = findMatchingBrace(fragment, i + 2)
			if (end === -1) {
				flags.hasUnparseableSyntax = true
				flags.reasons.push("unclosed_parameter_expansion")
				break
			}
			const inner = fragment.slice(i + 2, end)
			const subResults: string[] = []
			inspectParameterExpansion(inner, subResults, flags)
			results.push(...subResults)
			i = end + 1
			continue
		}

		i++
	}

	return results.filter(Boolean)
}

function findMatchingParen(src: string, start: number): number {
	let depth = 1
	let i = start
	let inSingle = false
	let inDouble = false

	while (i < src.length) {
		const ch = src[i]
		if (inSingle) {
			if (ch === "'") inSingle = false
			i++
			continue
		}
		if (ch === "\\") {
			i += 2
			continue
		}
		if (ch === "'" && !inDouble) {
			inSingle = true
			i++
			continue
		}
		if (ch === '"') {
			inDouble = !inDouble
			i++
			continue
		}
		if (!inDouble) {
			if (ch === "(") depth++
			else if (ch === ")") {
				depth--
				if (depth === 0) return i
			}
		} else if (ch === "$" && src[i + 1] === "(") {
			const nestedEnd = findMatchingParen(src, i + 2)
			if (nestedEnd === -1) return -1
			i = nestedEnd + 1
			continue
		}
		i++
	}
	return -1
}

function findMatchingDoubleParen(src: string, start: number): number {
	let depth = 1
	let i = start
	while (i < src.length - 1) {
		if (src[i] === "\\") {
			i += 2
			continue
		}
		if (src[i] === "(" && src[i + 1] === "(") {
			depth++
			i += 2
			continue
		}
		if (src[i] === ")" && src[i + 1] === ")") {
			depth--
			if (depth === 0) return i
			i += 2
			continue
		}
		i++
	}
	return -1
}

function findMatchingBrace(src: string, start: number): number {
	let depth = 1
	let i = start
	let inSingle = false
	let inDouble = false

	while (i < src.length) {
		const ch = src[i]
		if (inSingle) {
			if (ch === "'") inSingle = false
			i++
			continue
		}
		if (ch === "\\") {
			i += 2
			continue
		}
		if (ch === "'" && !inDouble) {
			inSingle = true
			i++
			continue
		}
		if (ch === '"') {
			inDouble = !inDouble
			i++
			continue
		}
		if (ch === "{") {
			depth++
		} else if (ch === "}") {
			depth--
			if (depth === 0) return i
		}
		i++
	}
	return -1
}

function findMatchingBacktick(src: string, start: number): number {
	let i = start
	while (i < src.length) {
		if (src[i] === "\\") {
			i += 2
			continue
		}
		if (src[i] === "`") {
			return i
		}
		i++
	}
	return -1
}

function mergeFlags(
	target: Omit<CommandAnalysis, "subCommands">,
	source: Pick<
		CommandAnalysis,
		| "hasUnparseableSyntax"
		| "hasCommandPositionSubstitution"
		| "hasNestedSubstitution"
		| "hasFunSub"
		| "hasProcessSubstitution"
		| "hasDangerousConstructs"
		| "reasons"
	>,
): void {
	target.hasUnparseableSyntax ||= source.hasUnparseableSyntax
	target.hasCommandPositionSubstitution ||= source.hasCommandPositionSubstitution
	target.hasNestedSubstitution ||= source.hasNestedSubstitution
	target.hasFunSub ||= source.hasFunSub
	target.hasProcessSubstitution ||= source.hasProcessSubstitution
	target.hasDangerousConstructs ||= source.hasDangerousConstructs
	for (const r of source.reasons) {
		if (!target.reasons.includes(r)) {
			target.reasons.push(r)
		}
	}
}

/**
 * Full security-oriented command analyzer.
 * Parses shell commands with POSIX/Bash/Zsh quoting rules, extracts all sub-commands
 * (including those inside substitutions), and flags every unsafe or ambiguous construct.
 */
export function analyzeCommand(command: string): CommandAnalysis {
	const flags: Omit<CommandAnalysis, "subCommands"> = {
		hasUnparseableSyntax: false,
		hasCommandPositionSubstitution: false,
		hasNestedSubstitution: false,
		hasFunSub: false,
		hasProcessSubstitution: false,
		hasDangerousConstructs: false,
		reasons: [],
	}

	if (!command || !command.trim()) {
		return { subCommands: [], ...flags }
	}

	// Normalize CRLF / CR to LF so newlines are handled uniformly as command separators
	const src = command.replace(/\r\n|\r/g, "\n")

	const tokens: LexToken[] = []
	const extractedSubs: string[] = []

	let i = 0
	const len = src.length

	while (i < len) {
		const ch = src[i]

		// Horizontal whitespace
		if (ch === " " || ch === "\t") {
			i++
			continue
		}

		// Newline is a command separator
		if (ch === "\n") {
			tokens.push({
				kind: "operator",
				value: "\n",
				hasCommandSub: false,
				hasVarExpansion: false,
				isAssignment: false,
			})
			i++
			continue
		}

		// CVE-2026-82537: '#' starts a comment ONLY at word start (here we are between tokens)
		if (ch === "#") {
			while (i < len && src[i] !== "\n") {
				i++
			}
			continue
		}

		// Process substitution: <(...) or >(...)
		if ((ch === "<" || ch === ">") && src[i + 1] === "(") {
			const end = findMatchingParen(src, i + 2)
			if (end === -1) {
				flags.hasUnparseableSyntax = true
				flags.reasons.push("unclosed_process_substitution")
				break
			}
			const inner = src.slice(i + 2, end).trim()
			flags.hasProcessSubstitution = true
			flags.reasons.push("process_substitution")
			if (inner) {
				extractedSubs.push(inner)
			}
			tokens.push({
				kind: "word",
				value: src.slice(i, end + 1),
				hasCommandSub: true,
				hasVarExpansion: false,
				isAssignment: false,
			})
			i = end + 1
			continue
		}

		// Zsh process substitution at token start: =(...)
		// Array assignments like `files=(a b)` start with an identifier, not `=`, so they are unaffected.
		if (ch === "=" && src[i + 1] === "(") {
			const end = findMatchingParen(src, i + 2)
			if (end === -1) {
				flags.hasUnparseableSyntax = true
				flags.reasons.push("unclosed_zsh_process_substitution")
				break
			}
			const inner = src.slice(i + 2, end).trim()
			flags.hasProcessSubstitution = true
			flags.hasDangerousConstructs = true
			flags.reasons.push("zsh_process_substitution")
			if (inner) {
				extractedSubs.push(inner)
			}
			tokens.push({
				kind: "word",
				value: src.slice(i, end + 1),
				hasCommandSub: true,
				hasVarExpansion: false,
				isAssignment: false,
			})
			i = end + 1
			continue
		}

		// Multi-character chain & pipe operators (including Bash `|&` for CVE-2026-82536)
		const three = src.slice(i, i + 3)
		const two = src.slice(i, i + 2)

		if (three === ";;&") {
			tokens.push({ kind: "operator", value: three, hasCommandSub: false, hasVarExpansion: false, isAssignment: false })
			i += 3
			continue
		}

		if (three === "<<<") {
			tokens.push({ kind: "redirect", value: "<<<", hasCommandSub: false, hasVarExpansion: false, isAssignment: false })
			i += 3
			continue
		}

		if (three === "<<-") {
			tokens.push({ kind: "redirect", value: "<<-", hasCommandSub: false, hasVarExpansion: false, isAssignment: false })
			i += 3
			continue
		}

		if (two === "&&" || two === "||" || two === "|&" || two === ";;" || two === ";&") {
			tokens.push({ kind: "operator", value: two, hasCommandSub: false, hasVarExpansion: false, isAssignment: false })
			i += 2
			continue
		}

		// Redirection operators: >&, &>, &>>, >>, <<, <&, <>
		if (two === ">&" || two === "&>" || two === ">>" || two === "<<" || two === "<&" || two === "<>" || two === ">|") {
			const op = src.slice(i, i + 3) === "&>>" ? "&>>" : two
			tokens.push({ kind: "redirect", value: op, hasCommandSub: false, hasVarExpansion: false, isAssignment: false })
			i += op.length
			continue
		}

		// Single-char chain/grouping operators
		if (ch === ";" || ch === "|" || ch === "&") {
			tokens.push({ kind: "operator", value: ch, hasCommandSub: false, hasVarExpansion: false, isAssignment: false })
			i++
			continue
		}

		if (ch === "(" || ch === ")") {
			tokens.push({ kind: "operator", value: ch, hasCommandSub: false, hasVarExpansion: false, isAssignment: false })
			i++
			continue
		}

		// Single-char redirections: > or <
		if (ch === ">" || ch === "<") {
			tokens.push({ kind: "redirect", value: ch, hasCommandSub: false, hasVarExpansion: false, isAssignment: false })
			i++
			continue
		}

		// FD-prefixed redirections: e.g. `2>&1`, `2>file`, `1>>log`, `0<in`
		const fdRedirMatch = src.slice(i).match(/^(\d+)(>&\d+|>&|>>|<<-|<<<|<<|<&|<>|>\||>|<)/)
		if (fdRedirMatch) {
			const full = fdRedirMatch[0]
			tokens.push({ kind: "redirect", value: full, hasCommandSub: false, hasVarExpansion: false, isAssignment: false })
			i += full.length
			continue
		}

		// Otherwise, scan a shell word (respecting single quotes, double quotes, ANSI-C quotes, escapes, substitutions)
		let word = ""
		let hasCommandSub = false
		let hasVarExpansion = false
		let inSingle = false
		let inDouble = false

		while (i < len) {
			const c = src[i]

			if (inSingle) {
				word += c
				if (c === "'") {
					inSingle = false
				}
				i++
				continue
			}

			if (inDouble) {
				if (c === "\\") {
					if (i + 1 < len) {
						word += c + src[i + 1]
						i += 2
					} else {
						flags.hasUnparseableSyntax = true
						flags.reasons.push("trailing_backslash")
						word += c
						i++
					}
					continue
				}
				if (c === '"') {
					inDouble = false
					word += c
					i++
					continue
				}
				// Expansions inside double quotes
				if (c === "$" && src[i + 1] === "(") {
					if (src[i + 2] === "(") {
						const end = findMatchingDoubleParen(src, i + 3)
						if (end === -1) {
							flags.hasUnparseableSyntax = true
							flags.reasons.push("unclosed_arithmetic_expansion")
							i = len
							break
						}
						const arithInner = src.slice(i + 3, end)
						const nested = extractNestedSubstitutionsFromFragment(arithInner, flags)
						if (nested.length > 0) {
							hasCommandSub = true
							flags.hasNestedSubstitution = true
							flags.hasDangerousConstructs = true
							flags.reasons.push("nested_substitution_in_arithmetic")
							extractedSubs.push(...nested)
						}
						word += src.slice(i, end + 2)
						i = end + 2
						continue
					}
					const end = findMatchingParen(src, i + 2)
					if (end === -1) {
						flags.hasUnparseableSyntax = true
						flags.reasons.push("unclosed_command_substitution")
						i = len
						break
					}
					const inner = src.slice(i + 2, end).trim()
					hasCommandSub = true
					if (inner) {
						extractedSubs.push(inner)
					}
					word += src.slice(i, end + 1)
					i = end + 1
					continue
				}
				if (c === "`") {
					const end = findMatchingBacktick(src, i + 1)
					if (end === -1) {
						flags.hasUnparseableSyntax = true
						flags.reasons.push("unclosed_backtick")
						i = len
						break
					}
					const inner = src.slice(i + 1, end).trim()
					hasCommandSub = true
					if (inner) {
						extractedSubs.push(inner)
					}
					word += src.slice(i, end + 1)
					i = end + 1
					continue
				}
				if (c === "$" && src[i + 1] === "{") {
					const end = findMatchingBrace(src, i + 2)
					if (end === -1) {
						flags.hasUnparseableSyntax = true
						flags.reasons.push("unclosed_parameter_expansion")
						i = len
						break
					}
					const inner = src.slice(i + 2, end)
					hasVarExpansion = true
					inspectParameterExpansion(inner, extractedSubs, flags)
					word += src.slice(i, end + 1)
					i = end + 1
					continue
				}
				if (c === "$" && i + 1 < len && /[A-Za-z_0-9?!#@*$]/.test(src[i + 1])) {
					hasVarExpansion = true
				}
				word += c
				i++
				continue
			}

			// Outside quotes: stop on whitespace or shell metacharacters
			if (c === " " || c === "\t" || c === "\n" || c === ";" || c === "|" || c === "&" || c === "<" || c === ">") {
				break
			}

			// Unquoted parentheses: keep array assignment `var=(a b c)` together as one word,
			// otherwise break on subshell grouping `(` / `)`.
			if (c === "(") {
				if (isShellAssignmentWord(word)) {
					const end = findMatchingParen(src, i + 1)
					if (end === -1) {
						flags.hasUnparseableSyntax = true
						flags.reasons.push("unclosed_array_assignment")
						i = len
						break
					}
					const arrayBody = src.slice(i + 1, end)
					const nested = extractNestedSubstitutionsFromFragment(arrayBody, flags)
					if (nested.length > 0) {
						hasCommandSub = true
						extractedSubs.push(...nested)
					}
					word += src.slice(i, end + 1)
					i = end + 1
					continue
				}
				// Zsh glob qualifier with code execution: e.g. *(e:cmd:), ?(e:cmd:)
				if (/[*?+@!]$/.test(word)) {
					const end = findMatchingParen(src, i + 1)
					if (end !== -1) {
						const qualBody = src.slice(i + 1, end)
						if (/^e:/.test(qualBody) || /[^\\]:e:/.test(qualBody) || /^\+/.test(qualBody)) {
							flags.hasDangerousConstructs = true
							flags.reasons.push("zsh_glob_qualifier")
						}
						word += src.slice(i, end + 1)
						i = end + 1
						continue
					}
				}
				break
			}
			if (c === ")") {
				break
			}

			// Backslash escape outside quotes
			if (c === "\\") {
				if (i + 1 < len) {
					word += c + src[i + 1]
					i += 2
				} else {
					flags.hasUnparseableSyntax = true
					flags.reasons.push("trailing_backslash")
					word += c
					i++
				}
				continue
			}

			// ANSI-C quoting $'...'
			if (c === "$" && src[i + 1] === "'") {
				word += "$'"
				i += 2
				let closed = false
				while (i < len) {
					if (src[i] === "\\" && i + 1 < len) {
						word += src[i] + src[i + 1]
						i += 2
						continue
					}
					word += src[i]
					if (src[i] === "'") {
						closed = true
						i++
						break
					}
					i++
				}
				if (!closed) {
					flags.hasUnparseableSyntax = true
					flags.reasons.push("unclosed_ansi_c_quote")
				}
				continue
			}

			if (c === "'") {
				inSingle = true
				word += c
				i++
				continue
			}

			if (c === '"') {
				inDouble = true
				word += c
				i++
				continue
			}

			// Unquoted command substitution $(...) or arithmetic $((...))
			if (c === "$" && src[i + 1] === "(") {
				if (src[i + 2] === "(") {
					const end = findMatchingDoubleParen(src, i + 3)
					if (end === -1) {
						flags.hasUnparseableSyntax = true
						flags.reasons.push("unclosed_arithmetic_expansion")
						i = len
						break
					}
					const arithInner = src.slice(i + 3, end)
					const nested = extractNestedSubstitutionsFromFragment(arithInner, flags)
					if (nested.length > 0) {
						hasCommandSub = true
						flags.hasNestedSubstitution = true
						flags.hasDangerousConstructs = true
						flags.reasons.push("nested_substitution_in_arithmetic")
						extractedSubs.push(...nested)
					}
					word += src.slice(i, end + 2)
					i = end + 2
					continue
				}
				const end = findMatchingParen(src, i + 2)
				if (end === -1) {
					flags.hasUnparseableSyntax = true
					flags.reasons.push("unclosed_command_substitution")
					i = len
					break
				}
				const inner = src.slice(i + 2, end).trim()
				hasCommandSub = true
				if (inner) {
					extractedSubs.push(inner)
				}
				word += src.slice(i, end + 1)
				i = end + 1
				continue
			}

			// Legacy arithmetic $[...]
			if (c === "$" && src[i + 1] === "[") {
				const closeIdx = src.indexOf("]", i + 2)
				if (closeIdx === -1) {
					flags.hasUnparseableSyntax = true
					flags.reasons.push("unclosed_bracket_arithmetic")
					i = len
					break
				}
				const inner = src.slice(i + 2, closeIdx)
				const nested = extractNestedSubstitutionsFromFragment(inner, flags)
				if (nested.length > 0) {
					hasCommandSub = true
					flags.hasNestedSubstitution = true
					flags.hasDangerousConstructs = true
					flags.reasons.push("nested_substitution_in_arithmetic")
					extractedSubs.push(...nested)
				}
				word += src.slice(i, closeIdx + 1)
				i = closeIdx + 1
				continue
			}

			// Unquoted backtick substitution `...`
			if (c === "`") {
				const end = findMatchingBacktick(src, i + 1)
				if (end === -1) {
					flags.hasUnparseableSyntax = true
					flags.reasons.push("unclosed_backtick")
					i = len
					break
				}
				const inner = src.slice(i + 1, end).trim()
				hasCommandSub = true
				if (inner) {
					extractedSubs.push(inner)
				}
				word += src.slice(i, end + 1)
				i = end + 1
				continue
			}

			// Unquoted parameter expansion ${...}
			if (c === "$" && src[i + 1] === "{") {
				const end = findMatchingBrace(src, i + 2)
				if (end === -1) {
					flags.hasUnparseableSyntax = true
					flags.reasons.push("unclosed_parameter_expansion")
					i = len
					break
				}
				const inner = src.slice(i + 2, end)
				hasVarExpansion = true
				inspectParameterExpansion(inner, extractedSubs, flags)
				word += src.slice(i, end + 1)
				i = end + 1
				continue
			}

			if (c === "$" && i + 1 < len && /[A-Za-z_0-9?!#@*$]/.test(src[i + 1])) {
				hasVarExpansion = true
			}

			word += c
			i++
		}

		if (inSingle || inDouble) {
			flags.hasUnparseableSyntax = true
			flags.reasons.push(inSingle ? "unclosed_single_quote" : "unclosed_double_quote")
		}

		if (word.length > 0) {
			tokens.push({
				kind: "word",
				value: word,
				hasCommandSub,
				hasVarExpansion,
				isAssignment: isShellAssignmentWord(word),
			})
		}
	}

	// Build structured sub-commands from tokens, properly separating redirections
	// and detecting command-position substitutions (CVE-2026-110202 & CVE-2026-110206).
	const subCommands: string[] = []
	let currentWords: LexToken[] = []

	const flushCurrent = () => {
		if (currentWords.length === 0) return

		// Skip leading env assignments (e.g. `NODE_ENV=test npm test`) and shell keywords (`do`, `then`)
		let idx = 0
		while (idx < currentWords.length && currentWords[idx].isAssignment) {
			idx++
		}

		// Pure assignment command (e.g. `files=(a.ts b.ts)`)
		if (idx >= currentWords.length) {
			subCommands.push(currentWords.map((t) => t.value).join(" "))
			currentWords = []
			return
		}

		const firstExec = currentWords[idx]

		// CVE-2026-110206: Command substitution or variable expansion in executable position
		// e.g. `$(echo denied-cmd)` or `$CMD arg`
		if (firstExec.hasCommandSub || firstExec.hasVarExpansion) {
			flags.hasCommandPositionSubstitution = true
			flags.hasDangerousConstructs = true
			flags.reasons.push("command_position_substitution")
		}

		subCommands.push(currentWords.slice(idx).map((t) => t.value).join(" "))
		currentWords = []
	}

	for (let t = 0; t < tokens.length; t++) {
		const tok = tokens[t]

		if (tok.kind === "operator") {
			if (CHAIN_OPERATORS.has(tok.value) || tok.value === "(" || tok.value === ")") {
				flushCurrent()
			}
			continue
		}

		if (tok.kind === "redirect") {
			// CVE-2026-110202: Consume the redirection operator AND its target word (if separate),
			// so a redirection target like `>&echo denied` is NEVER mistaken for the command name.
			const selfContainedFdDup = /^\d*>&\d+$/.test(tok.value) || /^\d*<&\d+$/.test(tok.value)
			if (!selfContainedFdDup && t + 1 < tokens.length && tokens[t + 1].kind === "word") {
				const targetTok = tokens[t + 1]
				// Here-string with command substitution: <<<$(...) or <<<`...`
				if (tok.value === "<<<" && targetTok.hasCommandSub) {
					flags.hasNestedSubstitution = true
					flags.hasDangerousConstructs = true
					flags.reasons.push("herestring_command_substitution")
				}
				t++ // Skip the redirection target filename/word
			}
			continue
		}

		// Shell control-flow keywords at command boundary (e.g. `for f in ...; do echo "$f"; done`)
		if (currentWords.length === 0 && SHELL_KEYWORDS.has(tok.value)) {
			if (tok.value === "do" || tok.value === "then" || tok.value === "else" || tok.value === "!" || tok.value === "time") {
				// Next token starts the actual command
				continue
			}
			if (tok.value === "done" || tok.value === "fi" || tok.value === "esac" || tok.value === "{" || tok.value === "}") {
				continue
			}
		}

		currentWords.push(tok)
	}
	flushCurrent()

	// Recursively analyze every extracted command substitution / process substitution
	for (const sub of extractedSubs) {
		const nested = analyzeCommand(sub)
		subCommands.push(...nested.subCommands)
		mergeFlags(flags, nested)
	}

	return {
		subCommands,
		...flags,
	}
}

/**
 * Split a command string into individual executable sub-commands.
 * Preserves the public signature expected by existing callers.
 */
export function parseCommand(command: string): string[] {
	return analyzeCommand(command).subCommands
}
