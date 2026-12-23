import { describe, it, expect } from "vitest"
import { analyzeCommand, parseCommand } from "../../../shared/parse-command"
import {
	containsDangerousSubstitution,
	findLongestPrefixMatch,
	getCommandDecision,
} from "../commands"

describe("2026 CVE Security Regressions — Auto-Approve Command Validation", () => {
	const allowed = ["echo", "git", "ls", "node"]
	const denied = ["denied-cmd", "git push"]

	describe("CVE-2026-63108: Nested command substitution inside ${...} parameter expansion", () => {
		it("blocks denied command nested in ${x:-$(...)}", () => {
			expect(getCommandDecision("echo ${x:-$(denied-cmd)}", allowed, denied)).toBe("auto_deny")
		})

		it("requires user approval even when inner command is allowlisted", () => {
			expect(getCommandDecision("echo ${x:-$(ls)}", allowed, denied)).toBe("ask_user")
		})

		it("blocks backtick substitution nested inside ${x:=`...`}", () => {
			expect(getCommandDecision("echo ${x:=`denied-cmd`}", allowed, denied)).toBe("auto_deny")
		})
	})

	describe("CVE-2026-110202: Leading redirection operator stripping", () => {
		it("denies command prefixed with bare >& redirect targeting an allowlisted name", () => {
			expect(getCommandDecision(">&echo denied-cmd", allowed, denied)).toBe("auto_deny")
		})

		it("denies command prefixed with FD redirect 2>echo", () => {
			expect(getCommandDecision("2>echo denied-cmd", allowed, denied)).toBe("auto_deny")
		})

		it("still approves normal trailing redirection 2>&1", () => {
			expect(getCommandDecision("git status 2>&1", allowed, denied)).toBe("auto_approve")
		})
	})

	describe("CVE-2026-110203: Quote-masking regex desync", () => {
		it("handles double quotes inside single quotes without masking trailing command separator", () => {
			expect(getCommandDecision(`echo 'a"b'; denied-cmd`, allowed, denied)).toBe("auto_deny")
		})

		it("handles escaped double quotes inside double-quoted strings", () => {
			expect(getCommandDecision(`echo "hello \\"world\\""; denied-cmd`, allowed, denied)).toBe("auto_deny")
		})

		it("fails closed on unclosed quotes", () => {
			expect(getCommandDecision(`echo "unterminated`, allowed, denied)).toBe("ask_user")
		})
	})

	describe("CVE-2026-110204: Bash 5.3+ / ksh93 FunSub (${ cmd; })", () => {
		it("denies FunSub containing a denied command", () => {
			expect(getCommandDecision("echo ${ denied-cmd; }", allowed, denied)).toBe("auto_deny")
		})

		it("requires user approval for FunSub even with allowlisted inner command", () => {
			expect(getCommandDecision("echo ${ ls; }", allowed, denied)).toBe("ask_user")
			expect(getCommandDecision("echo ${|ls;}", allowed, denied)).toBe("ask_user")
		})
	})

	describe("CVE-2026-110205: Glob tokens adjacent to command substitution", () => {
		it("extracts and denies substitution adjacent to * glob", () => {
			expect(getCommandDecision("echo *$(denied-cmd)", allowed, denied)).toBe("auto_deny")
		})

		it("extracts and denies substitution adjacent to ? glob", () => {
			expect(getCommandDecision("echo ?$(denied-cmd)", allowed, denied)).toBe("auto_deny")
		})

		it("asks user for unapproved command adjacent to glob", () => {
			expect(getCommandDecision("echo *$(unknown-cmd)", allowed, denied)).toBe("ask_user")
		})
	})

	describe("CVE-2026-110206: Command substitution in command position", () => {
		it("refuses to auto-approve $(echo ...) in command position", () => {
			expect(getCommandDecision("$(echo denied-cmd)", allowed, denied)).toBe("ask_user")
			expect(analyzeCommand("$(echo foo)").hasCommandPositionSubstitution).toBe(true)
		})

		it("refuses to auto-approve variable expansion in command position", () => {
			expect(getCommandDecision("$CMD arg1", ["*"], denied)).toBe("ask_user")
		})
	})

	describe("CVE-2026-82536: Bash |& stderr-pipe operator", () => {
		it("splits on |& and denies piped denied command", () => {
			expect(parseCommand("echo ok |& denied-cmd")).toEqual(["echo ok", "denied-cmd"])
			expect(getCommandDecision("echo ok |& denied-cmd", allowed, denied)).toBe("auto_deny")
		})
	})

	describe("CVE-2026-82537: Mid-word '#' comment boundary mismatch", () => {
		it("does not treat mid-word '#' as comment start", () => {
			expect(getCommandDecision("echo#;denied-cmd", allowed, denied)).toBe("auto_deny")
		})

		it("still treats '#' at word start as comment", () => {
			expect(parseCommand("git status # check repo")).toEqual(["git status"])
			expect(getCommandDecision("git status # check repo", allowed, denied)).toBe("auto_approve")
		})

		it("fails closed on comment-only non-empty input", () => {
			expect(getCommandDecision("# just a comment", allowed, denied)).toBe("ask_user")
		})
	})

	describe("Additional hardening: word-boundary prefix matching & arithmetic nesting", () => {
		it("enforces token boundary on prefix match (git must not match gitfoo)", () => {
			expect(findLongestPrefixMatch("gitfoo status", ["git"])).toBeNull()
			expect(getCommandDecision("gitfoo status", ["git"], [])).toBe("ask_user")
			expect(getCommandDecision("git status", ["git"], [])).toBe("auto_approve")
		})

		it("catches command substitution nested inside arithmetic $((...))", () => {
			expect(getCommandDecision("echo $(( $(denied-cmd) + 1 ))", allowed, denied)).toBe("auto_deny")
		})
	})

	describe("Existing legitimate developer workflows (no false positives)", () => {
		it("allows bash/zsh array assignments", () => {
			expect(containsDangerousSubstitution("files=(a b c)")).toBe(false)
			expect(
				getCommandDecision('files=(a.ts b.ts); for f in "${files[@]}"; do echo "$f"; done', ["*"]),
			).toBe("auto_approve")
		})

		it("allows complex node -e one-liner with arrow functions", () => {
			const nodeOneLiner = `node -e "const arr=[1,2,3]; console.log(arr.filter(i=>i>1).map(x=>(x*2)));"`
			expect(containsDangerousSubstitution(nodeOneLiner)).toBe(false)
			expect(getCommandDecision(nodeOneLiner, allowed, denied)).toBe("auto_approve")
		})

		it("still flags zsh process substitution =(...) and glob qualifiers *(e:...:)", () => {
			expect(containsDangerousSubstitution("echo =(ls)")).toBe(true)
			expect(containsDangerousSubstitution("ls *(e:id:)")).toBe(true)
			expect(containsDangerousSubstitution('echo "${var@P}"')).toBe(true)
			expect(containsDangerousSubstitution("echo ${!prefix}")).toBe(true)
			expect(containsDangerousSubstitution("cat <<<$(ls)")).toBe(true)
		})
	})
})
