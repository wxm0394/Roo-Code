import fsSync from "fs"
import os from "os"
import path from "path"
import { describe, it, expect, beforeEach, afterEach } from "vitest"
import { RooProtectedController } from "../RooProtectedController"

describe("P1 Security Hardening — RooProtectedController", () => {
	let tmpDir: string

	beforeEach(() => {
		tmpDir = fsSync.mkdtempSync(path.join(os.tmpdir(), "roo-protect-sec-"))
		fsSync.mkdirSync(path.join(tmpDir, ".vscode"), { recursive: true })
		fsSync.writeFileSync(path.join(tmpDir, ".vscode", "settings.json"), "{}")
		fsSync.mkdirSync(path.join(tmpDir, ".git", "hooks"), { recursive: true })
		fsSync.writeFileSync(path.join(tmpDir, ".git", "config"), "[core]\n")
	})

	afterEach(() => {
		fsSync.rmSync(tmpDir, { recursive: true, force: true })
	})

	it("protects newly added sensitive paths (.git/**, .husky/**, .env*, .mcp.json)", () => {
		const controller = new RooProtectedController(tmpDir)
		expect(controller.isWriteProtected(".git/hooks/pre-commit")).toBe(true)
		expect(controller.isWriteProtected(".git/config")).toBe(true)
		expect(controller.isWriteProtected(".husky/pre-push")).toBe(true)
		expect(controller.isWriteProtected(".env")).toBe(true)
		expect(controller.isWriteProtected(".env.production")).toBe(true)
		expect(controller.isWriteProtected(".mcp.json")).toBe(true)
		expect(controller.isWriteProtected("src/index.ts")).toBe(false)
	})

	it("blocks symlink pointing to .vscode/settings.json", () => {
		const linkPath = path.join(tmpDir, "innocent.json")
		fsSync.symlinkSync(path.join(tmpDir, ".vscode", "settings.json"), linkPath)

		const controller = new RooProtectedController(tmpDir)
		expect(controller.isWriteProtected("innocent.json")).toBe(true)
	})

	it("blocks non-existent file created through symlinked directory pointing to .git/hooks", () => {
		const linkDir = path.join(tmpDir, "scripts-link")
		fsSync.symlinkSync(path.join(tmpDir, ".git", "hooks"), linkDir)

		const controller = new RooProtectedController(tmpDir)
		expect(controller.isWriteProtected("scripts-link/post-checkout")).toBe(true)
	})
})
