import { expect, test } from "bun:test"
import { resolve } from "node:path"
import { createTestRenderer } from "@opentui/core/testing"
import { runClient } from "./client"

test("display filters and sort belong to each view, including views of the same cache", async () => {
  const ui = await createTestRenderer({ width: 100, height: 14 })
  const file = resolve(import.meta.dir, "../../security-review/regression-tests/fixtures/valid_v5_record.argus")
  const session = runClient(ui.renderer, [file])
  ui.renderer.start()
  const frameContains = (text: string) => ui.waitForFrame(frame => frame.includes(text), { maxPasses: 200 })
  try {
    await frameContains("30.0.0.2")
    ui.mockInput.pressKey("/")
    await ui.mockInput.typeText("tcp")
    ui.mockInput.pressEnter()
    await frameContains("No matching rows")
    ui.mockInput.pressTab()
    await frameContains("30.0.0.2")
    expect(ui.captureCharFrame()).toContain("[Host pairs]")
    ui.mockInput.pressTab()
    await frameContains("sort: bytes")
    expect(ui.captureCharFrame()).toContain("30.0.0.2")
    ui.mockInput.pressTab()
    await frameContains("No matching rows")
    expect(ui.captureCharFrame()).toContain("filter: tcp")
    ui.mockInput.pressKey("/")
    await ui.mockInput.pressKeys(["BACKSPACE", "BACKSPACE", "BACKSPACE", "RETURN"])
    await frameContains("30.0.0.2")
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
  }
})
