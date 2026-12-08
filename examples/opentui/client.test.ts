import { afterEach, beforeEach, expect, test } from "bun:test"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { resolve } from "node:path"
import { RGBA, TextAttributes } from "@opentui/core"
import { createTestRenderer } from "@opentui/core/testing"
import { runClient } from "./client"

const file = resolve(import.meta.dir, "../../security-review/regression-tests/fixtures/valid_v5_record.argus")
const originalHome = process.env.HOME
const originalConfig = process.env.RA_COLOR_CONFIG
let home: string
beforeEach(() => {
  home = mkdtempSync(resolve(tmpdir(), "argus-opentui-"))
  process.env.HOME = home
  delete process.env.RA_COLOR_CONFIG
})
afterEach(() => {
  if (originalHome === undefined) delete process.env.HOME
  else process.env.HOME = originalHome
  if (originalConfig === undefined) delete process.env.RA_COLOR_CONFIG
  else process.env.RA_COLOR_CONFIG = originalConfig
  rmSync(home, { recursive: true })
})

test("display filters and sort belong to each view, including views of the same cache", async () => {
  const ui = await createTestRenderer({ width: 100, height: 14 })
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

test("home racolor rules paint the full row and override individual fields", async () => {
  writeFileSync(resolve(home, ".racolor.conf"), [
    'filter="udp" color="saddr:RED+BLINK" cont',
    'filter="udp" color="all:BLUE+DIM" cont',
    'filter="udp" color="proto,dport:CYAN+UNDERLINE"',
    'filter="udp" color="all:RED"',
  ].join("\n"))
  const ui = await createTestRenderer({ width: 100, height: 14 })
  const session = runClient(ui.renderer, [file])
  ui.renderer.start()
  try {
    await ui.waitForFrame(frame => frame.includes("30.0.0.2"), { maxPasses: 200 })
    const spans = ui.captureSpans().lines.flatMap(line => line.spans)
    const source = spans.find(span => span.text.includes("30.0.0.2"))!
    expect(source.fg.toInts()).toEqual(RGBA.fromIndex(33).toInts())
    expect(source.attributes).toBe(TextAttributes.DIM)
    for (const value of ["udp", "39381"]) {
      const cell = spans.find(span => span.text.includes(value))!
      expect(cell.fg.toInts()).toEqual(RGBA.fromIndex(37).toInts())
      expect(cell.attributes).toBe(TextAttributes.UNDERLINE)
    }
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
  }
})

test(":s edits columns and widths per view, preserving field colors and the last valid layout", async () => {
  writeFileSync(resolve(home, ".racolor.conf"), 'filter="udp" color="spkts:GREEN"\n')
  const ui = await createTestRenderer({ width: 100, height: 14 })
  const session = runClient(ui.renderer, [file])
  ui.renderer.start()
  const frameContains = (text: string) => ui.waitForFrame(frame => frame.includes(text), { maxPasses: 200 })
  const headingIs = (title: string) => ui.waitForFrame(frame => frame.split("\n")[2]?.trimEnd() === title)
  const command = async (text: string) => {
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText(text)
    ui.mockInput.pressEnter()
  }
  try {
    await frameContains("30.0.0.2")
    await command("s proto spkts dbytes")
    await headingIs("Proto spkts dbytes")
    const cells = ui.captureSpans().lines[3].spans
    expect(cells.find(span => span.text.includes("1"))?.fg.toInts()).toEqual(RGBA.fromIndex(64).toInts())

    await command("s +0saddr:4 -dbytes +label")
    await headingIs("Sou… Proto spkts label")
    expect(ui.captureCharFrame().split("\n")[3]).toContain("30.… udp")
    await command("s -proto +notafield")
    await frameContains("Unknown Argus field: notafield")
    await headingIs("Sou… Proto spkts label")

    await command("s")
    await frameContains(":s saddr:4 proto spkts label")
    await ui.mockInput.typeText("+sid")
    ui.mockInput.pressEscape()
    await frameContains(":s columns")
    await headingIs("Sou… Proto spkts label")
    ui.mockInput.pressTab()
    await frameContains("[Host pairs]")
    await frameContains("Destination")
    ui.mockInput.pressTab()
    await frameContains("[Flow volume]")
    await frameContains("SPort")
    ui.mockInput.pressTab()
    await headingIs("Sou… Proto spkts label")
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
  }
})
