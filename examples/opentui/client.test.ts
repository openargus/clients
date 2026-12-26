import { afterEach, beforeEach, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer, type Socket } from "node:net"
import { tmpdir } from "node:os"
import { resolve } from "node:path"
import { RGBA, TextAttributes } from "@opentui/core"
import { createTestRenderer } from "@opentui/core/testing"
import { parseSource, runClient } from "./client"
import { parseBehavior, runBehavior } from "./behave"
import { isDatabase, sourceLabel } from "./screen"

test("SQL sources pass intact to the worker and show only the table in the sidebar", () => {
  for (const scheme of ["postgres", "postgresql", "mysql"]) {
    const uri = scheme + "://reader@db:5432/traffic/flows" + (scheme === "mysql" ? "" : "?password=secret")
    expect(parseSource(["-r", uri]).paths).toEqual([uri])
    expect(isDatabase(uri)).toBe(true)
    expect(sourceLabel(uri)).toBe("flows")
  }
  expect(sourceLabel("postgres:///daily/argus.flows")).toBe("argus.flows")
  expect(sourceLabel("postgres://user:private@host")).toBe("SQL")
})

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

test("live reports preserve the prompt and display pause across one server stream", async () => {
  writeFileSync(resolve(home, ".racolor.conf"), 'filter="src pkts gt 1" color="proto:ORANGE"\n')
  const bytes = readFileSync(file)
  const flow = bytes.subarray(bytes.readUInt16BE(2) * 4)
  let peer: Socket | undefined
  let connections = 0
  const server = createServer(socket => {
    connections++
    peer = socket
    socket.on("error", () => {})
    socket.resume()
    socket.write(bytes)
  })
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve))
  const address = server.address()
  if (!address || typeof address === "string") throw new Error("no loopback server")
  const { paths, source } = parseSource(["-S", `127.0.0.1:${address.port}`])
  const ui = await createTestRenderer({ width: 110, height: 20 })
  const session = runClient(ui.renderer, paths, source)
  ui.renderer.start()
  const until = (text: string) => ui.waitForFrame(f => f.includes(text), { maxPasses: 1500 })
  try {
    await until("1 flow read")
    const protocol = () => ui.captureSpans().lines.flatMap(l => l.spans).find(s => s.text.includes("udp"))!
    expect(protocol().fg.toInts()).toEqual(RGBA.fromIndex(244).toInts())
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText("s proto spkts")
    peer!.write(flow)
    expect(await until("2 flows read")).toContain(":s proto spkts")
    expect(protocol().fg.toInts()).toEqual(RGBA.fromIndex(166).toInts())
    ui.mockInput.pressEnter()
    await until("Proto spkts")
    ui.mockInput.pressKey("\\")
    await until("Display paused")
    peer!.end(flow)
    // A second handshake proves acquisition and recovery continued while paused.
    await new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("no reconnect while paused")), 5000)
      server.once("connection", () => { clearTimeout(timeout); resolve() })
    })
    expect(ui.captureCharFrame()).toContain("2 flows read")
    ui.mockInput.pressKey("\\")
    expect(await until("4 flows read")).toMatch(/udp\s+4/)
    ui.mockInput.pressTab()
    expect(await until("[Host pairs]")).toContain("4 flows read")
    expect(connections).toBe(2)
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
    peer?.destroy()
    server.close()
  }
}, 15000)

test("ratop sort and filter commands, help, and native record inspection", async () => {
  const ui = await createTestRenderer({ width: 120, height: 23 })
  const session = runClient(ui.renderer, [file])
  ui.renderer.start()
  const command = async (value: string) => {
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText(value)
    ui.mockInput.pressEnter()
  }
  try {
    await ui.waitForFrame(f => f.includes("30.0.0.2"), {maxPasses: 200})
    await command("P dur spkts")
    await ui.waitForFrame(f => f.includes("sort: dur spkts"))
    await command("v")
    await ui.waitForFrame(f => f.includes("dur spkts (reverse)"))
    await command("f display udp")
    await ui.waitForFrame(f => f.includes("filter: udp"))
    ui.mockInput.pressEnter()
    const details = await ui.waitForFrame(f => f.includes("Record 1 · flows"))
    expect(details).toMatch(/spkts\s+1/)
    ui.mockInput.pressEscape()
    await command("h")
    await ui.waitForFrame(f => f.includes("Rank by native sort keys"))
    ui.mockInput.pressEscape()
    await ui.waitForFrame(f => f.includes("30.0.0.2"))
    await command("m saddr")
    await ui.waitForFrame(f => f.includes("files replayed"))
    await command(`w ${resolve(home, "export.argus")}`)
    await ui.waitForFrame(f => f.includes("Wrote 1 aggregates"))
    expect(readFileSync(resolve(home, "export.argus")).length).toBeGreaterThan(0)
    await command("label team=ops")
    await ui.waitForFrame(f => f.includes("label: team=ops"))
    await command("search absent")
    await ui.waitForFrame(f => f.includes("Text not found: absent"))
    await command("f model tcp")
    await ui.waitForFrame(f => f.includes("No matching rows"))
    ui.mockInput.pressTab()
    await ui.waitForFrame(f => f.includes("[Host pairs]") && f.includes("30.0.0.2"))
    await command("t 2001/02/03")
    await ui.waitForFrame(f => f.includes("Replayed 0 flows") && f.includes("0 cached"))
    await command("t")
    await ui.waitForFrame(f => f.includes("Replayed 1 flows") && f.includes("30.0.0.2"))
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
  }
})

test("stored playback serves both models mid-read and can finish at full speed", async () => {
  const sample = resolve(import.meta.dir, "../../pythonlib/test/argus.2024.01.09.out")
  const { paths, source } = parseSource(["-t", "2024/01/09", "-r", sample])
  const ui = await createTestRenderer({ width: 110, height: 20 })
  const session = runClient(ui.renderer, paths, source)
  ui.renderer.start()
  const until = (f: (frame: string) => boolean) => ui.waitForFrame(f, { maxPasses: 1000 })
  const command = async (cmd: string) => {
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText(cmd)
    ui.mockInput.pressEnter()
  }
  try {
    const first = await until(f => f.includes("time: 2024/01/09"))
    const count = first.match(/\d+ flows read/)![0]
    await command("u 0.1")
    await command("U 1")
    await until(f => f.includes("Playback 1×") && !f.includes(count))
    ui.mockInput.pressTab()
    await until(f => f.includes("[Host pairs]") && f.includes("Playback 1×"))
    await command("U 0")
    await until(f => !f.includes("Playback 1×") && f.includes(count))
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
  }
}, 10000)

test("an inspected live row can expire independently of the other model", async () => {
  const bytes = readFileSync(file)
  let peer: Socket | undefined
  const server = createServer(socket => { peer = socket; socket.on("error", () => {}); socket.resume(); socket.write(bytes) })
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve))
  const address = server.address()
  if (!address || typeof address === "string") throw new Error("no loopback address")
  const ui = await createTestRenderer({width: 110, height: 22})
  const session = runClient(ui.renderer, [], {server: `127.0.0.1:${address.port}`})
  ui.renderer.start()
  const until = (text: string) => ui.waitForFrame(f => f.includes(text), { maxPasses: 1200 })
  const command = async (cmd: string) => { ui.mockInput.pressKey(":"); await ui.mockInput.typeText(cmd); ui.mockInput.pressEnter() }
  try {
    await until("1 flow read")
    await command("u 0.1")
    await command("T 3 2")
    await until("flows: idle 3s, capacity 2")
    peer!.write(bytes.subarray(bytes.readUInt16BE(2) * 4))
    await until("2 flows read")
    ui.mockInput.pressEnter()
    await until("Record 1 · flows")
    await until("Selected record is no longer in this view")
    await until("No matching rows")
    ui.mockInput.pressTab()
    await until("30.0.0.2")
    await command("info")
    expect(await until("Retention: 60s idle")).toContain("host-pairs · generation 1")
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
    peer?.destroy()
    server.close()
  }
}, 15000)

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
    const status = spans.find(span => span.text.includes("1 cached"))!
    expect(status.fg.toInts()).not.toEqual(source.fg.toInts())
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

test("rarc rules override address defaults and paint formatted fields in filter order", async () => {
  writeFileSync(resolve(home, ".rarc"), [
    'RA_COLOR_SUPPORT="yes"', 'RA_COLOR_CONFIG=~/rules.conf',
    'RA_LOCAL=~/site.conf', 'RA_LOCALITY_DISPLAY=site',
    'RA_FIELD_SPECIFIER="rank proto saddr sloc::%s daddr sport dport bytes"',
  ].join("\n"))
  writeFileSync(resolve(home, "site.conf"), "RALABEL_LOCALITY_OVERWRITE=no\n30.0.0.2/32 4\n1.1.1.1/32 5\n")
  writeFileSync(resolve(home, "rules.conf"), [
    'filter="tcp" color="all:RED"',
    'filter="udp" color="proto,sport,dport:WHITE+DIM" cont',
    'filter="src pkts gt 1" color="sloc,daddr:GREEN;dport:CYAN+UNDERLINE" cont',
    'filter="udp" color="sport:WHITE"',
    'filter="udp" color="all:RED"',
  ].join("\n"))
  const ui = await createTestRenderer({ width: 180, height: 24 })
  const session = runClient(ui.renderer, [file, file])
  ui.renderer.start()
  try {
    await ui.waitForFrame(f => f.includes("30.0.0.2"), { maxPasses: 300 })
    const row = ui.captureSpans().lines.find(l => l.spans.some(s => s.text.includes("30.0.0.2")))!
    const check = (text: string, index: number, attributes = TextAttributes.NONE) => {
      const cell = row.spans.find(s => s.text.includes(text))!
      expect(cell.fg.toInts()).toEqual(RGBA.fromIndex(index).toInts())
      expect(cell.attributes).toBe(attributes)
    }
    check("1", 240)
    check("udp", 15, TextAttributes.DIM)
    check("30.0.0.2", 37)
    check("lan", 64)
    check("1.1.1.1", 64)
    check("3503", 15)
    check("39381", 37, TextAttributes.UNDERLINE)
    check("120", 244)
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText("info")
    ui.mockInput.pressEnter()
    await ui.waitForFrame(f => f.includes(`Colors: ${resolve(home, "rules.conf")}`))
    ui.mockInput.pressKey("q")
    await session
  } finally { await ui.dispose() }
})

for (const mode of ["-X", "-M nocolor", "RA_COLOR_SUPPORT=no"]) {
  test(`${mode} bypasses home color rules`, async () => {
    writeFileSync(resolve(home, ".rarc"), mode.startsWith("RA_") ? mode : "RA_COLOR_SUPPORT=yes\n")
    writeFileSync(resolve(home, ".racolor.conf"), 'filter="udp" color="all:RED+REVERSE"\n')
    const { paths, source } = parseSource([...(mode.startsWith("-") ? mode.split(" ") : []), "-r", file])
    const ui = await createTestRenderer({ width: 120, height: 22 })
    const session = runClient(ui.renderer, paths, source)
    ui.renderer.start()
    try {
      await ui.waitForFrame(f => f.includes("30.0.0.2"), { maxPasses: 300 })
      const row = ui.captureSpans().lines.flatMap(l => l.spans).find(s => s.text.includes("30.0.0.2"))!
      expect(row.attributes).toBe(TextAttributes.NONE)
      expect(row.fg.toInts()).not.toEqual(RGBA.fromIndex(160).toInts())
      ui.mockInput.pressKey(":")
      await ui.mockInput.typeText("info")
      ui.mockInput.pressEnter()
      await ui.waitForFrame(f => f.includes("Colors: off"))
      ui.mockInput.pressKey("q")
      await session
    } finally { await ui.dispose() }
  })
}

test("~/.rarc seeds the first Flows page in field order, with widths and later :s edits", async () => {
  writeFileSync(resolve(home, ".rarc"), [
    '# RA_FIELD_SPECIFIER="bytes"',
    'RA_FILTER="tcp"',
    'RA_CORRELATE_EVENTS="yes"',
    '  RA_FIELD_SPECIFIER="dport,proto:8 \\',
    '    saddr" // end of continued list',
    'RA_FIELD_SPECIFIER=spkts // append in file order',
  ].join("\r\n"))
  const ui = await createTestRenderer({ width: 100, height: 14 })
  const session = runClient(ui.renderer, [file])
  ui.renderer.start()
  try {
    const first = await ui.waitForFrame(frame => frame.includes("30.0.0.2"), { maxPasses: 200 })
    expect(first).toMatch(/DPort Proto {4}Source\s+spkts/)
    expect(first).toMatch(/39381 udp {6}30\.0\.0\.2\s+1/)
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText("s +label -dport")
    ui.mockInput.pressEnter()
    await ui.waitForFrame(frame => /Proto {4}Source\s+spkts label/.test(frame))
    ui.mockInput.pressTab()
    await ui.waitForFrame(frame => frame.includes("[Host pairs]") && frame.includes("Destination"))
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText("info")
    ui.mockInput.pressEnter()
    await ui.waitForFrame(frame => frame.includes("Event correlation: on · 0 lsof reports · 0 sockets"))
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
  }
})

for (const comparison of [false, true]) {
  test(`${comparison ? "rabehave" : "ratop"} -X skips startup fields and event policy`, async () => {
    writeFileSync(resolve(home, ".rarc"), 'RA_FIELD_SPECIFIER="proto"\nRA_CORRELATE_EVENTS=yes\n')
    const ui = await createTestRenderer({ width: 140, height: 26 })
    const { paths, source } = parseSource(["-X", "-r", file])
    const session = comparison
      ? runBehavior(ui.renderer, parseBehavior(["-X", "-M", "baseline=" + file, "-r", file]))
      : runClient(ui.renderer, paths, source)
    ui.renderer.start()
    try {
      await ui.waitForFrame(f => f.includes("30.0.0.2"), { maxPasses: 300 })
      ui.mockInput.pressKey(":")
      await ui.mockInput.typeText("info")
      ui.mockInput.pressEnter()
      await ui.waitForFrame(f => f.includes("ignored ~/.rarc") && f.includes("Event correlation: off"))
      ui.mockInput.pressKey("q")
      await session
    } finally { await ui.dispose() }
  })

  test(`${comparison ? "rabehave" : "ratop"} shows the label after removing directional counters`, async () => {
    writeFileSync(resolve(home, ".rarc"),
      'RA_FIELD_SPECIFIER="stime dur flgs proto saddr:20 sport dir daddr:20 dport spkts dpkts sbytes dbytes state"\n' +
      'RA_LOCAL="~/local.conf"\nRA_LOCALITY_DISPLAY=site\n')
    writeFileSync(resolve(home, "local.conf"), "30.0.0.2/32 4\n1.1.1.1/32 1\n")
    const ui = await createTestRenderer({ width: 110, height: 34 })
    const session = comparison
      ? runBehavior(ui.renderer, parseBehavior(["-M", "baseline=" + file, "-r", file]))
      : runClient(ui.renderer, [file])
    ui.renderer.start()
    const until = (text: string) => ui.waitForFrame(f => f.includes(text), { maxPasses: 300 })
    const command = async (cmd: string) => {
      ui.mockInput.pressKey(":")
      await ui.mockInput.typeText(cmd)
      ui.mockInput.pressEnter()
    }
    try {
      await until("30.0.0.2")
      await command("s -spkts -dpkts -sbytes -dbytes +label")
      await ui.waitForFrame(f => /State\s+label/.test(f) && f.includes("—"))
      await command("label team=ops")
      const frame = await until("team=ops")
      expect(frame).toMatch(/30\.0\.0\.2\s+3503.*1\.1\.1\.1\s+39381.*team=ops/)
      expect(frame).not.toContain("dbytes")
      await command("s sloc::%s dloc::%s label")
      await ui.waitForFrame(f => /lan\s+wan\s+team=ops/.test(f))
      await command("label team=" + "x".repeat(110) + "endvalue")
      await until("team=xxxxxxxx")
      ui.mockInput.pressEnter()
      await until("endvalue")
      ui.mockInput.pressKey("q")
      await session
    } finally { await ui.dispose() }
  })
}

test("an invalid RA_FIELD_SPECIFIER keeps the built-in Flows layout", async () => {
  writeFileSync(resolve(home, ".rarc"), 'RA_FIELD_SPECIFIER="proto unknownfield"\n')
  const ui = await createTestRenderer({ width: 100, height: 14 })
  const session = runClient(ui.renderer, [file])
  ui.renderer.start()
  try {
    const frame = await ui.waitForFrame(frame => frame.includes("30.0.0.2"), { maxPasses: 200 })
    expect(frame).toContain("Destination")
    expect(frame).toContain("~/.rarc: Unknown Argus field: unknownfield")
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
  }
})

test(":s edits columns and widths per view, preserving configured field colors and the last valid layout", async () => {
  writeFileSync(resolve(home, ".rarc"), 'RA_COLOR_SUPPORT=yes\nRA_COLOR_CONFIG="~/rules.conf"\n')
  writeFileSync(resolve(home, "rules.conf"), 'filter="udp" color="spkts:GREEN"\n')
  const ui = await createTestRenderer({ width: 100, height: 14 })
  const session = runClient(ui.renderer, [file])
  ui.renderer.start()
  const frameContains = (text: string) => ui.waitForFrame(frame => frame.includes(text), { maxPasses: 200 })
  const headingIs = (title: string) => ui.waitForFrame(frame => frame.split("\n").some(line => line.split("│")[0].trim() === title))
  const command = async (text: string) => {
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText(text)
    ui.mockInput.pressEnter()
  }
  try {
    await frameContains("30.0.0.2")
    await command("s proto spkts dbytes")
    await headingIs("Proto spkts dbytes")
    const cells = ui.captureSpans().lines.find(line => line.spans.some(span => span.text.includes("udp")))!.spans
    expect(cells.find(span => span.text.includes("1"))?.fg.toInts()).toEqual(RGBA.fromIndex(64).toInts())

    await command("s +0saddr:4 -dbytes +label")
    await headingIs("Sou… Proto spkts label")
    expect(ui.captureCharFrame()).toContain("30.… udp")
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

test("the split screen pages by the output pane and keeps the prompt when resized", async () => {
  const sample = resolve(import.meta.dir, "../../pythonlib/test/argus.2024.01.09.out")
  const ui = await createTestRenderer({ width: 100, height: 18 })
  const session = runClient(ui.renderer, [sample])
  ui.renderer.start()
  const viewport = ui.renderer.root.findDescendantById("viewport")!
  const page = (start: number) => ui.waitForFrame(frame =>
    frame.includes(`${start}–${start + viewport.height - 1}/10968 shown`), { maxPasses: 100 })
  try {
    const wide = await page(1)
    const rows = wide.split("\n")
    const divider = rows.find(line => line.includes("│ Status"))!.indexOf("│")
    const left = rows.map(line => line.slice(0, divider)).join("\n")
    const right = rows.map(line => line.slice(divider + 1)).join("\n")
    expect(left).toContain("192.168.1.108")
    expect(left).not.toContain("10968 cached")
    expect(right).toContain("10968 cached")
    expect(right).toContain("argus.2024.01.09.out")
    expect(left.indexOf(":s columns")).toBeGreaterThan(left.indexOf("192.168.1.108"))
    expect(right).not.toContain(":s columns")

    const next = 1 + viewport.height
    ui.mockInput.pressKey("\x1b[6~") // PgDn
    await page(next)
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText("s rank proto pkts")
    ui.resize(56, 12)
    const narrow = await ui.waitForFrame(frame => !frame.includes("│ Status") &&
      frame.includes(`${next}–${next + viewport.height - 1}/10968 shown`) && frame.includes(":s rank proto pkts"))
    expect(narrow).not.toContain("SPort") // Default columns now use the narrower table width.
    ui.mockInput.pressEnter()
    await ui.waitForFrame(frame => /rank\s+Proto\s+Packets/.test(frame))

    ui.resize(120, 20)
    const restored = await ui.waitForFrame(frame => frame.includes("│ Status") &&
      frame.includes(`${next}–${next + viewport.height - 1}/10968 shown`))
    expect(restored).toMatch(/rank\s+Proto\s+Packets/)
    expect(restored).toContain(":s columns")
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
  }
})
