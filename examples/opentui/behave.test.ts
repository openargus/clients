import { expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer, type Socket } from "node:net"
import { tmpdir } from "node:os"
import { resolve } from "node:path"
import { RGBA } from "@opentui/core"
import { createTestRenderer } from "@opentui/core/testing"
import { parseBehavior, runBehavior } from "./behave"

const file = resolve(import.meta.dir, "../../security-review/regression-tests/fixtures/valid_v5_record.argus")

test("a baseline can be browsed before observing anything", async () => {
  const ui = await createTestRenderer({ width: 150, height: 24 })
  const session = runBehavior(ui.renderer, parseBehavior(["-X", "-M", "baseline=" + file]))
  ui.renderer.start()
  try {
    const frame = await ui.waitForFrame(f => f.includes("30.0.0.2"), { maxPasses: 300 })
    expect(frame).toContain("[Baseline]")
    expect(frame).toContain("1 missing")
    const row = ui.captureSpans().lines.flatMap(l => l.spans).find(s => s.text.includes("30.0.0.2"))
    expect(row!.fg.toInts()).toEqual(RGBA.fromIndex(136).toInts())
    ui.mockInput.pressTab()
    await ui.waitForFrame(f => f.includes("[Missing]") && f.includes("30.0.0.2"))
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText("new")
    ui.mockInput.pressEnter()
    await ui.waitForFrame(f => f.includes("[New]") && f.includes("No matching rows"))
    ui.mockInput.pressKey("q")
    await session
  } finally { await ui.dispose() }
})

test("All ranks four states, reverses and returns to the separate Missing view", async () => {
  const dir = mkdtempSync(resolve(tmpdir(), "rabehave-state-"))
  const day = readFileSync(resolve(import.meta.dir, "../../pythonlib/test/argus.2024.01.09.out"))
  let pos = 0
  const [mar, a, b, c, d] = Array.from({ length: 5 }, () => {
    const start = pos
    pos += day.readUInt16BE(pos + 2) * 4
    return day.subarray(start, pos)
  })
  const base = resolve(dir, "base"), flows = resolve(dir, "observations"), metrics = resolve(dir, "metrics")
  writeFileSync(base, Buffer.concat([mar, a, b, c]))
  writeFileSync(flows, Buffer.concat([mar, a, b, d]))
  writeFileSync(metrics, "Service: cifs tcp port 445 metrics = pkts n = 10 mean = 20208520 stddev = 500000\n")
  const ui = await createTestRenderer({ width: 150, height: 26 })
  const session = runBehavior(ui.renderer, parseBehavior(["-X", "-M", "baseline=" + base, "-r", flows, "--metrics", metrics]))
  ui.renderer.start()
  const command = async (value: string) => {
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText(value)
    ui.mockInput.pressEnter()
  }
  const until = (pattern: RegExp) => ui.waitForFrame(f => pattern.test(f), { maxPasses: 400 })
  try {
    await until(/1 normal/)
    await command("all")
    await until(/sort: state pkts/)
    await command("s state score sport")
    const rows = /normal\s+0\s+58707.*new\s+1\s+57311.*anomalous\s+16\s+57429.*missing\s+—\s+58387/s
    expect(await until(rows)).toContain("[All]")
    await command("P score")
    await until(/anomalous\s+16\s+57429.*new\s+1\s+57311.*normal\s+0\s+58707/s)
    await command("P state")
    await until(rows)
    await command("v")
    await until(/missing\s+—\s+58387.*anomalous\s+16\s+57429.*new\s+1\s+57311.*normal\s+0\s+58707/s)
    await command("missing")
    await until(/\[Missing\].*58387/s)
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
    rmSync(dir, { recursive: true, force: true })
  }
}, 15000)

test("a live key updates a frozen baseline through silence and disconnect", async () => {
  const capture = readFileSync(file)
  const size = capture.readUInt16BE(2) * 4
  let peer: Socket | undefined
  const server = createServer(socket => {
    peer = socket
    socket.on("error", () => {})
    socket.resume()
    socket.write(capture.subarray(0, size))
  })
  await new Promise<void>(done => server.listen(0, "127.0.0.1", done))
  const address = server.address()
  if (!address || typeof address === "string") throw new Error("no loopback address")
  const ui = await createTestRenderer({ width: 150, height: 24 })
  const session = runBehavior(ui.renderer, parseBehavior(["-X", "-M", "baseline=" + file, "-m", "sid", "saddr", "daddr",
    "--compare", "pkts", "-S", "127.0.0.1:" + address.port]))
  ui.renderer.start()
  const until = (text: string) => ui.waitForFrame(f => f.includes(text), { maxPasses: 1500 })
  try {
    const opening = await until("1 missing")
    expect(opening).toContain("[All]")
    expect(opening).toContain("sort: state pkts")
    if (!peer) await new Promise<void>(done => server.once("connection", () => done()))
    peer!.write(capture.subarray(size))
    expect(await until("1 normal")).toContain("0 missing")
    const original = peer
    const command = async (cmd: string) => {
      ui.mockInput.pressKey(":")
      await ui.mockInput.typeText(cmd)
      ui.mockInput.pressEnter()
    }
    await command("u 0.1")
    await command("m saddr")
    await ui.waitForFrame(f => f.includes("-m saddr") && f.includes("1 missing"), { maxPasses: 400 })
    expect(peer).toBe(original)
    peer!.write(capture.subarray(size))
    await until("1 normal")
    await command("T 1 50")
    await until("1 expired")
    expect(ui.captureCharFrame()).toContain("1 missing")
    await command("T 0 50")
    await until("idle 0s")
    peer!.write(capture.subarray(size))
    await until("1 normal")
    peer!.end(capture.subarray(size))
    const frame = await until("Disconnected")
    expect(frame).toContain("1 anomalous")
    expect(frame).toMatch(/anomalous\s+pkts\s+30\.0\.0\.2\s+1\s+2/)
    ui.mockInput.pressEnter()
    await until("baseline 1   observed 2")
    ui.mockInput.pressKey("q")
    await session
  } finally {
    await ui.dispose()
    peer?.destroy()
    server.close()
  }
}, 15000)

test("ratop commands control each comparison view while the reference stays fixed", async () => {
  const ui = await createTestRenderer({ width: 160, height: 31 })
  const session = runBehavior(ui.renderer, parseBehavior(["-X", "-M", "baseline=" + file, "-r", file]))
  ui.renderer.start()
  const command = async (value: string) => {
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText(value)
    ui.mockInput.pressEnter()
  }
  const until = (text: string) => ui.waitForFrame(f => f.includes(text), { maxPasses: 180 })
  try {
    await until("1 normal")
    await command("s state saddr:12,spkts dpkts base_bytes bytes")
    const edited = await until("spkts")
    expect(edited).toMatch(/State\s+Source\s+spkts\s+dpkts\s+BaseBytes\s+Bytes/)
    expect(edited).toMatch(/normal\s+30\.0\.0\.2\s+1\s+0\s+60\s+60/)
    await command("F +0rank -dpkts")
    expect(await until("rank")).not.toContain("dpkts")
    await command("s +nonsense")
    expect(await until("Unknown Argus field")).toContain("BaseBytes")
    await command("P bytes pkts")
    await until("sort: bytes pkts")
    await command("v")
    await until("(reverse)")
    await command("normal")
    expect(await until("[Normal]")).not.toContain("spkts")
    await command("baseline")
    expect(await until("[Baseline]")).toContain("spkts")
    await command("search absent")
    await until("Text not found: absent")
    await command("f display tcp")
    expect(await until("No matching rows")).toContain("1 normal")
    await command("f display")
    await until("30.0.0.2")
    await command("label team=ops")
    await until("label: team=ops")
    await command("s +label")
    await ui.waitForFrame(f => /60\s+60\s+team=ops/.test(f), { maxPasses: 80 })
    await command("f model tcp")
    await until("1 missing")
    await command("f model")
    await until("1 normal")
    await command("t 2001/02/03")
    expect(await until("1 missing")).toContain("1 baseline keys")
    await command("t")
    await until("1 normal")
    await command("m saddr")
    await until("-m saddr")
    await command("info")
    expect(await until("Key: saddr")).toContain("Baseline file")
    ui.mockInput.pressEscape()
    await until("30.0.0.2")
    await command("h")
    await until("rereads original baselines")
    ui.mockInput.pressKey("q")
    await session
  } finally { await ui.dispose() }
}, 15000)

test("playback resets observations and keeps all baseline keys", async () => {
  const day = resolve(import.meta.dir, "../../pythonlib/test/argus.2024.01.09.out")
  const ui = await createTestRenderer({ width: 130, height: 24 })
  const session = runBehavior(ui.renderer, parseBehavior(["-X", "-M", "baseline=" + day, "-r", day,
    "-m", "sid", "saddr", "daddr"]))
  ui.renderer.start()
  const command = async (value: string) => {
    ui.mockInput.pressKey(":")
    await ui.mockInput.typeText(value)
    ui.mockInput.pressEnter()
  }
  try {
    await ui.waitForFrame(f => f.includes("986 normal"), { maxPasses: 600 })
    await command("u 0.1")
    await command("U 1")
    const mid = await ui.waitForFrame(f => f.includes("Playback 1×") && !f.includes("986 normal"), { maxPasses: 800 })
    expect(mid).toContain("986 baseline keys")
    await command("U 0")
    await ui.waitForFrame(f => !f.includes("Playback 1×") && f.includes("986 normal"), { maxPasses: 1000 })
    ui.mockInput.pressKey("q")
    await session
  } finally { await ui.dispose() }
}, 15000)
