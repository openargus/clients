import { spawn } from "node:child_process"
import { basename, join } from "node:path"
import { createInterface } from "node:readline"
import {
  type CliRenderer, createCliRenderer, InputRenderable, InputRenderableEvents, TextRenderable,
  RGBA, StyledText, TextAttributes, type TextChunk,
} from "@opentui/core"

type Sort = "pkts" | "bytes"
type Field = "saddr" | "sport" | "daddr" | "dport" | "proto" | "pkts" | "bytes" | "sid"
type Row = Record<Field, string>
type Reply =
  | { type: "ready"; records: number }
  | { type: "page"; cached: number; matched: number; rows: Row[]; colors?: string[] }
  | { type: "error"; message: string }

interface View {
  name: string
  index: number
  sort: Sort
  filter: string
  offset: number
  matched: number
}

const titles: Record<Field, string> = {
  saddr: "Source", sport: "SPort", daddr: "Destination", dport: "DPort",
  proto: "Proto", pkts: "Packets", bytes: "Bytes", sid: "Sensor",
}

// ratop's 256-color pairs. ArgusColorFlowFields dispatches on the first letter.
const colorIndex: Record<string, number> = { R: 160, G: 64, Y: 136, B: 33, M: 125, C: 37, O: 166, V: 61 }
const attributes: Record<string, number> = {
  S: TextAttributes.INVERSE, U: TextAttributes.UNDERLINE, R: TextAttributes.INVERSE,
  B: TextAttributes.BLINK, D: TextAttributes.DIM, I: TextAttributes.HIDDEN,
}
type Paint = Pick<TextChunk, "fg" | "attributes">

function fieldPaints(directives: string, light: boolean) {
  const paints = new Map<string, Paint>()
  for (const directive of directives.split(";")) {
    const [targets, style] = directive.split(":")
    if (!style) continue
    const [color, attr = ""] = style.trim().split("+")
    const base = light ? 241 : 244
    const white = light ? 235 : 15
    const index = color[0] === "W" ? white : colorIndex[color[0]] ?? base
    const paint = { fg: RGBA.fromIndex(index), attributes: attributes[attr[0]] ?? TextAttributes.NONE }
    if (targets.trim() === "all") {
      paints.clear() // Later whole-row paints replace earlier column paints.
      paints.set("all", paint)
    } else {
      for (const field of targets.split(",")) paints.set(field.trim(), paint)
    }
  }
  return paints
}

function formatTable(rows: Row[], hosts: boolean, width: number, light: boolean, colors?: string[]) {
  const fields: Field[] = ["saddr", "daddr"]
  if (!hosts && width >= 68) fields.splice(1, 0, "sport")
  if (!hosts && width >= 68) fields.push("dport", "proto")
  fields.push("pkts", "bytes")
  if (width >= 115) fields.push("sid")

  const widths = fields.map(field => Math.max(titles[field].length, ...rows.map(row => row[field].length)))
  let excess = widths.reduce((sum, w) => sum + w, fields.length - 1) - width
  while (excess-- > 0) {
    const widest = widths.indexOf(Math.max(...widths))
    if (widths[widest] <= 4) break
    widths[widest]--
  }
  const cells = (row: Row) => fields.map((field, i) => {
    const w = widths[i]
    const value = row[field].length > w ? row[field].slice(0, w - 1) + "…" : row[field]
    return field === "pkts" || field === "bytes" ? value.padStart(w) : value.padEnd(w)
  })
  const heading = cells(titles).join(" ")
  if (!colors?.some(Boolean)) {
    return { heading, body: rows.map(row => cells(row).join(" ")).join("\n") || "No matching rows" }
  }
  const chunks: TextChunk[] = []
  const append = (text: string, paint?: Paint) => chunks.push({ __isChunk: true, text, ...paint })
  rows.forEach((row, i) => {
    const paints = fieldPaints(colors[i], light)
    const wholeRow = paints.get("all")
    if (i) append("\n")
    cells(row).forEach((cell, j) => {
      if (j) append(" ", wholeRow)
      append(cell, paints.get(fields[j]) ?? wholeRow)
    })
    if (wholeRow && width > heading.length) append(" ".repeat(width - heading.length), wholeRow)
  })
  return { heading, body: new StyledText(chunks) }
}

export function runClient(renderer: CliRenderer, paths: string[]): Promise<void> {
  const views: View[] = [
    { name: "Flows", index: 0, sort: "pkts", filter: "", offset: 0, matched: 0 },
    { name: "Host pairs", index: 1, sort: "pkts", filter: "", offset: 0, matched: 0 },
    { name: "Flow volume", index: 0, sort: "bytes", filter: "", offset: 0, matched: 0 },
  ]
  let active = 0
  let records: number | undefined
  let revision = 0
  let pending: number | undefined
  let closed = false

  renderer.root.flexDirection = "column"
  function text(id: string, color: string, fill = false) {
    const item = new TextRenderable(renderer, {
      id, fg: color, wrapMode: "none", ...(fill ? { flexGrow: 1, minHeight: 0 } : { height: 1 }),
    })
    renderer.root.add(item)
    return item
  }
  const tabs = text("views", "#80cfff")
  const status = text("status", "#cccccc")
  const heading = text("fields", "#acd99a")
  const table = text("table", "#eeeeee", true)
  const editor = new InputRenderable(renderer, {
    id: "filter", visible: false, maxLength: 4096, placeholder: "Argus display filter (empty shows all)",
  })
  renderer.root.add(editor)
  const help = text("keys", "#a7acb6")
  help.content = "Tab view   / filter   s sort   ↑↓ scroll   PgUp/PgDn page   q quit"

  const child = spawn(process.env.PYTHON || "python3", [join(import.meta.dir, "worker.py"), ...paths])
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity })
  const pageSize = () => Math.max(1, Math.min(1024, renderer.terminalHeight - 4))
  let diagnostic = ""
  child.stderr.setEncoding("utf8").on("data", chunk => { diagnostic = (diagnostic + chunk).slice(-4096) })

  function request() {
    const view = views[active]
    tabs.content = "Argus   " + views.map((v, i) => i === active ? `[${v.name}]` : v.name).join("   ")
    if (records === undefined) {
      status.content = `Reading ${paths.map(path => basename(path)).join(", ")}…`
      return
    }
    if (pending !== undefined || closed) return
    pending = revision
    child.stdin.write(JSON.stringify({
      index: view.index, filter: view.filter, sort: view.sort, offset: view.offset, limit: pageSize(),
    }) + "\n")
  }

  function refresh() {
    revision++
    request()
  }

  function endEdit() {
    editor.blur()
    editor.visible = false
    help.visible = true
  }
  editor.on(InputRenderableEvents.ENTER, () => {
    const view = views[active]
    view.filter = editor.value.trim()
    view.offset = 0
    endEdit()
    refresh()
  })

  renderer.keyInput.on("keypress", key => {
    if (editor.visible) {
      if (key.name === "escape") {
        key.preventDefault()
        endEdit()
      }
      return
    }
    const view = views[active]
    switch (key.name) {
      case "q":
        renderer.destroy()
        return
      case "tab":
        active = (active + (key.shift ? views.length - 1 : 1)) % views.length
        break
      case "s":
        view.sort = view.sort === "pkts" ? "bytes" : "pkts"
        view.offset = 0
        break
      case "up": case "pageup":
        view.offset = Math.max(0, view.offset - (key.name === "up" ? 1 : pageSize()))
        break
      case "down": case "pagedown": {
        const last = Math.max(0, view.matched - 1)
        view.offset = Math.min(last, view.offset + (key.name === "down" ? 1 : pageSize()))
        break
      }
      default:
        if (key.sequence !== "/") return
        key.preventDefault()
        help.visible = false
        editor.visible = true
        editor.value = view.filter
        editor.focus()
        return
    }
    key.preventDefault()
    refresh()
  })
  renderer.on("resize", refresh)

  return new Promise((resolve, reject) => {
    function fail(error: Error) {
      if (closed) return
      reject(error)
      renderer.destroy()
    }
    renderer.once("destroy", () => {
      closed = true
      lines.close()
      child.stdin.end()
      // An idle worker closes on EOF. Interrupt a read or a page write on quit.
      if (records === undefined || pending !== undefined) child.kill()
      resolve()
    })
    child.on("error", fail)
    child.stdin.on("error", (err: NodeJS.ErrnoException) => { if (err.code !== "EPIPE") fail(err) })
    child.on("close", (code, signal) => fail(new Error(diagnostic.trim() || `Argus reader exited (${signal || code})`)))
    lines.on("line", line => {
      if (closed) return
      let reply: Reply
      try {
        reply = JSON.parse(line)
      } catch {
        fail(new Error("Invalid response from Argus reader"))
        return
      }
      if (reply.type === "ready") {
        records = reply.records
        request()
        return
      }

      const current = pending === revision
      pending = undefined
      if (!current) {
        request()
        return
      }
      const view = views[active]
      if (reply.type === "error") {
        view.matched = 0
        status.content = `${reply.message}: ${view.filter}   (/ to edit)`
        heading.content = ""
        table.content = ""
        return
      }
      view.matched = reply.matched
      const range = reply.rows.length ? `${view.offset + 1}–${view.offset + reply.rows.length}` : "0"
      status.content = `${records} flows read   ${range}/${reply.matched} shown   ${reply.cached} cached   sort: ${view.sort}   filter: ${view.filter || "all"}`
      const formatted = formatTable(reply.rows, view.index === 1, renderer.terminalWidth,
                                    renderer.themeMode === "light", reply.colors)
      heading.content = formatted.heading
      table.content = formatted.body
    })
    request()
  })
}

if (import.meta.main) {
  const paths = process.argv.slice(2)
  if (!paths.length || paths[0] === "--help") {
    console.log("Usage: bun run client.ts FILE [FILE ...]")
    process.exitCode = paths.length ? 0 : 2
  } else {
    const renderer = await createCliRenderer({ exitOnCtrlC: true, useMouse: false })
    try {
      await runClient(renderer, paths)
      await renderer.closed
    } catch (error) {
      renderer.destroy()
      await renderer.closed
      console.error(String(error))
      process.exitCode = 1
    }
  }
}
