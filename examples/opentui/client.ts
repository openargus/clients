import { spawn } from "node:child_process"
import { join } from "node:path"
import { createInterface } from "node:readline"
import {
  type CliRenderer, createCliRenderer, InputRenderableEvents,
  RGBA, StyledText, TextAttributes, type TextChunk,
} from "@opentui/core"
import { createScreen } from "./screen"

type Sort = "pkts" | "bytes"
interface Column { name: string; width?: number }
type Row = Record<string, string>
type Reply =
  | { type: "ready"; records: number; fields: string[]; startup_fields?: string[]; startup_warning?: string }
  | { type: "page"; cached: number; matched: number; rows: Row[]; colors?: string[] }
  | { type: "error"; message: string }

interface View {
  name: string
  index: number
  sort: Sort
  filter: string
  offset: number
  matched: number
  columns?: Column[]
}

const titles: Record<string, string> = {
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

function viewColumns(view: View, width: number): Column[] {
  if (view.columns) return view.columns
  const fields = ["saddr", "daddr"]
  if (view.index !== 1 && width >= 68) {
    fields.splice(1, 0, "sport")
    fields.push("dport", "proto")
  }
  fields.push("pkts", "bytes")
  if (width >= 115) fields.push("sid")
  return fields.map(name => ({ name }))
}

function editColumns(tokens: string[], current: Column[], available: Set<string>): Column[] {
  const columns = /^[+-]/.test(tokens[0]) ? [...current] : []
  for (const token of tokens) {
    const match = /^([+-]?)(\d*)([a-z][a-z0-9]*)(?::(\d+))?$/.exec(token)
    if (!match) throw new Error(`Invalid column: ${token}`)
    const [, op, position, name, size] = match
    if (!available.has(name)) throw new Error(`Unknown Argus field: ${name}`)
    if (position && (op !== "+" || Number(position) > columns.length)) throw new Error(`Invalid position: ${token}`)
    if (size && (op === "-" || Number(size) < 1 || Number(size) > 4096)) throw new Error(`Invalid width: ${token}`)
    if (op === "-") {
      const i = columns.findIndex(column => column.name === name)
      if (i >= 0) columns.splice(i, 1)
    } else {
      columns.splice(position ? Number(position) : columns.length, 0, { name, width: size ? Number(size) : undefined })
    }
  }
  if (!columns.length) throw new Error("Keep at least one column")
  if (columns.length > 256) throw new Error("At most 256 columns (:s)") // ratop's ARGUS_MAX_S_OPTIONS
  return columns
}

const graphemes = new Intl.Segmenter(undefined, { granularity: "grapheme" })

function formatCell(text: string, width: number, rightAligned: boolean) {
  let used = Bun.stringWidth(text)
  if (used > width) {
    used = 1 // reserve a cell for the ellipsis
    let end = 0
    for (const { segment } of graphemes.segment(text)) {
      const cells = Bun.stringWidth(segment)
      if (used + cells > width) break
      used += cells
      end += segment.length
    }
    text = text.slice(0, end) + "…"
  }
  const pad = " ".repeat(width - used)
  return rightAligned ? pad + text : text + pad
}

function formatTable(page: Row[], columns: Column[], width: number, light: boolean, colors?: string[]) {
  const rows = page.map(row => columns.map(({ name }) => row[name].replace(/[\x00-\x1f\x7f-\x9f]/g, " ")))
  const headers = columns.map(({ name }) => titles[name] ?? name)
  const widths = columns.map(({ width: fixed }, i) => fixed ?? Math.max(headers[i].length, ...rows.map(row => Bun.stringWidth(row[i]))))
  // Honor explicit widths first. Share the remaining space among auto-sized columns.
  let room = width - (columns.length - 1) - columns.reduce((sum, col) => sum + (col.width ?? 0), 0)
  const auto = columns.map((_, i) => i).filter(i => !columns[i].width).sort((a, b) => widths[a] - widths[b])
  auto.forEach((col, i) => {
    widths[col] = Math.min(widths[col], Math.max(4, Math.floor(room / (auto.length - i))))
    room -= widths[col]
  })
  // Don't build padding for columns beyond the terminal's right edge.
  let remaining = width
  const visible: number[] = []
  for (const w of widths) {
    if (remaining <= 0) break
    visible.push(Math.min(w, remaining))
    remaining -= w + 1
  }
  const cells = (row: string[]) => visible.map((w, i) => formatCell(row[i], w, /(?:pkts|bytes)$/.test(columns[i].name)))
  const heading = cells(headers).join(" ")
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
      append(cell, paints.get(columns[j].name) ?? wholeRow)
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
  let available = new Set<string>()
  let startupFields: string[] | undefined
  let editing: "filter" | "command" | undefined
  let records: number | undefined
  let revision = 0
  let pending: { revision: number; columns: Column[] } | undefined
  let closed = false

  const { viewport, table, heading, editor, help, showViews, showStatus } = createScreen(renderer, paths)
  const idlePrompt = "Command  ›  :s columns   / filter"
  const keys = "Tab view   q quit   s sort   ↑↓ scroll   PgUp/PgDn page"
  editor.placeholder = idlePrompt
  help.content = keys

  const child = spawn(process.env.PYTHON || "python3", [join(import.meta.dir, "worker.py"), ...paths])
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity })
  const pageSize = () => Math.max(1, Math.min(1024, viewport.height))
  let diagnostic = ""
  child.stderr.setEncoding("utf8").on("data", chunk => { diagnostic = (diagnostic + chunk).slice(-4096) })

  function request() {
    const view = views[active]
    showViews(views, active)
    if (records === undefined) {
      showStatus(view, ["Reading input…"])
      return
    }
    if (pending !== undefined || closed || !viewport.width || !viewport.height) return
    if (startupFields?.length) {
      const flows = views[0]
      try {
        flows.columns ??= editColumns(startupFields, viewColumns(flows, viewport.width), available)
      } catch (error) {
        help.content = `~/.rarc: ${(error as Error).message}`
      }
      startupFields = undefined
    }
    pending = { revision, columns: viewColumns(view, viewport.width) }
    child.stdin.write(JSON.stringify({
      index: view.index, filter: view.filter, sort: view.sort, offset: view.offset, limit: pageSize(),
      fields: pending.columns.map(col => col.name),
    }) + "\n")
  }

  function refresh() {
    revision++
    request()
  }

  function endEdit() {
    editor.blur()
    editing = undefined
    editor.value = ""
    editor.placeholder = idlePrompt
    help.content = keys
  }
  editor.on(InputRenderableEvents.ENTER, () => {
    const view = views[active]
    if (editing === "command") {
      const [command, ...args] = editor.value.trim().replace(/^:/, "").trim().split(/\s+/)
      if (!command) return endEdit()
      try {
        if (command !== "s" && command !== "F") throw new Error(`Unknown command: ${command} (use :s for columns)`)
        const current = viewColumns(view, viewport.width)
        if (!args.length) {
          editor.value = ":s " + current.map(c => c.width ? `${c.name}:${c.width}` : c.name).join(" ") + " "
          return
        }
        if (!available.size) throw new Error("Reading input; try :s again when the table is ready")
        view.columns = editColumns(args, current, available)
      } catch (error) {
        endEdit()
        help.content = (error as Error).message
        return
      }
    } else {
      view.filter = editor.value.trim()
      view.offset = 0
    }
    endEdit()
    refresh()
  })

  renderer.keyInput.on("keypress", key => {
    if (editing) {
      if (key.name === "escape") {
        key.preventDefault()
        endEdit()
      }
      return
    }
    help.content = keys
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
        if (key.sequence !== "/" && key.sequence !== ":" && key.name !== ":") return
        key.preventDefault()
        editing = key.sequence === "/" ? "filter" : "command"
        help.content = `${editing === "filter" ? "Filter" : "Command"}   Enter apply   Esc cancel`
        editor.placeholder = editing === "filter" ? "Argus display filter (empty shows all)" : ":s field ..."
        editor.value = editing === "filter" ? view.filter : ":"
        editor.focus()
        return
    }
    key.preventDefault()
    refresh()
  })
  // Request pages after layout, when the output pane has its new dimensions.
  viewport.onSizeChange = refresh
  renderer.on("theme_mode", refresh)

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
        available = new Set(reply.fields)
        startupFields = reply.startup_fields
        if (reply.startup_warning) help.content = reply.startup_warning
        request()
        return
      }

      const sent = pending
      pending = undefined
      if (!sent || sent.revision !== revision) {
        request()
        return
      }
      const view = views[active]
      const readCount = `${records} ${records === 1 ? "flow" : "flows"} read`
      if (reply.type === "error") {
        view.matched = 0
        showStatus(view, ["Filter error", readCount])
        heading.content = ""
        table.content = `${reply.message}   (/ to edit)`
        return
      }
      view.matched = reply.matched
      const range = reply.rows.length ? `${view.offset + 1}–${view.offset + reply.rows.length}` : "0"
      showStatus(view, [`${range}/${reply.matched} shown`, readCount, `${reply.cached} cached`])
      const formatted = formatTable(reply.rows, sent.columns, viewport.width,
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
