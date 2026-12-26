import { spawn } from "node:child_process"
import { join } from "node:path"
import { createInterface } from "node:readline"
import {
  type CliRenderer, createCliRenderer, InputRenderableEvents,
  RGBA, StyledText, TextAttributes, type TextChunk,
} from "@opentui/core"
import { createScreen, isDatabase } from "./screen"

interface Column { name: string; width?: number }
type Row = Record<string, string>
interface ComparisonOptions { baseline: string[]; key: string; metrics: string; compare: string }
interface SourceOptions { server?: string; inputFilter?: string; timeRange?: string; comparison?: ComparisonOptions; ignoreRarc?: boolean; noColor?: boolean }
const comparisonStates = ["missing", "new", "anomalous", "normal"]
const comparisonViews = ["all", "baseline", ...comparisonStates]
interface ModelConfig { key: string; filter: string; label: string; generation: number; from_record: number; changed_at: number; idle_seconds?: number; capacity?: number }
interface SourceInfo { type: string; name: string; replayable: boolean; capture_sha256?: string }
interface TimeWindow { expression: string; start_us: number; end_us: number }
type Control =
  | { op: "model"; model: string; key?: string; label?: string; filter?: string }
  | { op: "export"; model: string; view?: string; path: string; filter: string; sort: string; reverse?: boolean }
  | { op: "time"; range: string }
  | { op: "play"; rate: number }
  | { op: "retention"; model: string; idle_seconds: number; capacity?: number }
interface LiveStats { records?: number; state?: string; detail?: string; connections?: number; expired?: number; evicted?: number; replay_state?: string; rate?: number; event_time_us?: number }
type Reply =
  | { type: "ready"; records: number; fields: string[]; sort_fields: string[]; model_config: Record<string, ModelConfig>; time_window: TimeWindow | null; source_info: SourceInfo[]; baseline_info?: SourceInfo[]; correlate_events: boolean; flow_options: [string, string][]; color_support?: boolean; color_config?: string | null; startup_fields?: string[]; startup_warning?: string }
  | { type: "result"; baseline_info?: SourceInfo[]; op: string; model?: string; config?: ModelConfig; model_config?: Record<string, ModelConfig>; records?: number; message: string; time_window?: TimeWindow | null }
  | ({ type: "page"; cached: number; matched: number; rows: Row[]; offset: number; config: ModelConfig; lsof_reports: number; socket_entries: number; top_key?: string; top_time?: { start_us: number; end_us: number }; found?: boolean; colors?: string[]; details?: string[][]; counts?: Record<string, number>; baseline?: number; inputs?: number; profiled?: number } & LiveStats)
  | ({ type: "error"; message: string } & LiveStats)

interface View {
  name: string
  model: string
  sort: string
  reverse?: boolean
  inspecting?: boolean
  detailOffset?: number
  topKey?: string
  anchor?: string
  search?: string
  find?: { search: string; backwards: boolean }
  filter: string
  offset: number
  matched: number
  columns?: Column[]
}

const titles: Record<string, string> = {
  state: "State", score: "Score", reason: "Difference", base_pkts: "BasePkts", base_bytes: "BaseBytes",
  saddr: "Source", sport: "SPort", daddr: "Destination", dport: "DPort",
  proto: "Proto", pkts: "Packets", bytes: "Bytes", sid: "Sensor",
  "sloc::%s": "sloc", "dloc::%s": "dloc",
}

// ratop's 256-color pairs. ArgusColorFlowFields dispatches on the first letter.
const accents = { R: 160, G: 64, Y: 136, B: 33, M: 125, C: 37, O: 166, V: 61 }
const darkPalette = { ...accents, W: 15, BASE0: 244, BASE00: 241, BASE01: 240 }
const lightPalette = { ...accents, W: 235, BASE0: 241, BASE00: 244, BASE01: 245 }
const attributes: Record<string, number> = {
  S: TextAttributes.INVERSE, U: TextAttributes.UNDERLINE, R: TextAttributes.INVERSE,
  B: TextAttributes.BLINK, D: TextAttributes.DIM, I: TextAttributes.HIDDEN,
}
type Paint = Pick<TextChunk, "fg" | "attributes">

function fieldPaints(directives: string, palette: Record<string, number>) {
  const paints = new Map<string, Paint>()
  for (const directive of directives.split(";")) {
    const [targets, style] = directive.split(":")
    if (!style) continue
    const [color, attr = ""] = style.trim().split("+")
    // BASE00 is the native IPv6 multicast shade.
    const index = color === "BASE00" ? palette.BASE00 : palette[color[0]] ?? palette.BASE0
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

function viewColumns(view: View, width: number, key?: string): Column[] {
  if (view.columns) return view.columns
  if (key) {
    const mask = new Set(key.split(/[ ,]+/))
    const identity = ["smac", "saddr", "sport", "dmac", "daddr", "dport", "proto", "inf"].filter(name => mask.has(name))
    const first = view.sort.startsWith("bytes") ? "bytes" : "pkts"
    const totals = (name: string) => view.name === "New" ? [name] : ["base_" + name, name]
    return [{ name: "state", width: 9 },
      ...(["All", "Baseline", "Anomalous"].includes(view.name) ? [{ name: "reason" }] : []),
      ...[...identity, ...totals(first), ...(width >= 100 ? totals(first === "pkts" ? "bytes" : "pkts") : []),
        ...["sid", "srcid"].filter(name => mask.has(name))].map(name => ({ name }))]
  }
  const fields = ["saddr", "daddr"]
  if (view.model !== "host-pairs" && width >= 68) {
    fields.splice(1, 0, "sport")
    fields.push("dport", "proto")
  }
  fields.push("pkts", "bytes")
  if (width >= 115) fields.push("sid")
  return fields.map(name => ({ name }))
}

function editColumns(tokens: string[], current: Column[], available: Set<string>): Column[] {
  const columns = /^[+-]/.test(tokens[0]) ? [...current] : []
  for (const token of tokens.flatMap(t => t.split(",")).filter(Boolean)) {
    const match = /^([+-]?)(\d*)([sd]loc::%s|[a-z][a-z0-9_]*)(?::(\d+))?$/.exec(token)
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

function detailLines(field: string, value: string, width: number) {
  const prefix = field ? field.padEnd(12) + " " : ""
  const lines = []
  let line = "", used = 0
  const indent = " ".repeat(prefix.length < width / 2 ? prefix.length : 0)
  for (const { segment } of graphemes.segment(prefix + value.replace(/[\x00-\x1f\x7f-\x9f]/g, " "))) {
    const cells = Bun.stringWidth(segment)
    if (used && used + cells > width) {
      lines.push(line)
      line = indent
      used = indent.length
    }
    line += segment
    used += cells
  }
  return [...lines, line]
}

// Base the sidebar decision on the requested layout, independent of which
// labels happen to be visible on the current page.
function preferredTableWidth(columns: Column[]) {
  if (!columns.some(c => c.name === "label")) return 0
  const preferred: Record<string, number> = { label: 52, stime: 15, ltime: 15, dur: 8, saddr: 15, daddr: 15 }
  return columns.reduce((sum, c) => sum + 1 + (c.width ?? preferred[c.name] ?? 6), -1)
}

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
  const rows = page.map(row => columns.map(({ name }) =>
    row[name].replace(/[\x00-\x1f\x7f-\x9f]/g, " ") || (name === "label" ? "—" : "")))
  const headers = columns.map(({ name }) => titles[name] ?? name)
  const widths = columns.map(({ width: fixed }, i) => fixed ?? Math.max(headers[i].length, ...rows.map(row => Bun.stringWidth(row[i]))))
  // Give labels space even when they follow wide fixed address fields.
  const label = columns.findIndex(c => c.name === "label")
  const others = columns.map((_, i) => i).filter(i => i !== label).sort((a, b) => widths[a] - widths[b])
  const auto = others.filter(i => !columns[i].width)
  const fixed = others.filter(i => columns[i].width)
  let room = width - (columns.length - 1) - fixed.reduce((n, i) => n + widths[i], 0)
  if (label >= 0) {
    // Relax explicit widths only when the minimum cells would otherwise be lost.
    const minimum = auto.reduce((n, i) => n + Math.min(widths[i], 4), 0)
    let shortage = Math.min(widths[label], 14) + minimum - room
    for (const [index, i] of fixed.entries()) {
      if (shortage <= 0) break
      const take = Math.min(Math.max(0, widths[i] - 4), Math.ceil(shortage / (fixed.length - index)))
      widths[i] -= take
      room += take
      shortage -= take
    }
    const reserve = columns[label].width ? minimum : auto.reduce((n, i) => n + Math.min(widths[i], 6), 0)
    widths[label] = Math.min(widths[label], Math.max(5, room - reserve))
    room -= widths[label]
  }
  // Share the remaining space among auto-sized columns.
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
  if (!colors || !rows.length) {
    return { heading, body: rows.map(row => cells(row).join(" ")).join("\n") || "No matching rows" }
  }
  // Use ratop's neutral shades even on pages with no filter matches. This
  // keeps WHITE distinct from unpainted text when paging and sorting.
  const palette = light ? lightPalette : darkPalette
  const base = { fg: RGBA.fromIndex(palette.BASE0) }
  const rank = { fg: RGBA.fromIndex(palette.BASE01) }
  const fields = visible.map((_, i) => columns[i].name.split(":", 1)[0])
  const chunks: TextChunk[] = []
  const append = (text: string, paint?: Paint) => chunks.push({ __isChunk: true, text, ...paint })
  rows.forEach((row, i) => {
    const paints = fieldPaints(colors[i], palette)
    const wholeRow = paints.get("all")
    if (i) append("\n")
    cells(row).forEach((cell, j) => {
      if (j) append(" ", wholeRow ?? base)
      append(cell, paints.get(fields[j]) ?? wholeRow ?? (fields[j] === "rank" ? rank : base))
    })
    if (wholeRow && width > heading.length) append(" ".repeat(width - heading.length), wholeRow)
  })
  return { heading, body: new StyledText(chunks) }
}

export function runClient(renderer: CliRenderer, paths: string[], source: SourceOptions = {},
                          worker = join(import.meta.dir, "worker.py")): Promise<void> {
  const { comparison } = source
  const views: View[] = comparison ? comparisonViews.map(name => ({
    name: name[0].toUpperCase() + name.slice(1), model: "comparison",
    sort: name === "all" ? "state pkts" : "pkts", filter: "", offset: 0, matched: 0,
  })) : [
    { name: "Flows", model: "flows", sort: "pkts", filter: "", offset: 0, matched: 0 },
    { name: "Host pairs", model: "host-pairs", sort: "pkts", filter: "", offset: 0, matched: 0 },
    { name: "Flow volume", model: "flows", sort: "bytes", filter: "", offset: 0, matched: 0 },
  ]
  const openingView = comparison && !source.server ? comparisonViews.indexOf("baseline") : 0
  let active = openingView
  let available = new Set<string>()
  let sortFields = new Set<string>()
  let models: Record<string, ModelConfig> = {}
  let timeWindow: TimeWindow | null = null
  let sources: SourceInfo[] = [], baselines: SourceInfo[] = []
  let correlateEvents = false
  let colorConfig = "off"
  let flowOptions: [string, string][] = []
  let lsofReports = 0, socketEntries = 0
  let control: Control | undefined
  let manualRefresh = false
  let panel: { title: string; lines: string[]; offset: number } | undefined
  let startupFields: string[] | undefined
  let editing: "filter" | "command" | "search" | undefined
  let records: number | undefined
  let revision = 0
  let pending: { revision: number; columns: Column[]; control?: boolean } | undefined
  let closed = false

  let paused = false
  let playing = false
  let refreshMs = 1000
  let timer: ReturnType<typeof setInterval> | undefined
  function setRefreshTimer() {
    clearInterval(timer)
    if (source.server || playing) timer = setInterval(() => { if (!paused) request() }, refreshMs)
  }
  let facts: string[] = [source.server ? "Connecting…" : "Reading input…"]
  const { viewport, table, heading, editor, help, showViews, showStatus, preferTableWidth } = createScreen(renderer, [...(comparison?.baseline ?? []), ...paths], source.server)
  const columnsFor = (view: View) => viewColumns(view, viewport.width, comparison ? models[view.model]?.key : undefined)
  const inspectionFields = "sid stime ltime dur saddr sport daddr dport proto spkts dpkts sbytes dbytes state label".split(" ")
  if (comparison) inspectionFields.unshift("state", "score", "reason", "base_pkts", "pkts", "base_bytes", "bytes", "flowstate")
  function updateStatus(next: string[]) {
    facts = next
    showStatus(views[active], paused ? ["Display paused", ...facts] : facts)
  }
  const idlePrompt = "Command  ›  :s columns   / filter"
  const keys = "Tab view   q quit   " + (source.server ? "\\ pause   " : "") + "s sort   ↑↓ scroll   PgUp/PgDn page"
  editor.placeholder = idlePrompt
  help.content = keys

  const args = [worker, ...(source.ignoreRarc ? ["-X"] : []), `--input-filter=${source.inputFilter || ""}`]
  if (source.noColor) args.push("-M", "nocolor")
  if (source.timeRange) args.push(`-t${source.timeRange}`)
  if (source.server) args.push("-S", source.server)
  if (comparison) {
    for (const path of comparison.baseline) args.push("--baseline=" + path)
    if (comparison.key) args.push("--key=" + comparison.key)
    if (comparison.compare) args.push("--compare=" + comparison.compare)
    if (comparison.metrics) args.push("--metrics=" + comparison.metrics)
  }
  const hasDatabase = paths.some(isDatabase) || comparison?.baseline.some(isDatabase)
  const child = spawn(process.env.PYTHON || "python3", [...args, "--", ...paths], { detached: hasDatabase })
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity })
  const pageSize = () => Math.max(1, Math.min(1024, viewport.height))
  let diagnostic = ""
  child.stderr.setEncoding("utf8").on("data", chunk => { diagnostic = (diagnostic + chunk).slice(-4096) })

  function request() {
    const view = views[active]
    showViews(views, active)
    if (control && !pending && !closed) {
      pending = { revision, columns: [], control: true }
      child.stdin.write(JSON.stringify(control) + "\n")
      control = undefined
      return
    }
    if (panel) {
      panel.offset = Math.min(panel.offset, Math.max(0, panel.lines.length - pageSize()))
      heading.content = `${panel.title} · PgUp/PgDn · Esc returns`
      table.content = panel.lines.slice(panel.offset, panel.offset + pageSize()).join("\n")
      return
    }
    if (records === undefined) {
      updateStatus(facts)
      return
    }
    if (pending !== undefined || closed || !viewport.width || !viewport.height) return
    manualRefresh = false
    if (startupFields?.length) {
      const flows = views[openingView]
      try {
        flows.columns ??= editColumns(startupFields, columnsFor(flows), available)
      } catch (error) {
        help.content = `~/.rarc: ${(error as Error).message}`
      }
      startupFields = undefined
    }
    pending = { revision, columns: columnsFor(view) }
    preferTableWidth(preferredTableWidth(pending.columns))
    const fields = pending.columns.map(col => col.name)
    child.stdin.write(JSON.stringify({
      model: view.model, view: comparison ? comparisonViews[active] : undefined, filter: view.filter, sort: view.sort, reverse: !!view.reverse,
      offset: view.offset, limit: view.inspecting ? 1 : pageSize(), identify: true, anchor: view.anchor,
      ...view.find,
      fields: view.inspecting ? [...new Set([...fields, ...inspectionFields])] : fields,
    }) + "\n")
  }

  function refresh() {
    revision++
    manualRefresh = true
    request()
  }

  function find(view: View, text: string, backwards: boolean) {
    if (!text) throw new Error("No search text")
    view.search = text
    view.find = { search: text, backwards }
    view.inspecting = false
    view.anchor = view.topKey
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
        const tab = comparison ? comparisonViews.indexOf(command.toLowerCase()) : -1
        if (tab >= 0 && !args.length) {
          active = tab
          views[active].inspecting = false
        } else if (["m", "label", "t", "w", "U", "T"].includes(command) || (command === "f" && args[0] === "model")) {
          if (!available.size) throw new Error("Wait for the reader to be ready")
          if (control || pending?.control) throw new Error("A worker command is still running")
          if (command === "m") {
            if (!args.length) { editor.value = `:m ${models[view.model].key} `; return }
            control = { op: "model", model: view.model, key: args.join(" ") }
          } else if (command === "label") {
            control = { op: "model", model: view.model, label: args.join(" ") }
          } else if (command === "f") {
            control = { op: "model", model: view.model, filter: args.slice(1).join(" ") }
          } else if (command === "t") {
            if (source.server) throw new Error("Historical time selection requires a stored source")
            control = { op: "time", range: args.join(" ") }
          } else if (command === "U") {
            if (source.server) throw new Error("Event-time playback requires stored input")
            const rate = Number(args[0])
            if (args.length !== 1 || !Number.isFinite(rate)) throw new Error("Usage: :U RATE (0 finishes playback)")
            control = { op: "play", rate }
          } else if (command === "T") {
            if (!source.server) throw new Error("Arrival retention applies only to live models")
            const config = models[view.model]
            if (!args.length) { editor.value = `:T ${config.idle_seconds} ${config.capacity}`; return }
            if (args.length > 2 || args.some(s => !/^\d+$/.test(s))) throw new Error("Usage: :T SECONDS [MAX_ENTRIES]")
            control = { op: "retention", model: view.model, idle_seconds: Number(args[0]),
              capacity: args.length === 2 ? Number(args[1]) : config.capacity }
          } else {
            const path = editor.value.trim().replace(/^:\s*w\s*/, "")
            if (!path) throw new Error("Usage: :w NEW_FILE")
            control = { op: "export", model: view.model, view: comparison ? comparisonViews[active] : undefined, path, filter: view.filter, sort: view.sort, reverse: view.reverse }
          }
        } else if (command === "u") {
          const seconds = Number(args[0])
          if (args.length !== 1 || !Number.isFinite(seconds) || seconds < 0.05 || seconds > 3600)
            throw new Error("Usage: :u SECONDS (0.05 to 3600)")
          refreshMs = Math.round(1000 * seconds)
          setRefreshTimer()
        } else if (command === "search") {
          find(view, args.join(" ") || view.search || "", false)
        } else if (command === "P") {
          if (!args.length) { editor.value = `:P ${view.sort} `; return }
          if (args.length > 91 || args.some(name => !sortFields.has(name))) throw new Error("Unknown or excessive sort fields (:P)")
          view.sort = args.join(" ")
          view.offset = 0
          if (!view.inspecting) view.anchor = undefined
        } else if (command === "v" && !args.length) {
          view.reverse = !view.reverse
          view.offset = 0
          if (!view.inspecting) view.anchor = undefined
        } else if (command === "f" && args[0] === "display") {
          view.filter = args.slice(1).join(" ")
          view.offset = 0
          view.anchor = undefined
          view.inspecting = false
        } else if (command === "h" && !args.length) {
          panel = { title: "Commands", offset: 0, lines: [
            ":s / :F   Edit display fields",
            ...(comparison ? [":all :baseline :missing :new :anomalous :normal   Select view",
              ":P state pkts   Normal, new, anomalous, missing, then packets within each group",
              ":P score   Highest comparison score first",
              ":s state score reason saddr daddr base_pkts pkts   Comparison fields",
              "flowstate shows the native Argus state. base_FIELD shows the reference measurement.",
              ":m rereads original baselines. Time, model filters, labels and retention affect observations."] : []), ":P pkts   Rank by native sort keys", ":v        Reverse the order",
            ":m KEY    Change this model (all its views)", ":f model EXPR / :label TEXT   Set model input filter / label",
            ":t RANGE  Replay stored input; :t clears", ":w PATH   Write matching aggregates to a new file",
            ":U RATE   Play stored input (0 finishes)", ":u SEC    Set display interval", ":T SEC [MAX]   Set live model retention",
            ":info     Model definition and sources",
            ":search TEXT   Find text; n/N next/previous; ? searches back",
            ":f display EXPR   Filter aggregates", "/         Edit display filter", "Tab       Switch view", "↑↓ j/k    Move one record",
            "Enter     Inspect top record", "PgUp/PgDn Page", "\\         Pause/resume display", "q         Quit"] }
        } else if (command === "info" && !args.length) {
          const cfg = models[view.model]
          if (!cfg) throw new Error("Wait for the reader to be ready")
          panel = { title: `${view.model} · generation ${cfg.generation}`, offset: 0, lines: [
            `Key: ${cfg.key}`, `Source filter: ${source.inputFilter || "all"}`, `Model filter: ${cfg.filter || "all"}`,
            `Label: ${cfg.label || "none"}`, `Display filter: ${view.filter || "all"}`,
            ...(source.ignoreRarc ? ["Startup: -X (ignored ~/.rarc)"] : []),
            ...(comparison ? [] : [`Colors: ${colorConfig}`]),
            ...(comparison ? [`Service profile: ${comparison.metrics || "none"}`, `Exact comparisons: ${comparison.compare || "none"}`,
              ...baselines.flatMap(s => [`Baseline ${s.type}: ${s.name}`, ...(s.capture_sha256 ? [`   SHA-256: ${s.capture_sha256}`] : [])])] : []),
            `Event correlation: ${correlateEvents ? `on · ${lsofReports} lsof reports · ${socketEntries} sockets` : "off"}`,
            ...flowOptions.map(([key, value]) => `${key}=${value}`),
            `Configured: ${new Date(cfg.changed_at * 1000).toISOString()} · after ${cfg.from_record} inputs`,
            `Window: ${timeWindow?.expression || "all event times"}`,
            ...(timeWindow ? [`Unix µs: ${timeWindow.start_us} – ${timeWindow.end_us}`] : []),
            ...(cfg.capacity ? [`Retention: ${cfg.idle_seconds}s idle · ${cfg.capacity} entries`] : []),
            `Display interval: ${refreshMs / 1000}s`, ...sources.flatMap((s, i) => [
              `${i+1}. ${s.type}: ${s.name}`, s.replayable ? "   Replayable" : "   Forward only",
              ...(s.capture_sha256 ? [`   SHA-256: ${s.capture_sha256}`] : [])]),
          ] }
        } else {
          if (command !== "s" && command !== "F") throw new Error(`Unknown command: ${command} (use :h for help)`)
          const current = columnsFor(view)
          if (!args.length) {
            editor.value = ":s " + current.map(c => c.width ? `${c.name}:${c.width}` : c.name).join(" ") + " "
            return
          }
          if (!available.size) throw new Error("Reading input; try :s again when the table is ready")
          view.columns = editColumns(args, current, available)
        }
      } catch (error) {
        endEdit()
        help.content = (error as Error).message
        return
      }
    } else if (editing === "search") {
      const text = editor.value || view.search
      if (text) find(view, text, true)
    } else {
      view.filter = editor.value.trim()
      view.offset = 0
      view.inspecting = false
      view.anchor = undefined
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
    if (panel && key.name !== "q") {
      if (key.name === "escape") panel = undefined
      else if (key.name === "pagedown" || key.name === "down") panel.offset += key.name === "down" ? 1 : pageSize()
      else if (key.name === "pageup" || key.name === "up") panel.offset = Math.max(0, panel.offset - (key.name === "up" ? 1 : pageSize()))
      else return
      refresh()
      return
    }
    if ((source.server || playing || paused) && key.sequence === "\\") {
      key.preventDefault()
      paused = !paused
      manualRefresh = false
      revision++
      updateStatus(facts)
      if (!paused) request()
      return
    }
    if (key.sequence === "n" || key.sequence === "N") {
      if (view.search) { find(view, view.search, key.sequence === "N"); refresh() }
      else help.content = "Use :search TEXT first"
      return
    }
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
        if (!view.inspecting) view.anchor = undefined
        break
      case "return":
        if (!view.topKey) return
        view.inspecting = !view.inspecting
        view.detailOffset = 0
        view.anchor = view.topKey
        break
      case "escape":
        if (!view.inspecting) return
        view.inspecting = false
        break
      case "k": case "up": case "pageup":
        if (view.inspecting && key.name === "pageup") {
          view.detailOffset = Math.max(0, (view.detailOffset || 0) - pageSize())
          break
        }
        view.anchor = undefined
        view.offset = Math.max(0, view.offset - (key.name === "pageup" ? pageSize() : 1))
        break
      case "j": case "down": case "pagedown": {
        if (view.inspecting && key.name === "pagedown") {
          view.detailOffset = (view.detailOffset || 0) + pageSize()
          break
        }
        view.anchor = undefined
        const last = Math.max(0, view.matched - 1)
        view.offset = Math.min(last, view.offset + (key.name === "pagedown" ? pageSize() : 1))
        break
      }
      default:
        if (key.sequence !== "/" && key.sequence !== "?" && key.sequence !== ":" && key.name !== ":") return
        key.preventDefault()
        editing = key.sequence === "/" ? "filter" : key.sequence === "?" ? "search" : "command"
        help.content = `${editing}   Enter apply   Esc cancel`
        editor.placeholder = editing === "filter" ? "Argus display filter (empty shows all)" : editing === "search" ? "Find previous text" : ":s field ..."
        editor.value = editing === "filter" ? view.filter : editing === "search" ? (view.search || "") : ":"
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
    setRefreshTimer()
    function fail(error: Error) {
      if (closed) return
      reject(error)
      renderer.destroy()
    }
    renderer.once("destroy", () => {
      closed = true
      clearInterval(timer)
      lines.close()
      child.stdin.end()
      // An idle worker closes on EOF. Interrupt a read or a page write on quit.
      if (source.server || playing || records === undefined || pending !== undefined) {
        if (hasDatabase && child.pid) {
          // Terminate the query process as well if quit interrupts materialization.
          try { process.kill(-child.pid, "SIGTERM") } catch (err) {
            if ((err as NodeJS.ErrnoException).code !== "ESRCH") throw err
          }
        } else child.kill()
      }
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
        sortFields = new Set(reply.sort_fields)
        models = reply.model_config
        sources = reply.source_info
        baselines = reply.baseline_info ?? []
        correlateEvents = reply.correlate_events
        colorConfig = reply.color_support ? reply.color_config ?? "address defaults" : "off"
        flowOptions = reply.flow_options ?? []
        timeWindow = reply.time_window
        startupFields = reply.startup_fields
        if (reply.startup_warning) help.content = reply.startup_warning
        request()
        return
      }

      const sent = pending
      pending = undefined
      if (reply.type === "result" || sent?.control) {
        if (reply.type === "result") {
          if (reply.baseline_info) baselines = reply.baseline_info
          if (reply.config && reply.model) models[reply.model] = reply.config
          if (reply.model_config) models = reply.model_config
          if (reply.time_window !== undefined) timeWindow = reply.time_window
          if (reply.records !== undefined) records = reply.records
          if (reply.op === "play") {
            playing = true
            setRefreshTimer()
          }
          for (const view of views.filter(v => reply.model_config || (reply.op === "model" && v.model === reply.model))) {
            view.offset = 0
            view.find = undefined
            view.anchor = view.topKey = undefined
            view.inspecting = false
          }
        }
        if (!editing && (reply.type === "result" || reply.type === "error")) help.content = reply.message
        refresh()
        return
      }
      if (!sent || sent.revision !== revision) {
        if (!paused || control || manualRefresh) request()
        return
      }
      const view = views[active]
      view.find = undefined
      if (reply.records !== undefined) records = reply.records
      const readCount = `${records} ${records === 1 ? "flow" : "flows"} read`
      const connection = reply.state ? [reply.state, ...(reply.detail ? [reply.detail] : [])] : []
      if (reply.type === "error") {
        view.matched = 0
        updateStatus([...connection, "Filter error", readCount])
        heading.content = ""
        table.content = `${reply.message}   (/ to edit)`
        return
      }
      view.matched = reply.matched
      lsofReports = reply.lsof_reports
      socketEntries = reply.socket_entries
      if (reply.replay_state && playing !== (reply.replay_state === "Playing")) {
        playing = reply.replay_state === "Playing"
        setRefreshTimer()
      }
      if (reply.config.generation !== models[view.model].generation) {
        models[view.model] = reply.config
        view.offset = 0
        view.anchor = view.topKey = undefined
        view.inspecting = false
        refresh()
        return
      }
      if (reply.found === false && !editing) help.content = `Text not found: ${view.search}`
      if (view.inspecting && view.anchor && reply.top_key !== view.anchor) {
        view.inspecting = false
        view.anchor = undefined
        help.content = "Selected record is no longer in this view"
        refresh()
        return
      }
      view.offset = reply.offset
      view.topKey = reply.top_key
      view.anchor = view.inspecting || view.offset > 0 ? view.topKey : undefined
      if (view.offset && view.offset >= reply.matched) {
        view.offset = Math.max(0, reply.matched - pageSize())
        refresh()
        return
      }
      const range = reply.rows.length ? `${view.offset + 1}–${view.offset + reply.rows.length}` : "0"
      const retention = reply.state ? [`${reply.expired} expired · ${reply.evicted} evicted`] : []
      const config = models[view.model]
      const playback = playing ? [`Playback ${reply.rate}×`] : reply.replay_state === "Failed" ? [`Replay failed: ${reply.detail}`] : []
      const counts = reply.counts
      const summary = counts && comparison ? [`${reply.baseline} baseline keys`, ...comparisonStates.map(s => `${counts[s]} ${s}`),
        ...(comparison.metrics ? [`${reply.profiled}/${counts.normal + counts.anomalous + counts.new} profiled`] : []),
        ...(comparison.compare ? ["Compare " + comparison.compare] : []),
        ...(!comparison.compare && !comparison.metrics ? ["Membership only"] : []), "-m " + config.key] : [`${reply.cached} cached`]
      updateStatus([...connection, ...playback, `${range}/${reply.matched} shown`, readCount, ...summary, ...retention,
        ...(timeWindow ? [`time: ${timeWindow.expression}`] : []), ...(config.filter ? [`model filter: ${config.filter}`] : []),
        ...(config.label ? [`label: ${config.label}`] : [])])
      if (view.inspecting && reply.rows[0]) {
        const values = [...(reply.details?.[0] || []).map(line => ["", line]), ...Object.entries(reply.rows[0])]
        if (reply.top_time) {
          values.push(["start (µs)", String(reply.top_time.start_us)], ["end (µs)", String(reply.top_time.end_us)])
        }
        const lines = values.flatMap(([field, value]) => detailLines(field, value, viewport.width))
        view.detailOffset = Math.min(view.detailOffset || 0, Math.max(0, lines.length - pageSize()))
        heading.content = `Record ${view.offset + 1} · ${view.model} · PgDn fields · Esc returns`
        table.content = lines.slice(view.detailOffset, view.detailOffset + pageSize()).join("\n")
        return
      }
      let columns = sent.columns
      if (comparison && !view.columns) {
        columns = reply.rows.some(row => row.reason)
          ? columns.map(c => c.name === "reason" ? { ...c, width: Math.min(18, Math.max(10, ...reply.rows.map(r => Bun.stringWidth(r.reason)))) } : c)
          : columns.filter(c => c.name !== "reason")
      }
      const formatted = formatTable(reply.rows, columns, viewport.width,
                                    renderer.themeMode === "light", reply.colors)
      heading.content = formatted.heading
      table.content = formatted.body
    })
    request()
  })
}

const usage = `Usage: ratop-tui [-X] [-M nocolor] ([-t RANGE] [-r] SOURCE [SOURCE ...] | -S HOST[:PORT]) [-- INPUT_FILTER]
-X skips ~/.rarc and automatic ~/.racolor.conf lookup when supplied first.
-M nocolor disables record colors. Use :info to see the active color configuration.
Sources: Argus capture, postgres://[user@][host][:port]/database/[schema.]table,
         mysql://[user@]host[:port]/database/table`

export function parseSource(args: string[]) {
  const paths: string[] = [], source: SourceOptions = {}
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--") {
      source.inputFilter = args.slice(i + 1).join(" ")
      break
    }
    if (i === 0 && args[i] === "-X") {
      source.ignoreRarc = true
    } else if (args[i] === "-M") {
      if (args[++i]?.toLowerCase() !== "nocolor") throw new Error(usage)
      source.noColor = true
    } else if (args[i] === "-t") {
      if (source.timeRange || !args[i+1] || args[i+1] === "--") throw new Error(usage)
      source.timeRange = args[++i]
    } else if (args[i] === "-S") {
      if (source.server || !args[i+1] || args[i+1].startsWith("-")) throw new Error(usage)
      source.server = args[++i]
    } else if (args[i] === "-r") {
      if (!args[i+1] || args[i+1].startsWith("-")) throw new Error(usage)
      paths.push(args[++i])
    } else {
      if (args[i].startsWith("-")) throw new Error(usage)
      paths.push(args[i])
    }
  }
  if (Boolean(paths.length) === Boolean(source.server)) throw new Error(usage)
  if (source.timeRange && source.server) throw new Error("Historical time selection requires a stored source")
  return { paths, source }
}

export async function main(worker?: string) {
  const args = process.argv.slice(2)
  if (!args.length || args[0] === "--help" || args[0] === "-h") {
    console.log(usage)
    process.exitCode = args.length ? 0 : 2
  } else {
    let renderer: CliRenderer | undefined
    try {
      const { paths, source } = parseSource(args)
      renderer = await createCliRenderer({ exitOnCtrlC: true, useMouse: false })
      await runClient(renderer, paths, source, worker)
      await renderer.closed
    } catch (error) {
      renderer?.destroy()
      await renderer?.closed
      console.error(String(error))
      process.exitCode = 1
    }
  }
}

if (import.meta.main) await main()
