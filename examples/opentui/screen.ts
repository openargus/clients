import { basename } from "node:path"
import {
  bold, BoxRenderable, type CliRenderer, fg, InputRenderable, StyledText, TextAttributes, TextRenderable, type TextOptions,
} from "@opentui/core"

const themes = {
  dark: { canvas: "#141414", panel: "#212121", edge: "#393939", text: "#e8e6e3", muted: "#a8a5a0", accent: "#e5b77d" },
  light: { canvas: "#faf9f6", panel: "#eeede9", edge: "#d6d3cd", text: "#292824", muted: "#605e58", accent: "#875619" },
}

export function isDatabase(path: string) {
  return /^(mysql|postgres|postgresql):\/\//.test(path)
}

// The sidebar is drawn before the worker returns sanitized source metadata.
export function sourceLabel(path: string) {
  if (!isDatabase(path)) return basename(path)
  const table = path.match(/^[a-z]+:\/\/[^/?#]*\/[^/?#]+\/([^/?#]+)(?:[?#]|$)/)
  return table?.[1] ?? "SQL"
}

export function createScreen(renderer: CliRenderer, paths: string[], server?: string) {
  renderer.root.flexDirection = "row"
  const main = new BoxRenderable(renderer, {
    id: "output", flexDirection: "column", flexGrow: 1, flexBasis: 0, minWidth: 0, paddingX: 1, overflow: "hidden",
  })
  const sidebar = new BoxRenderable(renderer, {
    id: "sidebar", flexDirection: "column", flexShrink: 0, border: ["left"], paddingX: 1, overflow: "hidden",
  })
  renderer.root.add(main)
  renderer.root.add(sidebar)

  function text(parent: BoxRenderable, id: string, options: TextOptions = {}) {
    const item = new TextRenderable(renderer, { id, height: 1, flexShrink: 0, wrapMode: "none", ...options })
    parent.add(item)
    return item
  }
  const tabs = text(main, "views")
  const compact = text(main, "compact-status", { height: 2 })
  const heading = text(main, "fields", { attributes: TextAttributes.BOLD })
  const viewport = new BoxRenderable(renderer, {
    id: "viewport", flexBasis: 0, flexGrow: 1, minHeight: 0, overflow: "hidden",
  })
  main.add(viewport)
  const table = text(viewport, "table", { height: "100%", width: "100%" })

  const prompt = new BoxRenderable(renderer, {
    id: "prompt", flexDirection: "column", flexShrink: 0, border: ["left"], paddingLeft: 1, overflow: "hidden",
  })
  main.add(prompt)
  const editor = new InputRenderable(renderer, { id: "editor", maxLength: 4096 })
  prompt.add(editor)
  const help = text(prompt, "keys")

  const statusTitle = text(sidebar, "status-title", { content: "Status", attributes: TextAttributes.BOLD })
  const counts = text(sidebar, "counts", { height: "auto" })
  const viewTitle = text(sidebar, "view-title", { attributes: TextAttributes.BOLD })
  const settings = text(sidebar, "view-settings", { height: "auto", wrapMode: "word", maxHeight: 4 })
  const sourceTitle = text(sidebar, "source-title", {
    content: server ? "Argus server" : paths.some(isDatabase) ? "Stored input" :
      paths.length === 1 ? "Input file" : `Input files (${paths.length})`, attributes: TextAttributes.BOLD,
  })
  const files = server ?? paths.map(sourceLabel).join(", ")
  const source = text(sidebar, "source", { height: "auto", content: files, wrapMode: "char" })

  let preferredWidth = 0
  function layout() {
    const sidebarWidth = Math.max(22, Math.min(34, Math.round(renderer.terminalWidth / 4)))
    const split = renderer.terminalWidth >= 76 && renderer.terminalHeight >= 10 &&
      renderer.terminalWidth - sidebarWidth - 2 >= preferredWidth
    sidebar.visible = split
    sidebar.width = sidebarWidth
    compact.visible = !split && renderer.terminalHeight >= 6
    compact.height = renderer.terminalHeight < 8 ? 1 : 2
    main.paddingTop = sidebar.paddingTop = renderer.terminalHeight >= 10 ? 1 : 0
    viewTitle.marginTop = sourceTitle.marginTop = renderer.terminalHeight >= 12 ? 1 : 0
    prompt.paddingY = renderer.terminalHeight >= 18 ? 1 : 0
    help.visible = renderer.terminalHeight >= 5
    tabs.visible = renderer.terminalHeight >= 4
    heading.visible = renderer.terminalHeight >= 3
  }
  function applyTheme() {
    const p = renderer.themeMode === "light" ? themes.light : themes.dark
    renderer.setBackgroundColor(p.canvas)
    sidebar.backgroundColor = prompt.backgroundColor = p.panel
    sidebar.borderColor = p.edge
    prompt.borderColor = p.accent
    for (const item of [table, statusTitle, viewTitle, sourceTitle]) item.fg = p.text
    for (const item of [heading, counts, settings, source, compact, help]) item.fg = p.muted
    editor.textColor = editor.focusedTextColor = p.text
    editor.backgroundColor = editor.focusedBackgroundColor = p.panel
    editor.cursorColor = p.accent
    editor.placeholderColor = p.muted
  }
  layout()
  applyTheme()
  renderer.on("resize", layout)
  renderer.on("theme_mode", applyTheme)

  function showViews(views: { name: string }[], active: number) {
    const p = renderer.themeMode === "light" ? themes.light : themes.dark
    const labels = [bold(fg(p.text)("Argus"))]
    views.forEach(({ name }, i) => {
      if (i === active) labels.push(bold(fg(p.accent)(`   [${name}]`)))
      else if (viewport.width >= 44) labels.push(fg(p.muted)(`   ${name}`))
    })
    tabs.content = new StyledText(labels)
  }

  function showStatus(view: { name: string; sort: string; reverse?: boolean; filter: string }, facts: string[]) {
    const sort = `sort: ${view.sort}${view.reverse ? " (reverse)" : ""}`
    const filter = `filter: ${view.filter || "all"}`
    counts.content = facts.join("\n")
    viewTitle.content = view.name
    settings.content = `${sort}\n${filter}`
    compact.content = `${facts.join(" · ")}\n${sort} · ${filter}`
  }
  function preferTableWidth(width: number) {
    if (preferredWidth === width) return
    preferredWidth = width
    layout()
  }
  return { viewport, table, heading, editor, help, showViews, showStatus, preferTableWidth }
}
