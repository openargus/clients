import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { main } from "./client"
import { main as behave } from "./behave"
import comparison from "./behave.py" with { type: "file" }
import metrics from "./behavior_metrics.py" with { type: "file" }
import worker from "./worker.py" with { type: "file" }
import sources from "./sources.py" with { type: "file" }
import wrapper from "../../pythonlib/argusPython.py" with { type: "file" }
import extension from "argus-native" with { type: "file" }

declare const BUILD_PYTHON: string, BUILD_EXTENSION: string, BUILD_SQL: boolean, BUILD_BEHAVE: boolean

// Python and the OS loader need real paths. Recreate just the worker's
// checkout layout in a private directory for the lifetime of this session.
const dir = mkdtempSync(join(tmpdir(), BUILD_BEHAVE ? "rabehave-tui-" : "ratop-tui-"))
try {
  const scripts = join(dir, "examples/opentui")
  const modules = join(dir, "pythonlib")
  mkdirSync(scripts, { recursive: true })
  mkdirSync(modules)
  writeFileSync(join(scripts, "worker.py"), readFileSync(worker))
  if (BUILD_BEHAVE) {
    writeFileSync(join(scripts, "behave.py"), readFileSync(comparison))
    writeFileSync(join(scripts, "behavior_metrics.py"), readFileSync(metrics))
  }
  writeFileSync(join(scripts, "sources.py"), readFileSync(sources))
  writeFileSync(join(modules, "argusPython.py"), readFileSync(wrapper))
  writeFileSync(join(modules, BUILD_EXTENSION), readFileSync(extension))
  if (BUILD_SQL) {
    const rasql = await import("../../bin/rasql", { with: { type: "file" } })
    mkdirSync(join(dir, "bin"))
    writeFileSync(join(dir, "bin/rasql"), readFileSync(rasql.default), { mode: 0o700 })
  }
  if (!process.env.PYTHON && existsSync(BUILD_PYTHON)) process.env.PYTHON = BUILD_PYTHON
  await (BUILD_BEHAVE ? behave : main)(join(scripts, BUILD_BEHAVE ? "behave.py" : "worker.py"))
} finally {
  rmSync(dir, { recursive: true, force: true })
}
