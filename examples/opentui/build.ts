import { execFileSync } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { basename, resolve } from "node:path"

// Use the configured interpreter to select the native module, even if another
// Python version has also been built in this checkout.
const root = resolve(import.meta.dir, "../..")
if (!existsSync(resolve(root, "pythonlib/argusPython.py"))) {
  throw new Error("Configure with --with-pythonlib and build the Argus clients first")
}
const [python, extension] = execFileSync(process.env.PYTHON || "python3", ["-c",
  "import sys, _argusPython, argusPython; print(sys.executable); print(_argusPython.__file__)",
], { cwd: resolve(root, "pythonlib"), encoding: "utf8" }).trim().split("\n")
if (!extension.startsWith(resolve(root, "pythonlib") + "/")) {
  throw new Error("Build the checkout with --with-pythonlib before compiling the OpenTUI client")
}
const config = readFileSync(resolve(root, "include/argus_config.h"), "utf8")
const sql = /^#define ARGUS_(MYSQL|POSTGRESQL)\b/m.test(config)
if (sql && !existsSync(resolve(root, "bin/rasql"))) {
  throw new Error("Build the configured SQL client before compiling the OpenTUI client")
}
const behave = process.argv[2] === "rabehave-tui"
const outfile = resolve(root, behave ? "bin/rabehave-tui" : "bin/ratop-tui")
const result = await Bun.build({
  entrypoints: [resolve(import.meta.dir, "standalone.ts")],
  compile: { outfile },
  define: {
    BUILD_PYTHON: JSON.stringify(python),
    BUILD_EXTENSION: JSON.stringify(basename(extension)),
    BUILD_SQL: JSON.stringify(sql),
    BUILD_BEHAVE: JSON.stringify(behave),
  },
  plugins: [{
    name: "argus-python",
    setup(build) {
      build.onResolve({ filter: /^argus-native$/ }, () => ({ path: extension }))
    },
  }],
})
if (!result.success) throw new AggregateError(result.logs, `Could not compile ${outfile}`)
console.log(`Built ${outfile} using ${python}${sql ? " with rasql" : ""}`)
