import { join } from "node:path"
import { type CliRenderer, createCliRenderer } from "@opentui/core"
import { runClient } from "./client"

const usage = `Usage: rabehave-tui [-X] -M baseline=SOURCE [-m FIELD ...] [-t RANGE] [-r SOURCE ... | -S HOST[:PORT]]
                    [--metrics PROFILE] [--compare FIELD,...] [-- INPUT_FILTER]
-X skips ~/.rarc when supplied first.
Sources: Argus captures, postgres:///database/[schema.]table or mysql://host/database/table
Default directed key: sid saddr daddr proto sport dport
--metrics reads rasrvmetrics JSON lines or named service signatures (per flow, absolute z > 10).
--compare checks exact values, e.g. senc,denc for encapsulation or pkts,bytes for key totals.
With no observed source, browse the working baseline. Repeat -M to combine baseline sources.`

export function parseBehavior(args: string[]) {
  const baseline: string[] = [], paths: string[] = [], key: string[] = []
  let server = "", filter = "", compare = "", metrics = "", timeRange = ""
  const ignoreRarc = args[0] === "-X"
  for (let i = ignoreRarc ? 1 : 0; i < args.length; i++) {
    const arg = args[i]
    if (arg === "--") { filter = args.slice(i + 1).join(" "); break }
    if (arg === "-m") {
      if (!args[i + 1] || args[i + 1].startsWith("-")) throw new Error(usage)
      while (args[i + 1] && !args[i + 1].startsWith("-")) key.push(args[++i])
      continue
    }
    const value = args[++i]
    if (!value || value.startsWith("-")) throw new Error(usage)
    if (arg === "-M" && value.startsWith("baseline=") && value.length > 9) baseline.push(value.slice(9))
    else if (arg === "-r") paths.push(value)
    else if (arg === "-t" && !timeRange) timeRange = value
    else if (arg === "-S" && !server) server = value
    else if (arg === "--compare" && !compare) compare = value
    else if (arg === "--metrics" && !metrics) metrics = value
    else throw new Error(usage)
  }
  if (!baseline.length || server && (paths.length || timeRange)) throw new Error(usage)
  return { baseline, paths, server, key: key.join(" "), filter, compare, metrics, timeRange, ignoreRarc }
}

export function runBehavior(renderer: CliRenderer, options: ReturnType<typeof parseBehavior>,
                            worker = join(import.meta.dir, "behave.py")) {
  const { paths, server, filter, timeRange, ignoreRarc, ...comparison } = options
  return runClient(renderer, paths, { server: server || undefined, inputFilter: filter, timeRange, ignoreRarc, comparison }, worker)
}

export async function main(worker?: string) {
  const args = process.argv.slice(2)
  if (!args.length || args[0] === "-h" || args[0] === "--help") {
    console.log(usage)
    process.exitCode = args.length ? 0 : 2
    return
  }
  let renderer: CliRenderer | undefined
  try {
    const options = parseBehavior(args)
    renderer = await createCliRenderer({ exitOnCtrlC: true, useMouse: false })
    await runBehavior(renderer, options, worker)
    await renderer.closed
  } catch (error) {
    renderer?.destroy()
    await renderer?.closed
    console.error(String(error))
    process.exitCode = 1
  }
}

if (import.meta.main) await main()
