// File data source: flows and logs from files the analyst opened (flow CSVs, saved records).
export function createFileSource({ flowSets }) {
  return {
    mode: 'files',
    polls: false,
    async load() {
      const flows = flowSets.flatMap((set) => set.flows).sort((a, b) => (a.tsMs ?? 0) - (b.tsMs ?? 0))
      const logs = flowSets.flatMap((set) => set.logs ?? []).sort((a, b) => a.tsMs - b.tsMs)
      return { health: null, summary: null, historyComplete: true, flows, logs, maxSeq: 0 }
    },
    async poll() {
      return { flows: [], logs: [], maxSeq: 0 }
    },
  }
}
