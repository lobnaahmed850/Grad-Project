// Classification labels exactly as the NetGuard pipeline (or the flow CSV) wrote them.
// The dashboard never renames, merges or derives a label. It only gives each one a colour
// and sorts flows into benign / malicious / unclassified from the label or decision it was given.

// Colours agreed for the pipeline's own labels.
// No colour per attack type. Colour only says what kind of flow it is:
// benign grey, unclassified dark grey, any attack the danger red.
export const BENIGN_COLOR = '#6f7780'
export const UNCLASSIFIED_COLOR = '#474e55'
export const ATTACK_COLOR = '#ff3b3b'
// Several attack labels in one chart: shades of the same red, so the stacks can be told apart.
const ATTACK_SHADES = ['#ff3b3b', '#b32424', '#ff8a8a', '#7a1a1a', '#e05a5a', '#5c1414']

export const NO_LABEL_TEXT = 'Unclassified'

export function isBenignLabel(label) {
  return typeof label === 'string' && label.trim().toLowerCase() === 'benign'
}

// CICFlowMeter writes "NeedManualLabel" when nobody labelled the capture.
export function isUnclassified(label) {
  return label == null || String(label).trim() === '' || String(label).trim().toLowerCase() === 'needmanuallabel'
}

export function labelColor(label) {
  if (isUnclassified(label)) return UNCLASSIFIED_COLOR
  if (isBenignLabel(label)) return BENIGN_COLOR
  return ATTACK_COLOR
}

// The colour of the n-th attack label in a chart.
export function attackShade(index) {
  return ATTACK_SHADES[index % ATTACK_SHADES.length]
}

export function labelText(label) {
  return label == null || String(label).trim() === '' ? NO_LABEL_TEXT : String(label)
}

export function labelInfo(label) {
  return { text: labelText(label), color: labelColor(label) }
}

// Benign first, then the rest in alphabetical order.
export function orderLabels(labels) {
  return [...labels].sort((a, b) => {
    const rank = (label) => (isBenignLabel(label) ? 0 : isUnclassified(label) ? 2 : 1)
    return rank(a) - rank(b) || labelText(a).localeCompare(labelText(b))
  })
}

export function legendItems(labels) {
  return labels.map((label) => ({ key: labelText(label), color: labelColor(label), text: labelText(label) }))
}

// Severity only exists on NetGuard service records. Flow CSVs carry none.
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
export const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }

export function worseSeverity(a, b) {
  if (a == null) return b ?? null
  if (b == null) return a
  return (SEVERITY_RANK[a] ?? -1) >= (SEVERITY_RANK[b] ?? -1) ? a : b
}
