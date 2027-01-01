# UI standards

Mandatory standards for every management-interface page. The
reference discipline is industry operational consoles (security
information and event management, endpoint detection, network
analysis, virtualization management): dense, factual, fast to
scan. Do not copy any vendor's branding, layout artwork or text.

## Prohibited

- Rounded cards, purple/blue gradients, glow or neon effects,
  glassmorphism, floating decoration.
- Oversized headings, excessive empty space, repeated card grids.
- Emoji icons, unnecessary animation, welcome or promotional
  text, decorative graphs, AI branding, fabricated statistics.

## Design system

- Palette: charcoal, graphite, grey, white. Status colours only
  for meaning: red critical/failed, amber warning, green
  verified/passing, grey unknown/configured/stale.
- Thin borders, rectangular controls, minimal rounding
  (2–3 px). Centralized CSS tokens in `web/styles.css` (`:root`).
- System font stack, offline only. Body 13–14 px, tables 13 px,
  page titles 20–24 px, section headings small and factual.
- Monospace for IDs, timestamps, addresses and log text.
- No external fonts, icons, scripts or images. Everything must
  work offline in the isolated lab.

## Layout

- Top command bar: page title, mode, health, refresh.
- Grouped left navigation: Operations, Infrastructure, Security
  Monitoring, Investigations, Digital Twin, Validation,
  Automation, Training, Administration.
- Workspace: dense tables and forms, not card grids.
- Right inspection panel for selected-record detail where a page
  needs it; bottom status bar for mode/health/freshness.
- The full layout rework (command bar, inspection panel, status
  bar on every page) is the Enterprise Twin cycle. New pages in
  earlier cycles must still follow every other rule here.

## Data and controls

- Searchable, sortable, filterable tables with pagination for
  long lists; expandable records for detail; time-range filters
  where records are time-based.
- Every control works against the real backend, or is disabled
  with the reason shown. No decorative controls.
- Real backend data only. Synthetic, demo, mock, configured,
  inferred, stale and unknown states are labelled as such;
  status shows its source and freshness (generated/last-seen
  time) where the API provides it.
- Evidence is reachable from the record that cites it.
- Meaningful loading, empty, disconnected, stale and
  permission-denied states. An empty state says what is missing
  and what would fill it; it never implies health.
- Role-based visibility matches API authorization: a role that
  cannot use a page does not see it in navigation.

## Resolutions and accessibility

- Must remain usable at 1366×768, 1920×1080 and 2560×1440
  without horizontal page scroll (tables may scroll inside
  their own container).
- Keyboard reachable controls with visible focus, sufficient
  contrast for text and status chips, status never conveyed by
  colour alone (the status word is always present).
- Screenshot verification at the three resolutions is part of
  the Enterprise Twin cycle; until then, contract tests pin
  pages, routes, empty states and escaping.

## Current state

The Validation page (campaigns, controls, gaps, simulations,
comparison, assessment, approval-gated autonomous validation)
and the Detection rule-lifecycle section follow these standards:
grouped navigation, design tokens, dense tables with filter,
status chips with words, source/mode/freshness note, honest
empty and unavailable states. Older pages predate the grouped
navigation and token pass and are brought up to standard in the
Enterprise Twin cycle; do not add new violations meanwhile.
