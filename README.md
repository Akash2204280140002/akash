# Agentic AI Cyber Security Platform UI

A responsive front-end dashboard for **Threat Hunting** and **Real Environment Analysis**, designed for SOC workflows and autonomous AI-assisted investigations.

## What this UI includes

- Dark, cyber-style operations dashboard
- KPI cards for active hunts, alert pressure, confidence, and response SLA
- Live threat pressure chart (canvas-based)
- Priority alert queue with **severity filters**
- Live hunt feed with rotating runtime updates
- Agentic AI orchestrator view with multi-agent progress states
- Threat hunt query lab section (AI-assisted workflow)
- Environment risk snapshot for real-world infrastructure posture

## Files

- `index.html` - Main dashboard markup
- `styles.css` - Layout, visual system, responsive styling
- `app.js` - Client-side interactivity (chart, filters, feed, toasts)

## Run locally

No build tools are required.

1. Open `index.html` in a browser, or
2. Serve it with a simple static server:

```bash
python3 -m http.server 8080
```

Then visit: `http://localhost:8080`

## Notes

- Data in alerts/feed/chart is demo data and can be replaced with API-driven telemetry.
- This UI is ready to be integrated into a larger React/Vue/Angular front-end if needed.