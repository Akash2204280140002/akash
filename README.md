# Agentic AI Cyber Security & Threat Hunting UI

This repository now contains a complete browser-based user interface for an **Agentic AI Cyber Security and Threat Hunting** command center.

## What is included

- **Mission control dashboard** with security KPIs
- **Live threat feed** with severity filtering
- **Agent swarm status** cards for autonomous defenders
- **Threat hunt workspace** with query input and playbook loading
- **MITRE ATT&CK coverage snapshot**
- **Incident queue** with assign/contain/review actions
- **Autonomous command log** of simulated operations

## Files

- `index.html` - dashboard structure
- `styles.css` - cyber-themed responsive styling
- `app.js` - UI interactivity and threat-hunting simulation logic

## Run locally

Because this is a static web UI, you can open it directly:

1. Open `index.html` in your browser

Or serve it from a local HTTP server:

```bash
python3 -m http.server 8080
```

Then visit: `http://localhost:8080`

## Notes

- The current data is mocked for demonstration.
- The UI is ready to be connected to real threat intelligence and SOC backends.