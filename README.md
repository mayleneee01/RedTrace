# RedTrace • Attack Chain

Analyze Sysmon and Windows Security logs with 24 YAML rules and a bundled Enterprise ATT&CK v20.2 catalog. The initial workspace contains no events. By default the server processes uploads in memory and does not save reports. Reloading the page clears the current view.

## Run locally

Use Python 3.13 and Node 22.12 or later. In the project directory run the following commands.

~~~bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
npm ci
npm run build
.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8173
~~~

Open http://127.0.0.1:8173/ and select **Choose file**. Stop the server with Ctrl+C. Serve the FastAPI application for RedTrace.

## Deployment

The deployment archive includes web/dist. Skip the npm steps when running the prebuilt version. Use a Python host with an HTTPS reverse proxy on the same machine. Set REDTRACE_HOST to the public hostname without a scheme or path. Forward the original Host and X-Forwarded-Proto from the trusted loopback proxy. Route the whole origin to the loopback server. Serve only the application, never the project directory. Static hosting alone cannot run the API.

Keep REDTRACE_STORE unset. Enabling REDTRACE_STORE=1 is for single-user local use only. It stores one shared report with raw events in data/latest.db. The app has no login. Restrict access at the proxy, limit requests and avoid logging uploaded content or filenames. Uploads reach the Python server. Use approved, sanitized logs only.

## Input

Choose UTF-8 CSV with a header or JSON containing an object, array, events array or newline-delimited objects. Maximum 5 MiB and 5,000 events. Each event requires EventID and an ISO timestamp such as UtcTime or TimeCreated. Timestamps without offsets are interpreted as UTC. Optional fields include Computer, User, Image, CommandLine, ProcessGuid, ParentProcessGuid, SourceIp and DestinationIp. A malformed event rejects the upload. Binary EVTX is unsupported.

## Review

Attack Chain groups techniques by host and first occurrence. The first catalog tactic determines the column. Solid links require matching process GUIDs. Dashed links indicate inferred sequence. Neither establishes malicious intent. Select a node and supporting event for evidence, rule conditions, confidence and detection guidance. Timeline includes unmapped events unless Hide noise is enabled. An unmatched event may still matter. Process tree uses host and GUID with PID fallback, which can be ambiguous after PID reuse. Filter to at most 600 process nodes. Markdown and JSON exports cover all events, omit raw objects and may still contain sensitive fields.

## Development

The repository includes test fixtures excluded from deployment. Run .venv/bin/python -m pytest -q and node tests/browser.mjs after building. Set CHROMIUM if the executable differs from /usr/bin/chromium. The browser test uses a temporary server on loopback port 8195.

The curated OTRF APT29 Day 1 metadata fixture contains 271 records from SCRANTON and NASHUA between 02:55 and 03:19 UTC on 2 May 2020. It omits command lines. The default rules match 30 records across four tactics. This is a regression fixture, not an accuracy benchmark. Source and license information is in samples/OTRF-LICENSE.txt and https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29/day1.

Enterprise ATT&CK is bundled from https://github.com/mitre-attack/attack-stix-data under data/MITRE-LICENSE.txt.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

## License

RedTrace's original code is licensed under the [MIT License](LICENSE). Third-party dependencies, Lucide icons, MITRE ATT&CK content and OTRF fixtures retain their respective licenses.
