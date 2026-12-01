# Prisma AIRS AI Gateway Lab

A single-page test console for the **Prisma AIRS AI Gateway (on-prem Docker)** from the *Prisma AIRS Workshop 1.0* hands-on guide. It uses Palo Alto Networks branding (logo, orange and charcoal), with a sidebar that organizes the tests by topic: Get started, Security tests, Performance, Model routing, Tools. Each topic page shows what the test demonstrates, the expected result and where to verify it in Strata Cloud Manager. It replaces the guide's curl tests with buttons:

- **Security tests:** a full-suite summary page plus one page per topic: prompt injection, jailbreak, toxic content, sensitive data, malicious URL, malicious code and a false-positive check (20 tests). Each test shows a blocked/flagged/allowed badge and checks the result against the expected outcome, and the sidebar shows the score for each topic.
- **Cache:** simple and semantic modes, showing MISS → HIT and the latency gain.
- **Model routing:** model comparison, fallback, weighted load balancing, conditional routing on metadata, retries and timeout.
- **Playground and request log:** send any request, then export the log to JSON.
- **Copy as curl / PowerShell** on every test, matching the guide's Option A and Option B.

## Run it

Prerequisite: the gateway from guide section 3.3 is running on `http://localhost:8787`.

**Option 1, open the file directly:** double-click `airs-gateway-lab.html`, open **Settings**, and enter your AI Gateway API key, your slug and (optionally) your Guardrail ID.

**Option 2, through the local proxy:** use this if Option 1 shows CORS errors, or if cache and routing headers show "not exposed".

```bash
python3 serve.py          # then open http://localhost:8790
```

`serve.py` uses only the Python standard library. It serves the page and forwards `/v1/*` to the gateway with CORS headers added. On Windows, run it in Ubuntu (WSL) or PowerShell with `py serve.py`.

## Notes

- HTTP `446` means the guardrail denied the request (the *Deny on Failure* setting from guide step 4.4). HTTP `246` means it was flagged but allowed.
- Cache and routing tests send their own `x-portkey-config`, which can replace the default config attached to your key. Fill in **Guardrail ID** so the page adds `input_guardrails` to those configs and AIRS keeps scanning.
- If the gateway rejects the routing configs, switch **Target style** in Settings (`provider: "@slug"` plus model, or `model: "@slug/model"`). All configs can be edited before sending.
- The DLP, URL and code tests are only blocked if you turn those detections on in your AI Runtime security profile. The workshop profile only enables prompt injection and toxic content.
- Test data is fake: standard test card numbers, the AWS example keys, the PANW URL-filtering test pages and a TEST-NET IP address.
