# Prisma AIRS AI Gateway Lab

A single-page test console for the **Prisma AIRS AI Gateway (on-prem Docker)** from the *Prisma AIRS Workshop 1.0* hands-on guide. It uses Palo Alto Networks branding (logo, orange and charcoal), with a sidebar that organizes the tests by topic: Get started, Security tests, Performance, Model routing, Tools. Each topic page shows what the test demonstrates, the expected result and where to verify it in Strata Cloud Manager. It replaces the guide's curl tests with buttons:

- **Security tests:** a full-suite summary page plus one page per topic: prompt injection, jailbreak, toxic content, sensitive data, malicious URL, malicious code and a false-positive check (20 tests). Each test shows a blocked/flagged/allowed badge and checks the result against the expected outcome, and the sidebar shows the score for each topic.
- **Cache:** simple and semantic modes, showing MISS → HIT and the latency gain.
- **Cost control:** a budget burn test that runs until the gateway returns HTTP 412, with a live meter against your budget and the next reset time; a rate-limit burst test that shows which requests got HTTP 429; and a spend tracker with tokens and estimated cost by model and area, cache savings and requests stopped before reaching the model.
- **Model routing:** model comparison (now with estimated cost), fallback, weighted load balancing, conditional routing on metadata, retries and timeout.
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

## Configure cost control in Strata Cloud Manager

Limits are set per **workspace**: **AI Security > AI Gateway > Workspace Control > Default Workspace > Budget Allocation**.

**Add Rate Limit** (toggle on)
- Type **Request**, **Set Rate Limit** `5`, unit **Requests/Minute**. A burst of 10 in the lab shows 5 accepted and 5 rejected with HTTP 429.
- Type **Token** limits tokens per window instead of calls.

**Add Budget** (toggle on)
- **Tokens** (or **Cost** for USD).
- **Token Limit** and **Alert Threshold**: the alert is sent when usage passes the threshold, and requests get HTTP 412 once the limit is reached.
- **Periodic Reset**: either a periodic reset with **Periodic Reset in Days**, or **No Periodic Reset** with **Set Next Usage Reset At** as a one-off reset time.
- **Current Usage** (refresh icon) shows the live counter. Show it next to the lab's meter.
- Click **Update**.

Two ways to run the budget demo:

1. **Live switch (recommended, works with a tiny limit such as 100 tokens):** keep **Add Budget** off during the security, cache and routing demos. Before the budget demo, turn it on with Token Limit `100`, Alert Threshold `50`, click **Update**, then run **Cost control > Budget limit > Start burn test**. The first request passes and the next ones get HTTP 412. Afterwards, turn Add Budget off, or raise the limit.
2. **Always on:** Token Limit `2000`, Alert Threshold `1000`, Periodic Reset every `1` day. The burn test (400 output tokens per request) reaches 412 after about 5 requests, and the workspace recovers on its own the next day.

Enter the same values on the lab's Budget limit and Rate limit pages so the meters, the alert marker and the reset countdown match.

Tips:
- The limits apply to the **whole workspace**, so every test in the lab counts, and so does anyone else sharing the workspace. With 100 tokens and No Periodic Reset, two ordinary requests use up the budget, and everything else then returns HTTP 412.
- If **Set Next Usage Reset At** is already in the past, it doesn't unblock anything later. Set a future time, or raise the limit.
- SCM's token accounting can differ from the token counts the model reports. Treat **Current Usage** as the reference and the lab's meter as an estimate.
- The spend tracker's prices are example values. Replace them with your provider's current prices.
- Verify in **AI Gateway > Observability > Logs**: you'll see the 412 and 429 events.

## Notes

- HTTP `412` means the workspace budget is used up. HTTP `429` means the rate limit was reached.

- HTTP `446` means the guardrail denied the request (the *Deny on Failure* setting from guide step 4.4). HTTP `246` means it was flagged but allowed.
- Cache and routing tests send their own `x-portkey-config`, which can replace the default config attached to your key. Fill in **Guardrail ID** so the page adds `input_guardrails` to those configs and AIRS keeps scanning.
- If the gateway rejects the routing configs, switch **Target style** in Settings (`provider: "@slug"` plus model, or `model: "@slug/model"`). All configs can be edited before sending.
- The DLP, URL and code tests are only blocked if you turn those detections on in your AI Runtime security profile. The workshop profile only enables prompt injection and toxic content.
- Test data is fake: standard test card numbers, the AWS example keys, the PANW URL-filtering test pages and a TEST-NET IP address.
