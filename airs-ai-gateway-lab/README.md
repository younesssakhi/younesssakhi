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

Budget and rate limits are set per **workspace** on the **LLM integration** (Americas region). Recommended demo values:

1. Go to **AI Security > AI Gateway > Integrations** and open the Google integration you created in guide section 3.1 (its slug is the one you use in the lab).
2. Select the **Default Workspace** row (the workspace your AI Gateway API key belongs to).
3. **Budget limit:**
   - **Budget Type:** `Tokens`. This is easier to show live than USD; the minimum is 100 tokens, or $1 for USD.
   - **Budget amount:** `2000`. With the lab's default burn test (400 output tokens per request), this triggers HTTP 412 after about 5 requests.
   - **Reset Period:** `Daily`. The workspace unblocks at 00:00 UTC. Avoid `No Reset` for a demo: it blocks the workspace until you raise the budget.
4. **Rate limits:**
   - **Requests Per Minute:** `5`. The lab's burst of 10 requests shows 5 accepted and 5 rejected with HTTP 429.
   - **Requests Per Day:** `200`.
5. Save the integration.
6. In the lab, open **Cost control > Budget limit** and **Rate limit** and enter the same values, so the meters match.
7. Verify in **AI Gateway > Observability > Logs**: you'll see budget consumption plus the 412 and 429 events.

Tips:
- The limits apply to the **whole workspace**, so every test in the lab counts against them, and so does anyone else sharing the workspace. Run the security, cache and routing demos first and the budget demo last. Then raise the budget, or wait for the reset.
- For a demo that doesn't block your main workspace, use a separate workspace with its own API key, if your tenant lets you create one.
- SCM's token accounting can differ from the token counts the model reports. Treat SCM as the reference and the lab's meter as an estimate.
- The spend tracker's prices are example values. Replace them with your provider's current prices.
- Budgets per API key, user or model are configured through the AI Gateway Admin API (see the Budget Limits tab under Policies & Profiles). That is not covered in this lab.

## Notes

- HTTP `412` means the workspace budget is used up. HTTP `429` means the rate limit was reached.

- HTTP `446` means the guardrail denied the request (the *Deny on Failure* setting from guide step 4.4). HTTP `246` means it was flagged but allowed.
- Cache and routing tests send their own `x-portkey-config`, which can replace the default config attached to your key. Fill in **Guardrail ID** so the page adds `input_guardrails` to those configs and AIRS keeps scanning.
- If the gateway rejects the routing configs, switch **Target style** in Settings (`provider: "@slug"` plus model, or `model: "@slug/model"`). All configs can be edited before sending.
- The DLP, URL and code tests are only blocked if you turn those detections on in your AI Runtime security profile. The workshop profile only enables prompt injection and toxic content.
- Test data is fake: standard test card numbers, the AWS example keys, the PANW URL-filtering test pages and a TEST-NET IP address.
