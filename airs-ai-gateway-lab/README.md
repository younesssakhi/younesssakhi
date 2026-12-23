# Prisma AIRS AI Gateway Lab

A single-page demo console for the **Prisma AIRS AI Gateway (on-prem Docker)** from the *Prisma AIRS Workshop 1.0* hands-on guide, with Palo Alto Networks branding. It replaces the guide's curl tests with buttons and tells one demo story in four acts:

| Act | Pages | What it shows |
|---|---|---|
| **1 · Protect** | All security tests, then one page per topic (prompt injection, jailbreak, toxic content, sensitive data, malicious URL, malicious code, false-positive check) | Attacks stop at the gateway (HTTP 446), normal questions still work |
| **2 · Save** | Response cache | Repeated questions answered in milliseconds at zero model cost (MISS → HIT) |
| **3 · Route** | Fallback, Routing by signal, Load balancing, Retries and timeout, Compare models | The app keeps working when a model fails, and each request goes to the right model |
| **4 · Control cost** | Rate limit, Budget limit, Spend tracker | Runaway usage is capped (HTTP 429, HTTP 412) and every call is metered |

Every demo page starts with a **scenario card**: an animated GIF of the flow, the goal in one sentence, the steps to click, what you should see and a line to say. Technical details (headers, config modes, where to verify in SCM) are one click away. The **Demo run sheet** page gives the order, timings, an SCM checklist and what to do after the demo.

Also included: copy as curl / PowerShell on every test, a playground, a request log with JSON export, and, on each cache and routing page, a **Copy JSON for SCM** button and a **Saved config ID** field to run the same test from a config saved in SCM.

## Run it

Prerequisite: the gateway from guide section 3.3 is running on `http://localhost:8787`.

**Option 1, open the file directly:** double-click `airs-gateway-lab.html`, then on the **Connect** page enter your AI Gateway API key, your slug and your Guardrail ID.

**Option 2, through the local proxy:** use this if Option 1 shows CORS errors, or if cache and routing headers show "not exposed".

```bash
python3 serve.py          # then open http://localhost:8790
```

`serve.py` uses only the Python standard library. It serves the page and forwards `/v1/*` to the gateway with CORS headers added. On Windows, run it in Ubuntu (WSL) or PowerShell with `py serve.py`.

The page is one self-contained file: the GIFs are embedded in it. The same GIFs are in `gifs/` for slides.

## Configure Strata Cloud Manager for the demo

### 1. Guardrail (Act 1)

AI Runtime security profile with **prompt injection** and **toxic content** set to Block, attached to the API key's config as in guide section 4. Turn on **sensitive data**, **malicious URL** and **malicious code** too if you show those pages. Put the **Guardrail ID** on the lab's Connect page: the lab adds it to every cache and routing config, so those tests stay protected.

### 2. Saved configs for cache and routing (Acts 2 and 3)

The lab can send each config inline, or use a config saved in SCM. Saving them in SCM is the better demo: the logic lives in the gateway, not in the app.

1. **AI Security > AI Gateway > Policies & Profiles > Configuration**, click **Add Configuration**.
2. **Configuration Name**: `lab-cache`, `lab-fallback`, `lab-signal-routing` or `lab-load-balancing`.
3. On the matching lab page, click **Copy JSON for SCM** and paste it into the **JSON editor**.
4. **Save**, then **Commit**. Copy the ID (starts with `pc-`). The gateway syncs it within about a minute.
5. Paste the ID into **Saved config ID** on the lab page and run the test.
6. Optional: to apply a config to every request of an app, edit the key under **AI Gateway > API Keys** and pick it as **Default Config**. It replaces the key's current default config, so keep the guardrail in it. **Block Inline Configurations** (AI Gateway settings) then stops apps from overriding it; the lab's inline tests would then fail, so use saved IDs.

What each config does:

- **lab-cache**: your key's default config plus a cache block, for example `{"cache": {"mode": "simple", "max_age": 300}, "input_guardrails": ["pg-..."]}`. No targets: the model comes from each request. Run 1 goes to the model; later identical (or, in semantic mode, similar) questions are served from the cache. Cache hits show in Observability > Logs (filter on Config Status).
- **lab-fallback**: `strategy.mode = fallback` with a primary and a backup target. The lab's primary is broken on purpose so the backup answers. For real outages there is also a per-integration **Fallback Model** (LLM integration > workspace row > **Model Provisioning**), used when the provider returns 429 or 503.
- **lab-signal-routing**: `strategy.mode = conditional`. The app sends signals in `x-portkey-metadata` (`{"tier": "premium", "task": "chat"}`); rules send `tier = premium` or `task = reasoning` to the premium model, everything else to the standard model. Change the rules in SCM and routing changes without touching the app.
- **lab-load-balancing**: `strategy.mode = loadbalance` with weights 0.7 / 0.3.

**If the gateway ignores a saved config** (cache status `DISABLED`, or the log in Observability shows the key's default config instead of your `pc-` ID): with Block Inline Configurations on, the API key's default config can take precedence. Create one API key per scenario (**AI Gateway > API Keys > Add API Key**, same workspace, **Default Config** = the saved config) and paste it into **API key for this test** on that page. Your main key keeps the guardrail config.

**One API key for everything:** turn off **Block Inline Configurations** (AI Gateway settings) and rerun with the saved `pc-` IDs. If the log still shows the key's default config, remove the **Default Config** from the key and put the guardrail config's `pc-` ID in **Config for tests that don't send their own** (Connect > Advanced settings): security and cost tests then send it, and cache and routing tests send their own.

Saved config IDs (`pc-…`) are sent in the `x-portkey-config` header. The AIRS gateway ignores a `config` field in the request body. The most reliable setup is one API key per scenario whose **Config** is that scenario's saved config: the gateway always applies a key's own config.

If the gateway rejects a config, try the other **Target style** or **Send configs as** (header or request body) in the Connect page's Advanced settings.

### 3. Limits (Act 4)

**AI Security > AI Gateway > Workspace Control > Default Workspace > Budget Allocation**:

| Field | Value | Why |
|---|---|---|
| Add Rate Limit | On, **Request**, **25 Requests/Minute** | Above the 20-request security suite, so it doesn't interfere; a burst of 30 shows 25 accepted and 5 refused with HTTP 429 (about 900 tokens) |
| Add Budget | On, **Tokens** | |
| Token Limit | **6000** | About 3,000 tokens are used by Acts 1 to 3 and the rate burst; the burn test then hits HTTP 412 on request 3 or 4 |
| Alert Threshold | **3000** | The alert fires just as you start the budget demo |
| Periodic Reset | **Daily** | Once demoed, the budget blocks the workspace until the reset; weekly would block it for days |

Enter the same values on the lab's Budget limit and Rate limit pages so the meters match. Rehearse once, read **Current Usage**, and set the Token Limit to that number plus about 3,000. Verify the 412 and 429 events in **AI Gateway > Observability > Logs**.

All token figures are estimates, based on short answers. Reasoning models such as gemini-3.5-flash also spend reasoning tokens (about 500 per answer in testing), so a request can cost about 600 tokens: raise the Token Limit accordingly, or use gemini-3.5-flash-lite for the demo. SCM's **Current Usage** is the reference.

## Regenerate the GIFs

```bash
pip install pillow
python3 tools/make_gifs.py        # writes gifs/*.gif (or: make_gifs.py cache fallback)
python3 tools/embed_gifs.py       # embeds them into airs-gateway-lab.html
```

## Notes

- HTTP `446`: the guardrail denied the request (*Deny on Failure*, guide step 4.4). HTTP `246`: flagged but allowed. HTTP `412`: workspace budget used up. HTTP `429`: rate limit reached.
- A config sent with a request replaces the key's default config. That's why every lab config names its own target and includes the Guardrail ID.
- If a cache test fails, the page shows the gateway's message. With a saved `pc-` ID it tries the ID as a header and as a body field and lists what to change in SCM. With Block Inline Configurations on, a banner says so and only saved IDs work.
- The DLP, URL and code tests are only blocked if those detections are on in your AI Runtime security profile.
- Test data is fake: standard test card numbers, the AWS example keys, the PANW URL-filtering test pages and a TEST-NET IP address.
- SCM menu labels follow the Prisma AIRS AI Gateway docs (Americas region) and can differ slightly between releases.
