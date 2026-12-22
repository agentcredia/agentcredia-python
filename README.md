<p align="center">
  <a href="https://www.agentcredia.com/?utm_source=sdk_readme&utm_medium=referral&utm_campaign=python&utm_content=logo">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://www.agentcredia.com/logo/agentcredia-logo-dark-mode.svg">
      <img alt="AgentCredia" src="https://www.agentcredia.com/logo/agentcredia-logo.svg" width="280">
    </picture>
  </a>
</p>

<h1 align="center">AgentCredia for Python: AI agent and bot detection for FastAPI, Flask and Django</h1>

<p align="center"><strong>Proof of Actor by AgentCredia.</strong> Know who's using your app. Decide what happens next.</p>

<p align="center">
  <a href="https://pypi.org/project/agentcredia/"><img alt="PyPI" src="https://img.shields.io/pypi/v/agentcredia"></a>
  <a href="https://pypi.org/project/agentcredia/"><img alt="Python versions" src="https://img.shields.io/pypi/pyversions/agentcredia"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <a href="https://app.agentcredia.com/signup?utm_source=sdk_readme&utm_medium=referral&utm_campaign=python&utm_content=badge"><img alt="Status: Public Beta" src="https://img.shields.io/badge/status-public%20beta-0052FF"></a>
</p>

<p align="center">
  <a href="https://www.agentcredia.com/?utm_source=sdk_readme&utm_medium=referral&utm_campaign=python&utm_content=nav"><strong>Website</strong></a> &middot;
  <a href="https://docs.agentcredia.com/docs/quickstart-fastapi"><strong>Quickstart</strong></a> &middot;
  <a href="https://docs.agentcredia.com/docs/quickstarts"><strong>Docs</strong></a> &middot;
  <a href="https://app.agentcredia.com/signup?utm_source=sdk_readme&utm_medium=referral&utm_campaign=python&utm_content=nav"><strong>Start free</strong></a> &middot;
  <a href="https://www.agentcredia.com/agent-bot-directory/"><strong>Agent &amp; Bot Directory</strong></a> &middot;
  <a href="https://discord.gg/ZsAqmjP6Yv"><strong>Discord</strong></a>
</p>

`agentcredia` is the Python server SDK for **Proof of Actor by AgentCredia**. Add it to a FastAPI, Flask or Django app (or any ASGI or WSGI app) and see which requests come from people, people working with AI, AI agents, crawlers and bots, with the evidence behind each result. Then decide, route by route, what your app does about it. Proof of Actor is in **Public Beta** with self-serve signup and a free plan.

## What is AgentCredia?

AgentCredia builds **Proof of Actor**, actor intelligence for SaaS apps, websites, APIs and MCP servers. Your app already serves people, people working with AI assistants and autonomous AI agents through the same pages, endpoints and tools. A login tells you which account is signed in. It does not tell you who, or what, is acting right now.

Proof of Actor classifies each interaction into one of five classes from the evidence available, shows you that evidence, and lets your own code decide what happens next:

- **Detect.** Gather actor signals from your server, your pages and verified agent identities, such as a request signature that validates against a published key ([Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/documents/), HTTP Message Signatures).
- **Understand.** See human, AI-assisted, AI agent, crawler and Unassigned traffic by route, workflow and time, with the evidence behind every result.
- **Route.** Write per-route policies (allow, adapt, challenge, review or rate-limit), preview them on real traffic, and enforce only when your team confirms.

Installing it changes nothing in your app. It observes first, and your policies act only on the routes you choose.

## Who is using your app? Five answers, each with its evidence

| Actor class    | What it means                                                                                                                               |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| **Human**      | The evidence fits a person using a browser, with no sign of automation.                                                                     |
| **Human + AI** | AI assistance was declared, or detected by an integration that can observe it.                                                              |
| **Agent**      | Automated or AI agent traffic, backed by a verified identity or a clearly labeled inference.                                                |
| **Crawler**    | A named client collecting or checking pages on its operator's schedule: a search crawler, an AI training crawler, an SEO tool or a monitor. |
| **Unassigned** | The evidence does not support a class, so none is guessed. Unassigned is a result, not a suspicion.                                         |

Every result also names its **evidence basis**: _Verified_ (a check passed, and the result names it), _Declared_ (the actor or your app said so) or _Inferred_ (drawn from behavior and context). You always know how much a result rests on. More on [how it works](https://docs.agentcredia.com/docs/how-it-works) and on [what a result says](https://docs.agentcredia.com/docs/what-a-result-says).

## Built for the teams that run the app

| Use case                                                                  | What you get                                                                                                                                                   |
| ------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [SaaS apps](https://www.agentcredia.com/use-cases/saas-apps/)             | See how each workflow is really used, give each actor the right experience, and add review to sensitive account changes without treating every agent as abuse. |
| [Websites](https://www.agentcredia.com/use-cases/websites/)               | Know which visitors are people and which are AI agents, crawlers or bots, and which pages each one reads.                                                      |
| [APIs](https://www.agentcredia.com/use-cases/apis/)                       | Separate the agent's identity from the API key it uses. Allow low-risk calls and ask for more on high-impact ones.                                             |
| [MCP servers](https://www.agentcredia.com/use-cases/mcp-servers/)         | Classify every MCP tool call and set tool-level policies by impact, separate from the credential that authorizes the call.                                     |
| [Mobile app backends](https://www.agentcredia.com/use-cases/mobile-apps/) | Know what is calling your mobile app's backend, with per-endpoint policies.                                                                                    |

## 510+ AI agents and bots, catalogued

The public [AgentCredia Agent & Bot Directory](https://www.agentcredia.com/agent-bot-directory/) catalogs more than 510 AI agents, crawlers and bots across 15 categories: AI agents, AI assistants, AI browsers, AI crawlers, AI search, browser automation, search crawlers, SEO tools, scraping, monitoring, security, advertising, ecommerce, aggregators and more. Each entry names its operator and how it can be identified. Look up what is visiting your site, then see it in your own traffic with Proof of Actor.

## Integrations

| Your stack                                           | Integration                         | Get started                                                                                                                                                                                                                                                                  |
| ---------------------------------------------------- | ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Python: FastAPI, Flask, Django, any ASGI or WSGI app | `agentcredia` on PyPI               | [agentcredia-python](https://github.com/agentcredia/agentcredia-python) &middot; [FastAPI](https://docs.agentcredia.com/docs/quickstart-fastapi), [Flask](https://docs.agentcredia.com/docs/quickstart-flask), [Django](https://docs.agentcredia.com/docs/quickstart-django) |
| Node.js and Express                                  | `@agentcredia/server` on npm        | [agentcredia-js](https://github.com/agentcredia/agentcredia-js) &middot; [Express quickstart](https://docs.agentcredia.com/docs/quickstart-express)                                                                                                                          |
| Next.js                                              | `@agentcredia/server`               | [Next.js quickstart](https://docs.agentcredia.com/docs/quickstart-nextjs)                                                                                                                                                                                                    |
| Vercel                                               | `@agentcredia/server`               | [Vercel quickstart](https://docs.agentcredia.com/docs/quickstart-vercel)                                                                                                                                                                                                     |
| Cloudflare Workers                                   | `@agentcredia/server`               | [Cloudflare Workers quickstart](https://docs.agentcredia.com/docs/quickstart-cloudflare-workers)                                                                                                                                                                             |
| MCP servers                                          | `@agentcredia/server`               | [MCP server quickstart](https://docs.agentcredia.com/docs/quickstart-mcp-server)                                                                                                                                                                                             |
| Any website, React, Vue, Nuxt, Angular, Svelte       | `@agentcredia/tag`, the browser tag | [Browser tag quickstart](https://docs.agentcredia.com/docs/quickstart-browser-tag) &middot; [framework recipes](https://docs.agentcredia.com/docs/recipe-browser-frameworks)                                                                                                 |
| Go, Ruby, PHP or any other stack                     | The HTTP API (OpenAPI 3.1)          | [HTTP API](https://docs.agentcredia.com/docs/http-api) &middot; [Go](https://docs.agentcredia.com/docs/recipe-go), [Ruby](https://docs.agentcredia.com/docs/recipe-ruby), [PHP](https://docs.agentcredia.com/docs/recipe-php)                                                |

Pair a server SDK with the browser tag for the strongest evidence: the server sees every request, and the tag sees what only a browser can show.

## Quickstart

1. [Sign up free](https://app.agentcredia.com/signup?utm_source=sdk_readme&utm_medium=referral&utm_campaign=python&utm_content=quickstart), add your app, and copy its two keys from the Integrations page.
2. Install the SDK (Python 3.11 or later, one dependency):

   ```sh
   pip install agentcredia
   ```

3. Set `AGENTCREDIA_SECRET_KEY` (`ac_sk_...`) and `AGENTCREDIA_SOURCE_KEY` (`ac_pk_...`) in your server's environment, and add it to your app. With FastAPI:

   ```python
   from fastapi import FastAPI
   from agentcredia.fastapi import AgentCredia

   app = FastAPI()
   agentcredia = AgentCredia(app)
   ```

Your app's traffic shows up in the AgentCredia dashboard, classified, with its evidence. When you are ready, set `policies=True` and enforce a route (see [Enforcing a route](#enforcing-a-route) below). Step-by-step guides: [FastAPI](https://docs.agentcredia.com/docs/quickstart-fastapi), [Flask](https://docs.agentcredia.com/docs/quickstart-flask), [Django](https://docs.agentcredia.com/docs/quickstart-django).

## Pricing

Detect, Understand and Route are included on every plan.

| Plan           | Price                            | Tracked visitors                       |
| -------------- | -------------------------------- | -------------------------------------- |
| **Free**       | $0, free forever, no card needed | Up to 1,000 a month                    |
| **Pro**        | $99 a month, or $990 a year      | 20,000 a month, more in packs of 1,000 |
| **Enterprise** | Custom                           | Custom, annual contracts               |

[Start free](https://app.agentcredia.com/signup?utm_source=sdk_readme&utm_medium=referral&utm_campaign=python&utm_content=pricing) or see the [full pricing](https://www.agentcredia.com/pricing/?utm_source=sdk_readme&utm_medium=referral&utm_campaign=python&utm_content=pricing).

## FAQ

**Is AgentCredia a bot blocker or a CAPTCHA?**
No. Many AI agents are legitimate users of your app. Proof of Actor classifies and explains each interaction, and your app decides: allow, adapt, challenge, review or rate-limit. Blocking is one choice among several, and it is always yours.

**Will it slow down my app?**
No. The server SDK sends each request's facts in the background, after your response has gone out. Only a route you choose to enforce asks for a decision, within a time limit you set. The browser tag loads async and never holds up rendering, navigation or a form.

**What data leaves my server?**
The server SDKs send only the facts a check needs, such as the path and selected headers: never a cookie, an `Authorization` header, an API key, a token or a session. The browser tag sends counts, flags and classes: never what is typed or a field's value. Each SDK's reference lists exactly what is sent, and what never is.

**What if AgentCredia cannot be reached?**
A route that does not enforce never waits. On a route that enforces, the failure setting you chose applies: go ahead, or your fallback.

**Does it replace Cloudflare, bot management or my analytics?**
It works alongside them. Edge tools act before your app, and analytics count sessions. Proof of Actor works inside your app, per route and per workflow, and gives your own code an evidence-backed result to act on.

**Does it identify the person behind a request?**
No. It does no identity checks, KYC or biometrics. It classifies the interaction, not the person or the account. See the [Trust Center](https://www.agentcredia.com/trust/).

## Links

- Website: [agentcredia.com](https://www.agentcredia.com/?utm_source=sdk_readme&utm_medium=referral&utm_campaign=python&utm_content=links)
- Sign up free: [app.agentcredia.com/signup](https://app.agentcredia.com/signup?utm_source=sdk_readme&utm_medium=referral&utm_campaign=python&utm_content=links)
- Developer docs: [docs.agentcredia.com](https://docs.agentcredia.com/docs/quickstarts)
- Agent & Bot Directory: [agentcredia.com/agent-bot-directory](https://www.agentcredia.com/agent-bot-directory/)
- Guides and glossary: [agentcredia.com/learn](https://www.agentcredia.com/learn/)
- Community: [Discord](https://discord.gg/ZsAqmjP6Yv), [r/AgentCredia](https://www.reddit.com/r/AgentCredia/), [X @agentcredia](https://x.com/agentcredia), [LinkedIn](https://www.linkedin.com/company/agentcredia/)
- Questions: hello@agentcredia.com

## Reference

The full reference for the `agentcredia` package.

The Python server SDK for AgentCredia's Proof of Actor. It sends each chosen request's facts to AgentCredia in the background, after the response, and on a route you set to enforce it asks for the decision your policies give.

Python 3.11 or later. One dependency: `cryptography`, to check the signature on the result the browser tag carries.

### Install

```sh
pip install agentcredia
```

Set two environment variables, from your app's Integrations page:

- `AGENTCREDIA_SECRET_KEY`: your secret key (`ac_sk_...`). Keep it on your server.
- `AGENTCREDIA_SOURCE_KEY`: the source key (`ac_pk_...`) of the source this server sends as.

The SDK refuses to start when either is missing or malformed, and never prints a key.

### FastAPI

```python
from fastapi import Depends, FastAPI, Request
from agentcredia.fastapi import AgentCredia, decision_of

app = FastAPI()
agentcredia = AgentCredia(app, routes=["/api/*"], policies=True)

@app.post("/api/orders/{order_id}", dependencies=[Depends(agentcredia.enforce())])
async def place_order(order_id: str, request: Request):
    decision = decision_of(request)
    ...
```

Page requests (a `GET` or `HEAD` that accepts HTML) are reported by default, and `routes` adds the paths you name: exact paths, prefixes ending in `*`, or compiled patterns. Each request is named by the route FastAPI matched, such as `POST /api/orders/{order_id}`.

### Flask

```python
from flask import Flask
from agentcredia.flask import AgentCredia, decision_of

app = Flask(__name__)
agentcredia = AgentCredia(app, routes=["/api/*"], policies=True)

@app.post("/api/orders/<order_id>")
@agentcredia.enforce()
def place_order(order_id):
    decision = decision_of()
    ...
```

Each request is named by the rule Flask matched, such as `POST /api/orders/<order_id>`, and the decision is on `flask.g.agentcredia`.

### Django

In `settings.py`:

```python
MIDDLEWARE = ["agentcredia.django.AgentCrediaMiddleware", ...]
AGENTCREDIA = {"routes": ["/api/*"], "policies": True}
```

and on a view:

```python
from agentcredia.django import decision_of, enforce

@enforce()
def place_order(request, order_id):
    decision = decision_of(request)
    ...
```

Each request is named by the URL pattern Django resolved, such as `POST /api/orders/<str:order_id>`, and the decision is on `request.agentcredia`.

### Any ASGI or WSGI app

Any other ASGI app takes the middleware:

```python
from agentcredia import Client
from agentcredia.asgi import AgentCrediaMiddleware

app = AgentCrediaMiddleware(app, client=Client(routes=["/api/*"]))
```

and any WSGI app its own, which reports each request once its response has been sent:

```python
from agentcredia.wsgi import AgentCrediaWSGIMiddleware

app = AgentCrediaWSGIMiddleware(app, client=Client(routes=["/api/*"]))
```

### Your own identifiers, and your AI feature

Where your app knows who a request is from, say so. It makes the visitor count more accurate: the same person on several devices is one visitor, each account is its own visitor, and a visit that browses and then signs in is one. Set `identifier_secret` (at least 32 characters, kept the same over time and never committed): the account and session IDs are sent only as one-way codes made with it, never as themselves.

```python
client = Client(identifier_secret=os.environ["AGENTCREDIA_IDENTIFIER_SECRET"])
client.identify(incoming, account_id=user.id, session_id=session.id, request_id=request_id)
```

FastAPI: `agentcredia.identify(request, account_id=...)`. Flask: `agentcredia.identify(account_id=...)` inside the view. Django: `from agentcredia.django import identify` and `identify(request, account_id=...)`. Without `identifier_secret` only the request ID is sent.

When your own AI feature acted on a request, declare it: `declare(request, "Writing assistant")`, or with no name. It is recorded as declared by your app and changes no class.

### What is sent, and what never is

- The request's path, never its query string or fragment.
- The headers a check needs, exactly as received: `User-Agent`, `Accept`, the request signature headers, and the headers a signature covers.
- The other headers by which some listed clients name themselves. With their value: `From`, `X-Datadog-Origin`, `X-Requested-By`, `X-Lightcrawl-Crawler`, `X-Shieldmarc-Probe` and `X-Site-Qwality-Check` (at most 300 characters each). Only that the request carried them, never their value: `X-GT-Real-User-Agent`, `X-GT-ClientIP`, `X-InfraNest-Check`, `X-KPIKit-Probe`, `X-Sentinel-About`, `X-Sentinel-Abuse` and `X-Sentinel-Signature`. On our side one is kept only when it matches a pattern on our agent list, and then as the pattern it matched, not as it was sent; the rest are dropped before anything is stored. `From` can hold a person's email address: its value is never stored.
- Whether the request carried each of `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`, `Upgrade-Insecure-Requests` and `Accept-Language`, never their values, and the first language of `Accept-Language` as sent (such as `en-US`), which the record shows as the browser language. A browser sends these on every page load; a client that copies only a browser's `User-Agent` does not.
- If you set `tag_on_pages=True` (your pages' HTML carries the AgentCredia browser tag): that a page request was served the tag. A later request from the same client that the tag never reported can then be read as such.
- The connection's peer address and each forwarding header by name, as raw facts. Whether an address can be trusted is decided on our side, from the proxy layout you declare (`proxy=`).
- Never a header that may carry a credential (`Authorization`, `Cookie`, API keys, tokens, sessions), whatever names or covers it, and never what an identity proxy in front of your app wrote about the signed-in person (a signed assertion, `X-Forwarded-Email`, `X-Forwarded-User`, `X-Forwarded-Preferred-Username`, `X-Forwarded-Groups`, `Remote-User`). A caller's API key can be sent only as a one-way code (`caller_code=`).

Your request is never delayed by a send. Events wait in a bounded queue and go out in batches on the SDK's own thread; a send that fails is retried with backoff, and after several failures in a row the SDK stops sending for a while.

### Enforcing a route

Nothing enforces by default. A route enforces only when you set it to in Routes, and only on a route name the SDK reported. With `policies=True` the SDK keeps a copy of your policies and checks it every 30 seconds.

The enforcing step on a route (`agentcredia.enforce()` in FastAPI and Flask, `@enforce()` in Django) asks for the decision; in an async app it runs off the event loop:

- On a route that does not enforce, the answer is allow, at once, with nothing asked.
- With a result held for this visitor, the decision is made from the copy in memory.
- Otherwise the SDK asks within the route's own time (at most 2,000 ms). Without an answer in time, the route's failure setting applies: go ahead, or the fallback you chose.

The decision (in FastAPI on `request.state.agentcredia`) carries its action (allow, adapt, challenge, rate limit, review or block), how it was reached, and the policy that decided. Your code applies the action. The route's fallback is answered for you; with `enforce(apply=True)` a challenge, rate limit, review or block is too.

Outside FastAPI, `client.decide(request, "POST /api/orders/{order_id}")` returns the same decision, and `await client.adecide(...)` runs it off the event loop.

### Where results are held

A result the SDK has for a visitor is held for its 300 seconds, and a step-up the visitor passed for the rest of their session, in memory by default. With several processes or servers, hold them in your own Redis, through the client you already have, so every process reads the same visitor. The SDK takes no Redis package: you give it a function that sends one command.

```python
import os

import redis
from agentcredia import Client, redis_store

r = redis.Redis.from_url(os.environ["REDIS_URL"])
client = Client(store=redis_store(lambda args: r.execute_command(*args)))
```

With `redis.asyncio`, use `async_redis_store(lambda args: r.execute_command(*args))`. The SDK sends its commands on your event loop from its own threads, within `adecide` and the other `a`-calls (`aresult_for`, `ahold_result`, `aborrowed_for`, `areport_challenge`); a read is never made on the loop's own thread, so the loop never waits on the network.

Each store call has 50 ms. A store that fails or does not answer in time holds nothing, and the request is decided as if nothing were held. The keys are the Node SDK's, so a Node app and a Python app can share one Redis. `rate_limit(client.store, key, per_minute)` counts a key in a one-minute window, for a rate limit your code applies.

### Whether you applied it, and a step-up's outcome

Tell us what your app did with a decision, so the record keeps returned, applied and unreported apart:

```python
client.report_applied(decision.decision_id, True)          # or False: you did not apply it
client.report_challenge(incoming, "passed", decision.decision_id)   # or "failed", "abandoned"
```

A step-up the visitor passed is also held for the rest of their session, so a policy that asks whether one passed sees it. Each report waits in a bounded queue and goes out with your events on the SDK's own thread; a call never waits and never raises. FastAPI and Flask: `agentcredia.report_applied(...)` and `agentcredia.report_challenge(...)` (in FastAPI with the request first). Django: `report_applied` and `report_challenge(request, ...)` from `agentcredia.django`.

### A request's signature

An agent that signs its requests (Web Bot Auth) can be checked in your own process, with no call to us: `client.signatures(incoming)` verifies each signature on the request with the key sets your policy copy carries (`policies=True`), and answers the key directory and the key of each that verified, and how many did not. The SDK never fetches a key directory, so with no copy nothing verifies. It tells you who signed, not whether to trust them: that stays with your policies.

### The tag on your own site's path

The browser tag can load from a path on your own site and send to it, and this SDK serves that path:

```python
agentcredia = AgentCredia(app, tag_path="/_ac")
```

Then load the tag from `/_ac/tag/<version>/actor.js` with `data-collector="/_ac"` and `data-actor="/_ac"`; any path your site does not use will do. FastAPI and any ASGI app, Flask and any WSGI app, and Django's middleware all serve it, before your own routes. It serves the tag's files at `/_ac/tag/<version>/<file>`, for the tag's own file names only, fetched from AgentCredia's address off the event loop, held in memory and answered unchanged, so the published `integrity` value holds. Of the tag's sends, it accepts only a POST from your own pages on `/_ac/v1/events` and `/_ac/v1/result`, with a body no larger than a batch, and passes each one on with headers it sets itself: your secret key, a header that says the send is the browser's, the connection facts it sends for your own requests (so the visitor's address is checked as yours are, when you declare your `proxy` layout), and the browser's `User-Agent`, of which AgentCredia keeps only the browser and system families. It passes on nothing else the browser sent, and none of your cookies but the tag's own (`ac_...`). The result token comes back as an HttpOnly cookie on your site. When a visitor withdraws consent, the tag asks `/_ac/v1/clear-token`, which the SDK answers itself with the cookie expired, passing nothing on. These requests are never reported as your own.

### What the SDK counts of itself

The SDK counts the events the collector accepted, those it rejected, and those it dropped before sending, by reason (its queue full, an event too large, a send that failed after its tries, a refusal, a paused plan), and the decisions that failed for an error of its own (`decision_error` below; Integrations shows them for the source when above zero). It counts apart the events the collector answered `excluded`: those your company's own settings leave untracked (crawlers on the app or a domain, or an agent you stopped tracking), and prefetches (pages fetched in case they were opened next, sent with the browser tag's session and not signed). They are not an error and are never sent again (`client.stats.excluded`). It reports them with its events, and on its own at most once a minute, until the collector says it kept them. `client.stats` has the same numbers for this process.

### When something is wrong

Pass `on_problem` to be told, never with a key, an event or a body: `stopped` (the key does not work here; nothing more is sent), `paused` (your plan is paused), `breaker_open` (sends failed several times in a row; the SDK waits before trying again) and `decision_error` (the SDK met an error of its own before it read the route's settings: the request went on, on a fail-closed route too, and `client.stats.decision_errors` counts it).

### Deleting one visitor

When a person asks you to delete what was collected about them, ask for it from your server, with a secret key that has the visitor deletion access (never given by default):

```python
deletion = client.delete_visitor(account_id=user.id)          # or session_id=..., tag_session_id=...
later = client.visitor_deletion(deletion["id"])               # queued, running, done or failed
```

An account or session ID is sent only as the one-way code `identifier_secret` makes; the tag's session ID is its `ac_session` cookie. Both calls wait on the network, so make them outside a request (or `await client.adelete_visitor(...)`). A refusal raises `AgentCrediaRequestError` with its status and code. The visitor's count for the month stays, with nothing that identifies it.

### A review

When a policy sends a request to review, the decision carries its `reviewId`. Your server asks for its status with `client.review_status(review_id)` (or `await client.areview_status(...)`), at most every 5 seconds per review, until it is approved, refused or expired.

### Security

To report a weakness in this package or in AgentCredia, write to security@agentcredia.com with what you found and how to see it again. Please do not open a public issue for it. We answer within 3 working days, and we tell affected customers within 72 hours of confirming a compromise of one of our keys or releases.

What a result can and cannot tell you: a verified result is checked, and names its check; an inferred result describes what was observed and can be produced on purpose by automation that takes the trouble; a result of Human does not prove a person.

### Licence

MIT.
