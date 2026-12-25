# Cloudflare Worker Cron Trigger

GitHub Actions treats `on: schedule` as best-effort and frequently delays scheduled runs on free hosted runners by 2–5+ hours, whereas `workflow_dispatch` starts immediately.

This tiny zero-dependency Cloudflare Worker (free tier) fires `workflow_dispatch` every 3 hours (`01:00, 04:00, 07:00, 10:00, 13:00, 16:00, 19:00, 22:00 UTC`) so refreshes start on time. It sends `auto_residential: "true"` so the large 24h residential proxy list still only refreshes once every `>=20h`.

The repo's built-in GitHub `schedule:` trigger stays enabled as an automatic safety net: if the lists were refreshed less than 2.5 hours ago, the fallback `schedule` run exits cleanly in a few seconds; if this Worker ever stops firing (e.g., an expired token), GitHub's schedule takes over automatically.

## 1. Create a Fine-Grained GitHub PAT

1. Go to **GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**.
2. Set **Repository access** to **Only select repositories** → `ErRoR7/ip-lists`.
3. Under **Permissions → Repository permissions**, set:
   - **Actions**: `Read and write`
   - Leave everything else at `No access`.
4. Copy the generated token (and pick an expiration date you'll remember to rotate).

## 2. Deploy the Worker

### Option A — Cloudflare Dashboard (no CLI)

1. Go to **Cloudflare Dashboard → Workers & Pages → Create → Create Worker**.
2. Name it `ip-lists-cron` and click **Deploy**, then **Edit code**.
3. Replace the editor contents with [`worker.js`](./worker.js) and click **Deploy**.
4. Open **Settings → Variables and Secrets → Add**:
   - Type: **Secret**
   - Name: `GITHUB_TOKEN`
   - Value: paste your fine-grained PAT
5. Open **Settings → Trigger Events → Add Cron Trigger**:
   - Schedule: `0 1,4,7,10,13,16,19,22 * * *`
6. *(Optional)* Under **Settings → Domains & Routes**, disable the `workers.dev` route (`fetch()` returns `404` regardless).

### Option B — Wrangler CLI

```bash
cd cloudflare/cron-trigger
npx wrangler login
npx wrangler secret put GITHUB_TOKEN
npx wrangler deploy
```

## 3. Verify

- Trigger a test run from Cloudflare (**Settings → Trigger Events →** test/run, or wait for the next `:00` UTC slot).
- In GitHub **Actions → Update IP Lists**, confirm a new run appears with event **`workflow_dispatch`** starting within seconds of the scheduled minute.
- Any HTTP error or missing token throws inside `scheduled()`, so Cloudflare logs failed dispatches cleanly.
