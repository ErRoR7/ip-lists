/**
 * Zero-dependency Cloudflare Worker that triggers the `Update IP Lists`
 * GitHub Actions workflow on time via `workflow_dispatch`, bypassing GitHub's
 * best-effort `on: schedule` queue (which commonly delays cron runs by 2-5+ hours).
 *
 * Required secret:
 *   GITHUB_TOKEN  Fine-grained PAT scoped to ErRoR7/ip-lists with
 *                 "Actions: Read and write" permission.
 *
 * Optional vars (defaults shown below):
 *   GITHUB_REPO    "ErRoR7/ip-lists"
 *   WORKFLOW_FILE  "update-lists.yml"
 *   GITHUB_REF     "main"
 */
export default {
  async scheduled(controller, env, ctx) {
    const token = env.GITHUB_TOKEN;
    if (!token) {
      throw new Error("Missing GITHUB_TOKEN secret in Cloudflare Worker environment.");
    }

    const repo = env.GITHUB_REPO || "ErRoR7/ip-lists";
    const workflow = env.WORKFLOW_FILE || "update-lists.yml";
    const ref = env.GITHUB_REF || "main";
    const url = `https://api.github.com/repos/${repo}/actions/workflows/${workflow}/dispatches`;

    const payload = JSON.stringify({
      ref,
      // Keep the 24h residential proxy refresh gated to >=20h since last full refresh.
      inputs: { auto_residential: "true" },
    });
    const headers = {
      "Authorization": `Bearer ${token}`,
      "Accept": "application/vnd.github+json",
      "User-Agent": "ip-lists-cron-worker",
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
    };

    const maxAttempts = 3;
    let lastError = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        const resp = await fetch(url, {
          method: "POST",
          headers,
          body: payload,
          signal: AbortSignal.timeout(15000),
        });
        if (resp.ok) {
          console.log(
            `Dispatched ${repo}/${workflow} on ${ref} (attempt ${attempt}/${maxAttempts}, cron="${controller.cron}", scheduledTime=${new Date(controller.scheduledTime).toISOString()})`
          );
          return;
        }
        const detail = (await resp.text()).slice(0, 500);
        const retryable = resp.status === 429 || resp.status >= 500;
        lastError = new Error(`GitHub dispatch failed: HTTP ${resp.status} ${resp.statusText} — ${detail}`);
        if (!retryable || attempt === maxAttempts) {
          throw lastError;
        }
        console.warn(`Attempt ${attempt}/${maxAttempts} got HTTP ${resp.status}; retrying...`);
      } catch (err) {
        lastError = err;
        if (attempt === maxAttempts || (err instanceof Error && err.message.startsWith("GitHub dispatch failed: HTTP 4") && !err.message.includes("HTTP 429"))) {
          throw err;
        }
        console.warn(`Attempt ${attempt}/${maxAttempts} failed (${err}); retrying...`);
      }
      await new Promise(resolve => setTimeout(resolve, attempt * 2000));
    }
    throw lastError || new Error("GitHub dispatch failed after retries.");
  },

  async fetch() {
    // Intentionally disabled: never expose an unauthenticated HTTP trigger.
    return new Response("Scheduled-only worker.\n", { status: 404 });
  },
};
