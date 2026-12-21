// Drives the built client (dist/) against a running Argus: node test/live.mjs <base url> <api key> <webhook json>.
// tests/test_typescript_client.py boots a real server and runs this; it prints what it saw as JSON.
import { ArgusClient, NotFound, PreconditionFailed, verifyWebhook } from "../dist/index.js";

const [base, apiKey, webhookJson] = process.argv.slice(2);
const argus = new ArgusClient({ baseUrl: base, apiKey, maxWait: 1 });
const seen = {};

seen.me = typeof (await argus.me()) === "object";
const made = await argus.call("POST /api/cases", {
  body: { title: "From the TypeScript client", purpose: "Checking the TypeScript client end to end", confirmed: true },
  idempotencyKey: "ts-client-live-1",
});
const again = await argus.call("POST /api/cases", {
  body: { title: "From the TypeScript client", purpose: "Checking the TypeScript client end to end", confirmed: true },
  idempotencyKey: "ts-client-live-1",
});
seen.caseId = made.id;
seen.replayedSameCase = made.id === again.id;

const listed = [];
for await (const item of argus.paginate("/api/v2/cases", { limit: 1 })) listed.push(item.id);
seen.paginated = listed;

await argus.call("GET /api/v2/cases", { query: { limit: 50 } });
await argus.call("GET /api/v2/cases", { query: { limit: 50 } });
seen.notModified = argus.notModified;

try {
  await argus.call("GET /api/cases/{case_id}", { path: { case_id: "no-such-case" } });
} catch (error) {
  seen.notFound = error instanceof NotFound;
}
try {
  await argus.request("PATCH", `/api/cases/${encodeURIComponent(made.id)}`, { body: { title: "Renamed" }, ifMatch: '"stale"' });
} catch (error) {
  seen.preconditionFailed = error instanceof PreconditionFailed;
}

const webhook = JSON.parse(webhookJson);
await verifyWebhook(webhook.secret, webhook.headers, webhook.body);
seen.webhookVerified = true;
try {
  await verifyWebhook(webhook.secret, webhook.headers, webhook.body + "tampered");
} catch {
  seen.tamperedRefused = true;
}
console.log(JSON.stringify(seen));
