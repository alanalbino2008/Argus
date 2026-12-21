// Compile-time checks of the typed client (`npm run check`): each @ts-expect-error line must fail to compile.
import { ArgusClient, type ResponseOf } from "../src/index.js";

declare const argus: ArgusClient;

export async function typed(): Promise<void> {
  await argus.call("GET /api/v2/cases", { query: { limit: 10 } });
  await argus.call("GET /api/v2/cases");
  await argus.call("GET /api/cases/{case_id}", { path: { case_id: "c1" } });
  await argus.call("PATCH /api/alerts/{alert_id}", { path: { alert_id: "a1" }, body: { status: "resolved" }, ifMatch: '"x"' });
  const page: ResponseOf<"GET /api/v2/cases"> = await argus.call("GET /api/v2/cases");
  void page;

  // @ts-expect-error: no such operation
  await argus.call("GET /api/nope");
  // @ts-expect-error: the path parameter is required
  await argus.call("GET /api/cases/{case_id}");
  // @ts-expect-error: misspelt path parameter
  await argus.call("GET /api/cases/{case_id}", { path: { caseid: "c1" } });
  // @ts-expect-error: not a status an alert can have
  await argus.call("PATCH /api/alerts/{alert_id}", { path: { alert_id: "a1" }, body: { status: "done" } });
  // @ts-expect-error: limit is a number
  await argus.call("GET /api/v2/cases", { query: { limit: "ten" } });
  // @ts-expect-error: the body is required
  await argus.call("POST /api/cases");
}
