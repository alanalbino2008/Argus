/**
 * Official TypeScript client for the Argus API. No dependencies: it uses the platform's `fetch`
 * (Node 20.3+, Deno, Bun and browsers).
 *
 * ```ts
 * import { ArgusClient } from "argus-client";
 *
 * const argus = new ArgusClient({ baseUrl: "https://argus.example.com", apiKey: process.env.ARGUS_API_KEY });
 * const scan = await argus.scan("example.com", { purpose: "Annual external assessment, ticket SEC-42" });
 * const investigation = await argus.wait(scan.investigation_id);
 * const cases = await argus.call("GET /api/v2/cases", { query: { limit: 50 } });
 * ```
 *
 * `call()` is typed from Argus' OpenAPI document (src/api.ts): the operation name, its path and query
 * parameters and its body are checked when you compile.
 *
 * - Rate limits: a 429 or 503 is retried after the server's Retry-After (a few times, then RateLimited).
 * - Writes are safe to retry: every POST and PATCH carries an Idempotency-Key, kept across the client's own
 *   retries (which include network errors and timeouts), so the server does it once.
 * - `ifMatch`: refuse a write when the resource changed since you read it (PreconditionFailed).
 * - Polling is cheap: answers with an ETag are remembered and asked for again with If-None-Match.
 * - Every error is an ArgusError subclass carrying the server's human-readable `detail`.
 * - `verifyWebhook()` checks a delivery's Standard Webhooks signature.
 */

import type { OperationKey, Operations } from "./api.js";

export type * from "./api.js";

export const VERSION = "2.1.1";
export const TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1";
const MAX_REMEMBERED = 256; // answers kept for conditional requests
const FINISHED = new Set(["completed", "cancelled", "failed"]);
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

export type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
type Json = unknown;

// ---------------------------------------------------------------------------------------------- errors

/** The API refused the request. `detail` is a message that can be shown to a person. */
export class ArgusError extends Error {
  override name = "ArgusError";
  constructor(
    readonly status: number,
    readonly detail: unknown,
    /** The parsed error body (RFC 9457 problem details on /api/v2, `{detail}` elsewhere). */
    readonly body?: unknown,
    readonly headers?: Headers,
  ) {
    super(`HTTP ${status}: ${typeof detail === "string" ? detail : JSON.stringify(detail)}`);
  }
}
/** 401: the API key is missing, wrong or revoked. */
export class AuthenticationError extends ArgusError {
  override name = "AuthenticationError";
}
/** 403: the key's role in this workspace is not enough. */
export class PermissionDenied extends ArgusError {
  override name = "PermissionDenied";
}
/** 404: it does not exist, or belongs to a workspace this key cannot see. */
export class NotFound extends ArgusError {
  override name = "NotFound";
}
/** 409: it clashes with the current state (for example the same Idempotency-Key still being processed). */
export class Conflict extends ArgusError {
  override name = "Conflict";
}
/** 412: the resource changed since the ETag given as `ifMatch` was read; read it again and retry. */
export class PreconditionFailed extends ArgusError {
  override name = "PreconditionFailed";
}
/** 422: the request was invalid; `detail` explains what to fix. */
export class ValidationError extends ArgusError {
  override name = "ValidationError";
}
/** 429: still over the rate limit after retrying. `retryAfter` is in seconds. */
export class RateLimited extends ArgusError {
  override name = "RateLimited";
  get retryAfter(): number | null {
    return this.headers ? retryAfter(this.headers) : null;
  }
}
/** A webhook delivery failed its signature check: don't act on it. */
export class WebhookVerificationError extends Error {
  override name = "WebhookVerificationError";
}

const ERRORS: Record<number, typeof ArgusError> = {
  401: AuthenticationError,
  403: PermissionDenied,
  404: NotFound,
  409: Conflict,
  412: PreconditionFailed,
  422: ValidationError,
  429: RateLimited,
};

function retryAfter(headers: Headers): number | null {
  const value = headers.get("retry-after");
  if (value === null) return null;
  const seconds = Number(value);
  if (Number.isFinite(seconds)) return Math.max(0, seconds);
  const when = Date.parse(value); // the HTTP-date form
  return Number.isNaN(when) ? null : Math.max(0, (when - Date.now()) / 1000);
}

// ---------------------------------------------------------------------------------------------- types

export interface ClientOptions {
  /** e.g. `https://argus.example.com`. Plain http is refused except to this machine (see allowInsecureHttp). */
  baseUrl: string;
  /** An API key (Settings → API keys). */
  apiKey?: string | undefined;
  /** Slug or id of the workspace to act in (default: the key's default). */
  workspace?: string | undefined;
  /** How many times a 429/503 or a network error is retried before giving up (default 3). */
  maxRetries?: number;
  /** The longest wait between retries, in seconds (default 60). */
  maxWait?: number;
  /** Give up on one attempt after this many milliseconds (default 30000; 0: never). */
  timeoutMs?: number;
  /** A fetch to use instead of the global one (for proxies, custom TLS or tests). */
  fetch?: typeof fetch;
  /** Send the API key over plain http to a host other than this machine. Only for a trusted network. */
  allowInsecureHttp?: boolean;
}

export interface RequestOptions {
  query?: Record<string, unknown> | undefined;
  /** JSON (any value) or FormData for uploads. */
  body?: unknown;
  /** Used for this write instead of a new random key, e.g. to retry it yourself later. */
  idempotencyKey?: string | undefined;
  /** An ETag from an earlier read: the write is refused (PreconditionFailed) if the resource changed. */
  ifMatch?: string | undefined;
  accept?: string | undefined;
  /** A second administrator's approval id for a protected action (see approvals()). */
  approval?: string | undefined;
  /** Return the Response itself (for files) instead of parsed JSON. */
  raw?: boolean | undefined;
  signal?: AbortSignal | undefined;
}

type Fields<K extends OperationKey> = Pick<Operations[K], Extract<keyof Operations[K], "path" | "query" | "body">>;
/** The options of a typed call: the operation's own path, query and body, plus the request controls. */
export type CallOptions<K extends OperationKey> = Fields<K> & Omit<RequestOptions, "query" | "body">;
export type ResponseOf<K extends OperationKey> = Operations[K] extends { response: infer R } ? R : unknown;
type CallArgs<K extends OperationKey> = {} extends Fields<K> ? [options?: CallOptions<K>] : [options: CallOptions<K>];

/** A /api/v2 list page. */
export interface Page<T> {
  data: T[];
  next_cursor: string | null;
}

export interface Investigation {
  id: string;
  status: string;
  target?: string;
  [key: string]: unknown;
}

/** One scan in a list (/api/v2/investigations). */
export interface InvestigationSummary extends Investigation {
  target: string;
  target_type: string;
  name: string | null;
  created_at: string;
  completed_at: string | null;
  /** v1 called these nodes_count and edges_count. */
  entities: number;
  links: number;
  threat_exposure_score: number | null;
}

/** One case in a list (/api/v2/cases). */
export interface CaseSummary {
  id: string;
  title: string;
  purpose: string;
  status: string;
  restricted: boolean;
  tags: string[];
  /** How you reach it: owner, member, workspace or break_glass. */
  access: string;
  /** How many items of each kind it holds (note, person, evidence...). */
  counts: Record<string, number>;
  created_by: string;
  created_at: string;
  updated_at: string;
  [key: string]: unknown;
}

export interface ScanStarted {
  investigation_id: string;
  [key: string]: unknown;
}

export interface ScanOptions {
  /** Why: recorded in the audit log. */
  purpose: string;
  depth?: number;
  passiveOnly?: boolean;
  targetType?: string;
  /** Extra StartScanRequest fields. */
  [field: string]: unknown;
}

// ---------------------------------------------------------------------------------------------- helpers

function sleep(seconds: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const timer = setTimeout(done, seconds * 1000);
    function done() {
      signal?.removeEventListener("abort", stop);
      resolve();
    }
    function stop() {
      clearTimeout(timer);
      reject(signal?.reason);
    }
    signal?.addEventListener("abort", stop, { once: true });
  });
}

function newKey(): string {
  return globalThis.crypto.randomUUID().replaceAll("-", "");
}

/** `/api/cases/{case_id}` with `{case_id: "x/y"}` → `/api/cases/x%2Fy`. */
export function fillPath(template: string, values: Record<string, unknown> = {}): string {
  return template.replace(/\{([^}]+)\}/g, (_, name: string) => {
    const value = values[name];
    if (value === undefined || value === null || value === "") throw new TypeError(`Missing path parameter ${name}`);
    return encodeURIComponent(String(value));
  });
}

function search(query: Record<string, unknown> | undefined): string {
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query ?? {})) {
    if (value === undefined || value === null) continue;
    for (const one of Array.isArray(value) ? value : [value]) params.append(name, String(one));
  }
  const text = params.toString();
  return text ? `?${text}` : "";
}

function detailOf(body: unknown, fallback: string): unknown {
  if (body && typeof body === "object") {
    const fields = body as Record<string, unknown>;
    if (fields.detail !== undefined) return fields.detail;
    if (fields.title !== undefined) return fields.title;
  }
  return fallback;
}

// ---------------------------------------------------------------------------------------------- client

/** A connection to one Argus server, acting in one workspace. */
export class ArgusClient {
  readonly baseUrl: string;
  readonly workspace: string | undefined;
  readonly maxRetries: number;
  readonly maxWait: number;
  readonly timeoutMs: number;
  /** Answers served from what the server confirmed unchanged (304). */
  notModified = 0;
  #apiKey: string | undefined;
  #fetch: typeof fetch;
  #remembered: Map<string, { etag: string; body: Json }>;

  constructor(options: ClientOptions) {
    const url = new URL(options.baseUrl);
    if (url.protocol !== "https:" && url.protocol !== "http:") throw new TypeError("baseUrl must be http(s)");
    if (url.username || url.password) throw new TypeError("Put the API key in apiKey, not in baseUrl");
    if (url.protocol === "http:" && !LOCAL_HOSTS.has(url.hostname) && !options.allowInsecureHttp) {
      throw new TypeError("Refusing to send an API key over plain http; use https (or allowInsecureHttp)");
    }
    this.baseUrl = url.origin + url.pathname.replace(/\/+$/, "");
    this.#apiKey = options.apiKey;
    this.workspace = options.workspace;
    this.maxRetries = options.maxRetries ?? 3;
    this.maxWait = options.maxWait ?? 60;
    this.timeoutMs = options.timeoutMs ?? 30_000;
    const fetcher = options.fetch ?? globalThis.fetch;
    if (!fetcher) throw new TypeError("No fetch available: pass options.fetch");
    this.#fetch = fetcher.bind(globalThis);
    this.#remembered = new Map();
  }

  /** The same connection, acting in another workspace (remembered answers are kept per workspace). */
  inWorkspace(workspace: string): ArgusClient {
    const clone = new ArgusClient({
      baseUrl: this.baseUrl, apiKey: this.#apiKey, workspace, maxRetries: this.maxRetries,
      maxWait: this.maxWait, timeoutMs: this.timeoutMs, fetch: this.#fetch, allowInsecureHttp: true,
    });
    clone.#remembered = this.#remembered;
    return clone;
  }

  /** A typed call: `call("GET /api/cases/{case_id}", { path: { case_id } })`. */
  call<K extends OperationKey>(operation: K, ...[options]: CallArgs<K>): Promise<ResponseOf<K>> {
    const space = operation.indexOf(" ");
    const method = operation.slice(0, space) as Method;
    const fields = (options ?? {}) as CallOptions<K> & { path?: Record<string, unknown> };
    const { path, ...rest } = fields;
    return this.request(method, fillPath(operation.slice(space + 1), path), rest as RequestOptions) as Promise<
      ResponseOf<K>
    >;
  }

  /** Call any endpoint by method and path. Returns parsed JSON, undefined for no content, or the Response with raw. */
  async request<T = unknown>(method: Method, path: string, options: RequestOptions = {}): Promise<T> {
    if (!path.startsWith("/")) throw new TypeError("path must start with /");
    const url = `${this.baseUrl}${path}${search(options.query)}`;
    const headers = new Headers({ Accept: options.accept ?? "application/json" });
    if (typeof document === "undefined") headers.set("User-Agent", `argus-client-typescript/${VERSION}`);
    if (this.#apiKey) headers.set("Authorization", `Bearer ${this.#apiKey}`);
    if (this.workspace) headers.set("X-Argus-Workspace", this.workspace);
    if (options.approval) headers.set("X-Argus-Approval", options.approval);
    if (method === "POST" || method === "PATCH") headers.set("Idempotency-Key", options.idempotencyKey ?? newKey());
    if (options.ifMatch) headers.set("If-Match", options.ifMatch);
    let body: BodyInit | undefined;
    if (options.body instanceof FormData) body = options.body;
    else if (options.body !== undefined) {
      body = JSON.stringify(options.body);
      headers.set("Content-Type", "application/json");
    }
    const key = JSON.stringify([this.workspace ?? null, url, options.accept ?? null]);
    const remembered = method === "GET" && !options.raw ? this.#remembered.get(key) : undefined;
    if (remembered) headers.set("If-None-Match", remembered.etag);

    let response: Response | undefined;
    for (let attempt = 0; ; attempt++) {
      const signals = [options.signal, this.timeoutMs > 0 ? AbortSignal.timeout(this.timeoutMs) : undefined];
      const live = signals.filter((s): s is AbortSignal => s !== undefined);
      const init: RequestInit = { method, headers, redirect: "manual" };
      if (body !== undefined) init.body = body;
      if (live.length) init.signal = live.length === 1 ? live[0]! : AbortSignal.any(live);
      try {
        response = await this.#fetch(url, init);
      } catch (error) {
        // No answer at all (or this attempt timed out): safe to ask again, as writes carry their key.
        if (options.signal?.aborted || attempt >= this.maxRetries) throw error;
        await sleep(Math.min(this.maxWait, 2 ** attempt), options.signal);
        continue;
      }
      if ((response.status === 429 || response.status === 503) && attempt < this.maxRetries) {
        const wait = retryAfter(response.headers);
        await response.body?.cancel();
        await sleep(Math.min(this.maxWait, wait ?? 2 ** attempt), options.signal);
        continue;
      }
      break;
    }

    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400 && response.status !== 304)) {
      throw new ArgusError(response.status, "The server answered with a redirect; check baseUrl", undefined, response.headers);
    }
    if (response.status >= 400) {
      const text = await response.text();
      let parsed: unknown = text;
      try {
        parsed = JSON.parse(text);
      } catch {
        /* not JSON */
      }
      const Kind = ERRORS[response.status] ?? ArgusError;
      throw new Kind(response.status, detailOf(parsed, text), parsed, response.headers);
    }
    if (response.status === 304 && remembered) {
      this.notModified++;
      this.#remembered.delete(key);
      this.#remembered.set(key, remembered); // most recently used last
      return structuredClone(remembered.body) as T;
    }
    if (options.raw) return response as T;
    const text = await response.text();
    if (response.status === 204 || !text) return undefined as T;
    const type = response.headers.get("content-type") ?? "";
    const parsed: Json = type.includes("json") ? JSON.parse(text) : text;
    const etag = response.headers.get("etag");
    if (method === "GET" && etag && type.includes("json")) {
      this.#remembered.delete(key);
      this.#remembered.set(key, { etag, body: structuredClone(parsed) });
      while (this.#remembered.size > MAX_REMEMBERED) this.#remembered.delete(this.#remembered.keys().next().value!);
    }
    return parsed as T;
  }

  get<T = unknown>(path: string, query?: Record<string, unknown>): Promise<T> {
    return this.request<T>("GET", path, { query });
  }
  post<T = unknown>(path: string, body?: unknown, options: RequestOptions = {}): Promise<T> {
    return this.request<T>("POST", path, { ...options, body });
  }
  patch<T = unknown>(path: string, body: unknown, options: RequestOptions = {}): Promise<T> {
    return this.request<T>("PATCH", path, { ...options, body });
  }
  put<T = unknown>(path: string, body: unknown, options: RequestOptions = {}): Promise<T> {
    return this.request<T>("PUT", path, { ...options, body });
  }
  async delete(path: string, options: RequestOptions = {}): Promise<void> {
    await this.request("DELETE", path, options);
  }

  /** Every item of a /api/v2 list, following next_cursor page by page. */
  async *paginate<T = unknown>(path: string, query: Record<string, unknown> = {}, signal?: AbortSignal): AsyncGenerator<T> {
    let cursor: string | null | undefined;
    do {
      const page = await this.request<Page<T>>("GET", path, { query: { ...query, cursor }, signal });
      yield* page.data;
      cursor = page.next_cursor;
    } while (cursor);
  }

  // -------------------------------------------------------------------------------------------- identity
  me(): Promise<Record<string, unknown>> {
    return this.get("/api/me");
  }
  workspaces(): Promise<Record<string, unknown>[]> {
    return this.get("/api/workspaces");
  }

  // -------------------------------------------------------------------------------------------- investigations
  /** Launch an investigation. Calling this confirms you are authorised to investigate `target`. */
  scan(target: string, options: ScanOptions): Promise<ScanStarted> {
    const { purpose, depth, passiveOnly, targetType, ...extra } = options;
    const body: Record<string, unknown> = {
      target, purpose, max_depth: depth ?? 2, passive_only: passiveOnly ?? false, authorized: true, ...extra,
    };
    if (targetType) body.target_type = targetType;
    return this.post("/api/scan", body);
  }
  /** Scans, newest first, from /api/v2/investigations (2.1.0): up to `limit` (default 50; `null`: every one). */
  async investigations(options: { target?: string; status?: string; limit?: number | null } = {}): Promise<InvestigationSummary[]> {
    const limit = options.limit === undefined ? 50 : options.limit;
    const found: InvestigationSummary[] = [];
    const query = { target: options.target, status: options.status, limit: Math.min(limit ?? 200, 200) };
    for await (const item of this.paginate<InvestigationSummary>("/api/v2/investigations", query)) {
      found.push(item);
      if (limit !== null && found.length >= limit) break;
    }
    return found;
  }
  investigation(id: string): Promise<Investigation> {
    return this.get(fillPath("/api/investigation/{id}", { id }));
  }
  /** Resolve when the investigation finishes (completed, cancelled or failed). */
  async wait(id: string, options: { timeout?: number; poll?: number; signal?: AbortSignal } = {}): Promise<Investigation> {
    const deadline = Date.now() + (options.timeout ?? 1800) * 1000;
    for (;;) {
      const investigation = await this.investigation(id);
      if (FINISHED.has(investigation.status)) return investigation;
      if (Date.now() >= deadline) throw new Error(`Investigation ${id} still ${investigation.status} after the timeout`);
      await sleep(options.poll ?? 5, options.signal);
    }
  }
  graph(id: string): Promise<Record<string, unknown>> {
    return this.get(fillPath("/api/investigation/{id}/graph", { id }));
  }
  rating(id: string): Promise<Record<string, unknown>> {
    return this.get(fillPath("/api/investigation/{id}/rating", { id }));
  }
  /** Run an Argus Query Language query on one investigation's graph. */
  query(id: string, aql: string): Promise<Record<string, unknown>> {
    return this.post(fillPath("/api/investigation/{id}/query", { id }), { query: aql });
  }
  /** A STIX 2.1 bundle, for threat-intelligence platforms. */
  stix(id: string): Promise<Record<string, unknown>> {
    return this.get(fillPath("/api/investigation/{id}/export/stix", { id }));
  }

  // -------------------------------------------------------------------------------------------- cases and alerts
  /** Every case you may see, newest first, from /api/v2/cases (2.1.0). */
  async cases(): Promise<CaseSummary[]> {
    const found: CaseSummary[] = [];
    for await (const item of this.paginate<CaseSummary>("/api/v2/cases", { limit: 200 })) found.push(item);
    return found;
  }
  /** Open a case. Calling this confirms there is a legitimate purpose for the investigation. */
  createCase(title: string, options: { purpose: string; restricted?: boolean; members?: string[]; tags?: string[] }): Promise<Record<string, unknown>> {
    return this.post("/api/cases", {
      title, purpose: options.purpose, restricted: options.restricted ?? false, members: options.members ?? [],
      tags: options.tags ?? [], confirmed: true,
    });
  }
  alerts(query: Operations["GET /api/alerts"]["query"] = {}): Promise<Record<string, unknown>[]> {
    return this.get("/api/alerts", query);
  }
  /** Triage an alert; pass the ETag you read as ifMatch to refuse the change if someone else got there first. */
  updateAlert(id: string, change: Operations["PATCH /api/alerts/{alert_id}"]["body"], options: { ifMatch?: string } = {}): Promise<Record<string, unknown>> {
    return this.patch(fillPath("/api/alerts/{id}", { id }), change, options);
  }

  // -------------------------------------------------------------------------------------------- TAXII 2.1
  /** The path of this workspace's TAXII API root, e.g. `/taxii2/ws_default/`. */
  async taxiiRoot(): Promise<string> {
    if (this.workspace) return `/taxii2/${encodeURIComponent(this.workspace)}/`;
    const discovery = await this.request<{ default: string }>("GET", "/taxii2/", { accept: TAXII_MEDIA_TYPE });
    return new URL(discovery.default, this.baseUrl).pathname;
  }
  async taxiiCollections(): Promise<Record<string, unknown>[]> {
    const root = await this.taxiiRoot();
    const answer = await this.request<{ collections?: Record<string, unknown>[] }>("GET", `${root}collections/`, { accept: TAXII_MEDIA_TYPE });
    return answer.collections ?? [];
  }
  /** Every STIX object of a collection, oldest first, across pages. Pass the last date_added you saw as addedAfter. */
  async *taxiiObjects(collection: string, options: { addedAfter?: string; pageSize?: number } = {}): AsyncGenerator<Record<string, unknown>> {
    const path = `${await this.taxiiRoot()}collections/${encodeURIComponent(collection)}/objects/`;
    let next: string | undefined;
    for (;;) {
      const query = { limit: options.pageSize ?? 500, added_after: options.addedAfter, next };
      const page = await this.request<{ objects?: Record<string, unknown>[]; more?: boolean; next?: string }>(
        "GET", path, { query, accept: TAXII_MEDIA_TYPE },
      );
      yield* page.objects ?? [];
      if (!page.more || !page.next) return;
      next = page.next;
    }
  }
}

// ---------------------------------------------------------------------------------------------- webhooks

type HeaderBag = Headers | Record<string, string | string[] | undefined>;

function header(headers: HeaderBag, name: string): string | undefined {
  if (headers instanceof Headers) return headers.get(name) ?? undefined;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name) return Array.isArray(value) ? value.join(" ") : value;
  }
  return undefined;
}

function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Check a webhook delivery's Standard Webhooks signature; throws WebhookVerificationError.
 * Pass the *raw* request body (before JSON parsing) and the request headers.
 */
export async function verifyWebhook(
  secret: string,
  headers: HeaderBag,
  body: string | Uint8Array | ArrayBuffer,
  options: { tolerance?: number; now?: number } = {},
): Promise<void> {
  const id = header(headers, "webhook-id");
  const stamp = header(headers, "webhook-timestamp");
  const offered = header(headers, "webhook-signature")?.split(" ").filter(Boolean) ?? [];
  if (!id || !stamp || !/^\d+$/.test(stamp) || offered.length === 0) {
    throw new WebhookVerificationError("missing or malformed signature headers");
  }
  const now = options.now ?? Date.now() / 1000;
  if (Math.abs(now - Number(stamp)) > (options.tolerance ?? 300)) {
    throw new WebhookVerificationError("timestamp outside the tolerance window (replayed, or clock skew)");
  }
  let raw: Uint8Array<ArrayBuffer>;
  try {
    raw = fromBase64(secret.startsWith("whsec_") ? secret.slice(6) : secret);
  } catch {
    throw new WebhookVerificationError("the webhook secret is not valid base64");
  }
  const key = await globalThis.crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const payload = typeof body === "string" ? new TextEncoder().encode(body) : new Uint8Array(body);
  const prefix = new TextEncoder().encode(`${id}.${stamp}.`);
  const signed = new Uint8Array(prefix.length + payload.length);
  signed.set(prefix);
  signed.set(payload, prefix.length);
  for (const signature of offered) {
    if (!signature.startsWith("v1,")) continue;
    let mac: Uint8Array<ArrayBuffer>;
    try {
      mac = fromBase64(signature.slice(3));
    } catch {
      continue;
    }
    if (await globalThis.crypto.subtle.verify("HMAC", key, mac, signed)) return; // constant-time comparison
  }
  throw new WebhookVerificationError("no valid signature");
}
