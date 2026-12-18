// Types for the parts of argus/web/js/api.js that typed code uses.
export function enc(value: string): string;
/** Fetch a file with the caller's credentials and save it as ``filename``. */
export function download(path: string, filename: string): Promise<void>;
export const api: {
  get<T = unknown>(path: string): Promise<T>;
  post<T = unknown>(path: string, body?: unknown): Promise<T>;
  patch<T = unknown>(path: string, body?: unknown): Promise<T>;
  put<T = unknown>(path: string, body?: unknown): Promise<T>;
  del<T = unknown>(path: string): Promise<T>;
};
export class ApiError extends Error {
  status: number;
  /** The structured body of an error that has one (for example a 409 with the current version). */
  detail?: unknown;
  constructor(status: number, message: string);
}
