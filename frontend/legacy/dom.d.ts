// Types for the parts of argus/web/js/dom.js that typed code uses.
export function timeAgo(iso: string | null | undefined): string;
export function dmy(value: string | null | undefined): string;
export function formatDate(iso: string | null | undefined): string;
export function toast(message: string, kind?: "info" | "ok" | "error" | "warn", ms?: number): void;
export function confirmDialog(options: { title: string; message: string; confirm?: string; danger?: boolean }): Promise<boolean>;
