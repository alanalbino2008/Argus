// The shapes the case API returns (argus/storage/case_repo.py: _case, _item, _capture).

export type ItemKind = "entity" | "link" | "event" | "note" | "scan";

export interface CaseItem {
  id: string;
  case_id: string;
  kind: ItemKind;
  title: string;
  body: string;
  data: Record<string, unknown>;
  occurred_at: string | null;
  created_by: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface Capture {
  id: string;
  case_id: string;
  kind: string;
  url: string;
  final_url?: string | null;
  title: string;
  note: string;
  digest: string;
  captured_by: string;
  captured_at: string | null;
  timestamped: boolean;
  warnings: string[];
}

export interface Case {
  id: string;
  title: string;
  status: string;
  items: CaseItem[];
  captures: Capture[];
}
