// Generated from Argus' OpenAPI document by `python -m argus.api.sdk_typescript --write`. Don't edit by hand.
/* eslint-disable */

export interface AccountUpdate {
  plan?: ("business" | "personal" | "professional" | "trial") | null;
  status?: ("active" | "cancelled" | "past_due" | "suspended" | "trialing") | null;
  valid_until?: string | null;
  name?: string | null;
  billing_reference?: string | null;
}

export interface AddMemberBody {
  email: string;
  role?: Role;
}

export interface Address {
  line1: string;
  line2?: string;
  city: string;
  region?: string;
  postcode: string;
  /** ISO 3166 two-letter code, e.g. GB, US, DE */
  country: string;
}

export interface AiPolicy {
  /** Whether this workspace may send material to the AI analyst */
  enabled: boolean;
  /** Most it may spend on AI each calendar month (US$); none: no cap */
  monthly_budget_usd?: number | null;
}

export interface AlertComment {
  body: string;
}

export interface AlertUpdate {
  status?: ("false_positive" | "investigating" | "open" | "resolved") | null;
  /** A member's name or email, 'me', or '' to unassign */
  assignee?: string | null;
  /** Why (kept in the alert's activity) */
  note?: string;
}

export interface AnalystRequest {
  task: "brief" | "extract" | "report";
  /** Confirms the investigator agrees to send this case's material to Anthropic */
  acknowledged?: boolean;
  /** Evidence to include (capture ids); default: all of it */
  documents?: string[] | null;
}

export interface AnnotationBody {
  entity_type: EntityType;
  /** The entity's value, for display */
  value: string;
  tags?: string[];
  note?: string;
}

export interface Answer {
  field: string;
  value: string;
}

export interface Answers {
  answers: Answer[];
}

export interface BackupFile {
  file: string;
  password: string;
}

export interface BatchRequest {
  /** extract: names and dates found in each document; translate: each translated */
  kind: "extract" | "translate";
  to?: "Arabic" | "Chinese" | "Dutch" | "English" | "French" | "German" | "Hindi" | "Italian" | "Japanese" | "Korean" | "Persian" | "Polish" | "Portuguese" | "Romanian" | "Russian" | "Spanish" | "Turkish" | "Ukrainian";
  /** Evidence to read (capture ids); default: all */
  documents?: string[] | null;
  /** Confirms the documents may be sent to Anthropic */
  acknowledged?: boolean;
}

export interface BoardReportRequest {
  days?: 180 | 30 | 90;
  tlp?: "AMBER" | "AMBER+STRICT" | "CLEAR" | "GREEN" | "RED";
  prepared_for?: string;
}

export interface Body_add_client_evidence {
  file: string;
  source: string;
  other?: string;
}

export interface Body_add_photo {
  file: string;
}

export interface Body_decide_review {
  status: string;
  note?: string;
}

export interface Body_import_data {
  file: string;
  kind?: string;
  note?: string;
}

export interface Body_import_export {
  file: string;
  whose: string;
  consent?: string;
}

export interface Body_lead_page {
  candidate: string;
  saved_on?: string;
  file: string;
}

export interface Body_merge {
  into: string;
  reason?: string;
}

export interface Body_not_the_same {
  other: string;
  reason?: string;
}

export interface Body_query {
  query: string;
}

export interface Body_saml_acs {
  SAMLResponse?: string | null;
  RelayState?: string | null;
}

export interface Body_set_scoring_calibration {
  enabled: boolean;
}

export interface Body_upload_evidence {
  file: string;
  note?: string;
}

export interface Body_verify_signed_report {
  file: string;
}

export interface BrandReportRequest {
  days?: number;
  tlp?: "AMBER" | "AMBER+STRICT" | "CLEAR" | "GREEN" | "RED";
  prepared_for?: string;
}

export interface BrandWatchRequest {
  domain: string;
  /** Other domains the organisation owns: never reported */
  allow?: string[];
  /** Every day (24) or every week (168) */
  interval_hours?: 168 | 24;
  /** Visit lookalikes' websites: 'off', 'direct', or an egress route's name */
  web_check?: string;
  /** Your pages lookalikes are compared with (default: your home page) */
  reference_urls?: string[];
}

export interface BrandWatchUpdate {
  allow?: string[] | null;
  web_check?: string | null;
  reference_urls?: string[] | null;
}

export interface BrandingRequest {
  organisation: string;
  accent?: string;
  footer_note?: string;
  /** data:image/png;base64,... ; '' removes the logo; omit to keep */
  logo?: string | null;
}

export interface BreakGlassRequest {
  /** Why you need to open this case now */
  reason: string;
  /** Default: the workspace's maximum */
  hours?: number | null;
}

export interface CampaignTakedown {
  /** Who the reports are from (signs them) */
  organisation?: string;
}

export interface CaptureRequest {
  url: string;
  note?: string;
  /** Route for this capture; default: the case's */
  egress?: string | null;
}

export interface CaseRequest {
  title: string;
  purpose: string;
  summary?: string;
  /** Only you and the members listed can open the case */
  restricted?: boolean;
  members?: string[];
  tags?: string[];
  /** Route its captures and scans use; empty: direct */
  egress?: string;
  /** anonymous: never touch the subjects directly */
  opsec_mode?: "anonymous" | "standard";
  /** The legal authorisation the work rests on: a warrant, court order, ticket or assessment reference */
  authorization?: string;
  /** The lawful basis for processing people's data in the case: consent, contract, legal_obligation, vital_interests, public_task, legitimate_interests, journalism, law_enforcement, legal_claims or other (explained in the authorisation) */
  lawful_basis?: string;
  /** Confirms there is a legitimate purpose for this investigation */
  confirmed: boolean;
}

export interface CaseUpdate {
  title?: string | null;
  purpose?: string | null;
  summary?: string | null;
  status?: ("archived" | "closed" | "open") | null;
  restricted?: boolean | null;
  members?: string[] | null;
  tags?: string[] | null;
  egress?: string | null;
  opsec_mode?: ("anonymous" | "standard") | null;
  authorization?: string | null;
  /** Empty to clear it, where allowed */
  lawful_basis?: string | null;
  /** Closing a case that isn't ready to rely on: why it is closed anyway (kept as a case note) */
  close_reason?: string | null;
}

export interface ChallengeRequest {
  /** Also count other accounts on the same site under the name (one web search) */
  namesakes?: boolean;
  /** Keep the answer as a note in the case */
  save?: boolean;
}

export interface ChangeRequest {
  current: string;
  new: string;
}

export interface Choice {
  plan: "business" | "personal" | "professional";
  seats?: number;
}

export interface Comment {
  text: string;
}

export interface CommentEdit {
  body?: string | null;
  mentions?: string[] | null;
  resolved?: boolean | null;
}

export interface CommentIn {
  target_type?: "capture" | "case" | "item";
  target_id?: string;
  parent_id?: string | null;
  body: string;
  mentions?: string[];
}

export interface ConfigChange {
  values?: Record<string, unknown>;
}

export interface Confirm {
  /** The workspace's name, typed to confirm */
  confirm: string;
}

export interface CoverageCheck {
  /** The role, such as chair or director */
  role: string;
  /** The organisation */
  organisation: string;
  /** A year (2019) or a day (DD/MM/YYYY) */
  when: string;
  /** The person named so far, if any */
  person?: string;
  /** The organisation's website, if any */
  site?: string;
  /** Keep the check as a note in the case */
  save?: boolean;
}

export interface CoverageQuestion {
  /** The role, such as chair or director */
  role: string;
  /** The organisation */
  organisation: string;
  /** A year (2019) or a day (DD/MM/YYYY) */
  when: string;
  /** The person named so far, if any */
  person?: string;
  /** The organisation's website, if any */
  site?: string;
}

export interface CreateChannelRequest {
  name: string;
  type: "elastic" | "email" | "jira" | "misp" | "opencti" | "sentinel" | "servicenow" | "slack" | "splunk" | "teams" | "webhook";
  min_severity?: "critical" | "high" | "low" | "medium";
  enabled?: boolean;
  destination: Destination;
}

export interface CreateKeyRequest {
  name: string;
  role?: Role;
  platform?: boolean;
  /** None: never (if policy allows) */
  expires_in_days?: number | null;
  /** CIDRs the key may be used from; empty: anywhere */
  allowed_networks?: string[];
}

export interface CreateMonitorRequest {
  target: string;
  target_type?: EntityType | null;
  interval_hours?: number;
  max_depth?: number;
  passive_only?: boolean;
  purpose: string;
  /** Confirms you are authorised to monitor this target on an ongoing basis */
  authorized: boolean;
}

export interface CreateTask {
  source: argus__api__remediation_routes__Source;
  assignee?: string | null;
  /** Defaults to the workspace's deadline for the severity */
  due_at?: string | null;
  external_ref?: string | null;
  note?: string;
}

export interface CreditsRequest {
  amount: number;
  kind?: string;
  detail?: string;
}

export interface DeleteMe {
  /** Your email address, typed to confirm */
  confirm: string;
}

/** Where a channel sends. Which fields apply depends on the channel type (see docs/API.md). Credentials (``api_token``, ``password``, ``token``, ``client_secret``, ``api_key``) are write-only: they are encrypted and never returned. When editing, leave one out to keep the saved value, which works only w */
export interface Destination {
  /** Webhook URL, or the site/collector URL */
  url?: string | null;
  /** Email: up to 20 addresses */
  recipients?: string[] | string | null;
  project_key?: string | null;
  issue_type?: string | null;
  /** Jira Cloud: the API token's account */
  email?: string | null;
  /** Jira API token or personal access token */
  api_token?: string | null;
  /** Jira and ServiceNow: closed tickets resolve their alerts, closed alerts comment on tickets */
  sync_status?: boolean | null;
  username?: string | null;
  password?: string | null;
  assignment_group?: string | null;
  /** Splunk HEC token */
  token?: string | null;
  /** Splunk index, or Elastic index/data stream */
  index?: string | null;
  sourcetype?: string | null;
  /** Data collection endpoint URL */
  dce_url?: string | null;
  /** Data collection rule immutable ID */
  dcr_id?: string | null;
  stream?: string | null;
  tenant_id?: string | null;
  client_id?: string | null;
  client_secret?: string | null;
  /** Elasticsearch API key (encoded form), or MISP automation key */
  api_key?: string | null;
  /** MISP: who events from Argus are shared with (0 your organisation only … 3 all communities) */
  distribution?: number | null;
  /** MISP: report a sighting of each matched attribute, once per case */
  report_sightings?: boolean | null;
}

export interface DestroyKey {
  confirm: string;
}

export interface Details {
  first_name: string;
  last_name?: string;
  preferred_name?: string;
  account_type?: "business" | "personal";
  business_name?: string;
  address?: Address | null;
  /** VAT or other tax number (optional) */
  tax_id?: string;
}

export interface DirectorCheck {
  /** The person's name, as on the register if known */
  name: string;
  /** Companies House number (or from the notice) */
  company_number?: string;
  /** The date to check (DD/MM/YYYY, or YYYY-MM-DD), or from the notice */
  date?: string;
  /** A Find a Tender award notice: its id or address */
  notice?: string;
  /** Which of the notice's dates to check (default: the award date, else signature) */
  basis?: ("award" | "published" | "signed") | null;
  /** Keep the answer, with its sources, as a note in the case */
  save?: boolean;
}

export interface DocumentRead {
  /** A web page or PDF to preserve and read */
  url?: string;
  /** Or evidence already in the case (a capture or an upload) */
  capture_id?: string;
  /** Names and identifiers to find */
  terms?: string[];
  /** A coverage check's question: each passage is checked against it */
  question?: CoverageQuestion | null;
}

export interface DossierRequest {
  /** Confirms this person's material may be sent to Anthropic for the dossier */
  ai_acknowledged: boolean;
}

export interface Draft {
  markdown: string;
  sources?: Record<string, argus__api__analyst_routes__Source>;
  /** Sentences a verification found contradicted (1.228.0) */
  contradicted?: string[];
}

export interface DraftEdit {
  version: number;
  title?: string | null;
  blocks?: (Record<string, unknown>)[] | null;
  redactions?: string[] | null;
}

export interface DraftIn {
  title?: string;
  template?: "blank" | "brief" | "due_diligence" | "summary";
  language?: string;
}

export interface EnableRequest {
  passphrase: string;
  /** Confirms the investigator knows a lost passphrase and recovery code means the data cannot be recovered */
  understood: boolean;
}

export interface EndSession {
  id: string;
}

/** Supported entity categories in the Argus knowledge graph. */
export type EntityType = "asn" | "breach" | "certificate" | "crypto_wallet" | "dns_record" | "domain" | "email" | "generic" | "ip_address" | "location" | "organization" | "person" | "phone" | "port" | "social_profile" | "subdomain" | "technology" | "url" | "username" | "vulnerability";

export interface Error {
  /** A message that can be shown to a person */
  detail: unknown;
}

export interface EvidenceIn {
  id: string;
  text: string;
  credibility?: "high" | "low" | "medium";
  relevance?: "high" | "low" | "medium";
  ref?: EvidenceRef | null;
}

export interface EvidenceRef {
  type: "capture" | "item";
  id: string;
}

export interface ExportRequest {
  /** The link chart as a PNG data URL */
  chart_png?: string | null;
  /** The network on this date */
  as_of?: string | null;
}

export interface ForgetRequest {
  /** Entries of what Argus learned */
  ids: string[];
}

export interface GradeBody {
  /** Source reliability, A to F */
  reliability: string;
  /** Credibility that it is theirs, 1 to 6 */
  credibility: string;
  /** Why this grade */
  why: string;
}

export interface GraphQueryRequest {
  /** An Argus Query Language (AQL) query */
  query: string;
}

export interface GroupRole {
  /** The identity provider's group name */
  group: string;
  workspace_id: string;
  /** None removes the mapping */
  role: ("admin" | "analyst" | "viewer") | null;
}

export interface HTTPValidationError {
  detail?: ValidationError[];
}

export interface HuntRequest {
  query: string;
  investigations?: number;
  /** Also search scans that have not finished */
  include_running?: boolean;
}

export interface HypothesesRequest {
  /** Who the namesake is, if known ("Jane Doe, the Bristol nurse"); "" clears it */
  other?: string | null;
  /** Keep the weighing as a note in the case */
  save?: boolean;
}

export interface HypothesisEvidence {
  /** What the evidence is */
  text: string;
  /** same, namesake or unresolved */
  supports: string;
  /** strong, moderate or weak */
  strength?: string;
  /** A web address, or an item or evidence id in the case */
  source?: string;
  /** How reliable its source is, A to F (optional) */
  reliability?: string;
}

export interface HypothesisIn {
  id: string;
  text: string;
}

export interface Identifiers {
  names?: string[];
  emails?: string[];
  /** With the country code */
  phones?: string[];
  usernames?: string[];
  wallets?: string[];
}

export interface ImageSearch {
  image_url: string;
}

export interface InboxRead {
  ids?: string[] | null;
  case_id?: string | null;
}

export interface IncidentUpdate {
  status: "identified" | "investigating" | "monitoring" | "resolved" | "scheduled";
  message: string;
}

export interface InternetSearchRequest {
  /** A fingerprint or certificate entity in the graph */
  entity_id: string;
  /** Which internet-scan search to ask */
  engine?: "censys" | "shodan";
  /** count: how common, with top organisations and countries; search: lists hosts */
  mode?: "count" | "search";
}

export interface InvestigateRequest {
  /** A name, username, email, phone or profile link */
  identifier: string;
  /** How to refer to the person (defaults to the identifier) */
  name?: string;
  /** The legitimate purpose of the investigation */
  purpose: string;
  /** The legal authorisation (warrant, order, ticket) */
  authorization?: string;
  /** The lawful basis (see POST /api/cases) */
  lawful_basis?: string;
  rounds?: number;
  /** Confirms there is a legitimate purpose and the person is not a child */
  confirmed: boolean;
}

export type InvestigationStatus = "cancelled" | "completed" | "failed" | "initializing" | "paused" | "running";

export interface ItemRequest {
  kind: "entity" | "event" | "link" | "note" | "scan";
  title?: string;
  body?: string;
  data?: Record<string, unknown>;
  occurred_at?: string | null;
}

export interface ItemUpdate {
  title?: string | null;
  body?: string | null;
  data?: Record<string, unknown> | null;
  occurred_at?: string | null;
}

export interface KeyNetworks {
  allowed_networks: string[];
}

export interface Known {
  /** Full names, and other names they use */
  names?: string[];
  usernames?: string[];
  emails?: string[];
  /** With the country code */
  phones?: string[];
  /** Links to their accounts */
  profiles?: string[];
  websites?: string[];
  /** Cryptocurrency addresses (checksums verified) */
  wallets?: string[];
  city?: string;
  employer?: string;
  /** Only used to rule matches out */
  birth_year?: number | null;
  /** Their usual time zone, e.g. +01:00 */
  utc_offset?: string | null;
  /** The lawful basis for commercial people data (fraud, legal_claim, due_diligence, debt_recovery, safeguarding, consent); without one it is not used */
  people_data_basis?: string | null;
  /** Schools and universities (used for scoring only) */
  schools?: string[];
  /** Past employers (used for scoring only) */
  past_employers?: string[];
}

export interface LeadAnswer {
  candidate: string;
  /** A project, publication or event title, a DOI, an ORCID iD or a website */
  text: string;
}

export interface LeadExcerpt {
  candidate: string;
  /** What the profile says, pasted by the analyst; empty removes it */
  text?: string;
}

export interface LeadFollow {
  candidate: string;
  clue: string;
}

export interface LeadKeep {
  candidate: string;
}

export interface LegalHold {
  hold: boolean;
  /** e.g. the matter or the counsel who asked */
  note?: string;
}

/** None: the server's default; 0: no limit. */
export interface Limits {
  scans_per_day?: number | null;
  evidence_mb?: number | null;
  watches?: number | null;
  api_keys?: number | null;
}

export interface Login {
  email: string;
  password: string;
}

export interface LookalikeCase {
  /** Add to this case instead of opening a new one */
  case_id?: string | null;
  /** Capture the lookalike's website as evidence */
  capture?: boolean;
  /** Confirms a legitimate purpose (needed for a new case) */
  confirmed?: boolean;
}

export interface LookupRequest {
  /** Only these connections (default: every MISP and OpenCTI one) */
  channel_ids?: string[] | null;
}

export interface MemberRoleBody {
  role: Role;
}

export interface NetworkPolicy {
  allowed_networks: string[];
}

export interface NewIncident {
  title: string;
  impact: "maintenance" | "major" | "minor";
  components?: ("app" | "email" | "payments" | "scans")[];
  status?: "identified" | "investigating" | "monitoring" | "scheduled";
  message: string;
}

export interface NewStream {
  channel_id: string;
  platform?: boolean;
  start?: "beginning" | "now";
}

export interface PassageSave {
  /** The passage's index, as returned when the document was read */
  index: number;
  /** The quote, exactly as returned */
  quote: string;
  note?: string;
}

export interface Passphrase {
  passphrase: string;
}

export interface PlanRequest {
  /** What the investigator wants to find out next */
  goal?: string;
  /** Confirms the investigator agrees to send this case's material to Anthropic */
  acknowledged?: boolean;
}

export interface PlansChange {
  plans: Record<string, Record<string, unknown>>;
}

export interface PlaybookRequest {
  playbook: string;
  /** The starting point: a name, username, address... */
  seed: string;
  /** Confirms there is a legitimate purpose for running it on this subject */
  confirmed: boolean;
  /** End with an AI analyst briefing */
  ai_brief?: boolean;
  /** Confirms the case's material may be sent to Anthropic for the briefing */
  ai_acknowledged?: boolean;
}

export interface PolicyUpdate {
  /** off | people | all */
  require_basis?: string | null;
  /** Let administrators open restricted cases */
  break_glass?: boolean | null;
  break_glass_hours?: number | null;
}

export interface PreflightRequest {
  target: string;
  target_type?: EntityType | null;
  passive_only?: boolean;
}

export interface Profile {
  first_name?: string | null;
  last_name?: string | null;
  preferred_name?: string | null;
}

export interface QuestionEdit {
  version?: number | null;
  question?: string | null;
  hypotheses?: HypothesisIn[] | null;
  evidence?: EvidenceIn[] | null;
  ratings?: (Record<string, "C" | "CC" | "I" | "II" | "N" | "NA">) | null;
  cells?: (Record<string, "C" | "CC" | "I" | "II" | "N" | "NA">) | null;
  status?: ("concluded" | "open") | null;
  conclusion?: string | null;
}

export interface QuestionIn {
  question: string;
  hypotheses?: HypothesisIn[];
  evidence?: EvidenceIn[];
}

export interface ReadRequest {
  /** Confirms this account's public text may be sent to Anthropic */
  ai_acknowledged: boolean;
}

export interface ReportRequest {
  /** Client or recipient shown on the cover */
  prepared_for?: string;
  tlp?: "AMBER" | "AMBER+STRICT" | "CLEAR" | "GREEN" | "RED";
  include_inventory?: boolean;
  compare_previous?: boolean;
  /** Name the people in attack paths instead of pseudonymising them (audited) */
  include_personal_details?: boolean;
}

export interface RequestCreate {
  kind: "access" | "erasure";
  /** How the request is referred to, e.g. its reference */
  label: string;
  identifiers: Identifiers;
  /** When it was received; the month runs from then */
  received_at?: string | null;
  note?: string;
}

export interface RequestUpdate {
  status?: ("answered" | "closed" | "open" | "refused") | null;
  note?: string | null;
}

export interface ResetConfirm {
  token: string;
  password: string;
}

export interface ResetRequest {
  email: string;
}

export interface RevealRequest {
  identifier: string;
  breach: string;
  /** The password_sha256 of the exposure to reveal */
  hash: string;
  /** Why this plaintext is needed (recorded) */
  reason: string;
}

export interface ReviewAsk {
  /** Why a review is wanted */
  note?: string;
}

export interface ReviewVerdict {
  /** theirs, not_theirs or cannot_tell */
  verdict: string;
  /** What in the evidence decided it */
  reasons: string;
}

export type Role = "admin" | "analyst" | "viewer";

export interface RotateKey {
  /** How long the old key keeps working */
  overlap_hours?: number;
}

export interface RunRequest {
  /** Confirms there is a legitimate purpose for researching this person */
  confirmed: boolean;
  /** How far to follow what is found (1: known details only) */
  rounds?: number;
  /** Search again from details already searched */
  fresh?: boolean;
}

export interface SavedDraft {
  markdown: string;
  sources?: Record<string, argus__api__analyst_routes__Source>;
  /** Sentences a verification found contradicted (1.228.0) */
  contradicted?: string[];
  task?: "brief" | "report";
  title?: string;
  model?: string | null;
  generated_at?: string | null;
}

export interface SavedQueryRequest {
  name: string;
  query: string;
  description?: string;
  /** Check after every scan and alert on new matches */
  alert?: boolean;
  severity?: "critical" | "high" | "low" | "medium";
}

export interface SavedQueryUpdate {
  name?: string | null;
  query?: string | null;
  description?: string | null;
  alert?: boolean | null;
  severity?: ("critical" | "high" | "low" | "medium") | null;
}

export interface SavedTranslation {
  to?: "Arabic" | "Chinese" | "Dutch" | "English" | "French" | "German" | "Hindi" | "Italian" | "Japanese" | "Korean" | "Persian" | "Polish" | "Portuguese" | "Romanian" | "Russian" | "Spanish" | "Turkish" | "Ukrainian";
  language?: string;
  paragraphs: string[];
  model?: string | null;
  generated_at?: string | null;
}

export interface ScheduleOptions {
  /** assessment: one target's report; board: the workspace's board report; brand: brand protection */
  kind?: "assessment" | "board" | "brand";
  /** Board reports: the period covered */
  period_days?: 180 | 30 | 90;
  prepared_for?: string;
  tlp?: "AMBER" | "AMBER+STRICT" | "CLEAR" | "GREEN" | "RED";
  include_inventory?: boolean;
  compare_previous?: boolean;
}

export interface ScheduleRequest {
  name: string;
  /** The target (assessment reports only) */
  target?: string;
  frequency?: "monthly" | "weekly";
  weekday?: number | null;
  day_of_month?: number | null;
  hour?: number;
  minute?: number;
  timezone?: string;
  channel_ids: string[];
  skip_unchanged?: boolean;
  enabled?: boolean;
  options?: ScheduleOptions;
}

export interface ScheduleUpdate {
  name?: string | null;
  frequency?: ("monthly" | "weekly") | null;
  weekday?: number | null;
  day_of_month?: number | null;
  hour?: number | null;
  minute?: number | null;
  timezone?: string | null;
  channel_ids?: string[] | null;
  skip_unchanged?: boolean | null;
  enabled?: boolean | null;
  options?: ScheduleOptions | null;
}

export interface Seats {
  /** People the Business plan pays for */
  seats: number;
}

export interface SelectorWatchRequest {
  /** Any term to watch for: a brand, codename, username, email or card BIN */
  selector: string;
  /** A friendly name for this watch */
  label?: string;
  basis: string;
  /** Confirms there is a legitimate basis for watching this term */
  authorized: boolean;
}

export interface SetupFinish {
  email: string;
  setup_key: string;
  password: string;
  code: string;
}

export interface SetupStart {
  email: string;
  setup_key: string;
}

export interface SignIn {
  email: string;
  password: string;
}

export interface SignUp {
  email: string;
  password: string;
  first_name: string;
  last_name?: string;
  /** The owner only: an administrator API key */
  setup_key?: string;
}

export interface StartScanRequest {
  target: string;
  target_type?: EntityType | null;
  max_depth?: number;
  /** Skip modules that contact the target's own systems */
  passive_only?: boolean;
  enabled_modules?: string[] | null;
  concurrency_limit?: number;
  /** Why this target is being investigated, e.g. 'HackerOne program X, ticket #123' or 'CTF' */
  purpose: string;
  /** Confirms you are authorised to investigate this target */
  authorized: boolean;
  /** Egress route (see /api/opsec/routes) every request leaves through; 'direct': none */
  egress?: string | null;
  /** Case the scan belongs to: it uses the case's route and is linked to the case */
  case_id?: string | null;
  /** Username targets: also search likely variants (jane.roe, jane_roe, janeroe...) */
  handle_variants?: boolean;
}

export interface StatusRequest {
  ids: string[];
  status: "accepted" | "open" | "resolved";
  /** e.g. 'Password reset and sessions revoked' */
  note?: string;
}

export interface StepRun {
  /** For a step that searches a person: confirms it is necessary and proportionate to the case's purpose */
  necessity_confirmed?: boolean;
}

export interface StreamChange {
  enabled: boolean;
}

export interface SubjectCreate {
  /** How the person is referred to in the case */
  name: string;
  known?: Known;
  /** Confirms there is a legitimate purpose for researching this person */
  confirmed: boolean;
}

export interface SubjectOptions {
  /** After each search, preserve the pages of new likely candidates (up to 10) */
  capture_likely?: boolean | null;
  /** On confirming something, add the email addresses, phone numbers, usernames and accounts it shows (up to 5) to the known details and search them, without ticking them first */
  auto_search_found?: boolean | null;
  /** Ask a second analyst to review every finding marked theirs, not only the consequential ones */
  review_all?: boolean | null;
}

export interface SubjectUpdate {
  name?: string | null;
  known?: Known | null;
}

export interface SuggestionDecision {
  ids: string[];
  /** Accepting: search from them straight away */
  search?: boolean;
}

export interface SupplierRequest {
  name: string;
  domain: string;
  tier?: "critical" | "high" | "low" | "medium";
  data_access?: "internal" | "none" | "personal" | "sensitive";
  owner?: string;
  notes?: string;
  /** Why assessing this third party is legitimate */
  basis: string;
  /** Confirms there is a legitimate business reason to assess this supplier */
  authorized: boolean;
}

export interface SupplierUpdate {
  name?: string | null;
  tier?: ("critical" | "high" | "low" | "medium") | null;
  data_access?: ("internal" | "none" | "personal" | "sensitive") | null;
  owner?: string | null;
  notes?: string | null;
  min_grade_override?: ("A" | "B" | "C" | "D" | "F") | null;
}

export interface TakedownClose {
  reason?: string;
}

export interface TakedownRequest {
  /** A lookalike this watch found */
  domain: string;
  /** Who the report is from (signs it) */
  organisation?: string;
}

export interface TaskEdit {
  kind?: ("lead" | "task") | null;
  title?: string | null;
  body?: string | null;
  assignee?: string | null;
  due_on?: string | null;
  status?: ("doing" | "done" | "dropped" | "todo") | null;
  index?: number | null;
  target_type?: ("capture" | "item") | null;
  target_id?: string | null;
}

export interface TaskIn {
  kind?: "lead" | "task";
  title: string;
  body?: string;
  assignee?: string | null;
  due_on?: string | null;
  status?: "doing" | "done" | "dropped" | "todo";
  target_type?: ("capture" | "item") | null;
  target_id?: string | null;
}

export interface TestEmail {
  to?: string;
}

export interface TraceRequest {
  /** The evidence the passage is in */
  capture_id: string;
  /** The passage's index, as returned when the document was read */
  index: number;
  /** The passage, exactly as returned */
  quote: string;
  /** The names the claim is about */
  terms?: string[];
  /** Answer when the trace is finished (otherwise it runs on) */
  wait?: boolean;
}

export interface TranslateRequest {
  to?: "Arabic" | "Chinese" | "Dutch" | "English" | "French" | "German" | "Hindi" | "Italian" | "Japanese" | "Korean" | "Persian" | "Polish" | "Portuguese" | "Romanian" | "Russian" | "Spanish" | "Turkish" | "Ukrainian";
  /** Confirms the investigator agrees to send this document to Anthropic */
  acknowledged?: boolean;
}

export interface UnlockRequest {
  passphrase?: string | null;
  recovery_code?: string | null;
}

export interface UpdateChannelRequest {
  name?: string | null;
  min_severity?: ("critical" | "high" | "low" | "medium") | null;
  enabled?: boolean | null;
  destination?: Destination | null;
}

export interface UpdateMonitorRequest {
  enabled: boolean;
}

export interface UpdateTask {
  status?: ("accepted" | "fixed" | "in_progress" | "open" | "verified") | null;
  /** Empty string unassigns */
  assignee?: string | null;
  due_at?: string | null;
  severity?: ("critical" | "high" | "low" | "medium") | null;
  title?: string | null;
  description?: string | null;
  external_ref?: string | null;
  /** Required when accepting the risk (max 1 year) */
  accepted_until?: string | null;
  /** Why: recorded on the task's timeline */
  note?: string;
}

export interface UpdateUserRequest {
  role?: Role | null;
  disabled?: boolean | null;
}

export interface ValidationError {
  loc: (string | number)[];
  msg: string;
  type: string;
  input?: unknown;
  ctx?: Record<string, unknown>;
}

export interface VerifyRequest {
  markdown?: string;
  sources?: Record<string, argus__api__analyst_routes__Source>;
  /** An AI note to verify (its saved text is used) */
  note?: string | null;
  /** Confirms the investigator agrees to send this case's material to Anthropic */
  acknowledged?: boolean;
}

export interface WindowSearch {
  /** What to search for (a name in quotes, words, site:) */
  query?: string;
  /** From (DD/MM/YYYY, or YYYY-MM-DD) */
  since: string;
  /** To (DD/MM/YYYY, or YYYY-MM-DD); today when empty */
  until?: string;
  /** Search news rather than the whole web */
  news?: boolean;
  /** Also list a site's pages archived in the window */
  site?: string;
  /** Keep the results as a note in the case */
  save?: boolean;
}

export interface WorkspaceBody {
  name: string;
}

export interface argus__api__account_auth_routes__Code {
  code: string;
}

export interface argus__api__account_auth_routes__PasswordChange {
  current_password?: string;
  new_password: string;
}

export interface argus__api__analyst_routes__Source {
  kind: "document" | "entity" | "event" | "link" | "note" | "scan";
  id: string;
  title?: string;
}

export interface argus__api__approval_routes__Decision {
  note?: string;
}

export interface argus__api__approval_routes__Policy {
  actions: string[];
}

export interface argus__api__exposure_routes__WatchRequest {
  domain: string;
  /** Legal or trading name, to match leak-site posts */
  organisation?: string;
  basis: string;
  /** Confirms this is your organisation's domain, or one you are engaged to protect */
  authorized: boolean;
}

export interface argus__api__exposure_routes__WatchUpdate {
  enabled?: boolean | null;
  organisation?: string | null;
  interval_hours?: number | null;
}

export interface argus__api__fingerprint_watch_routes__WatchRequest {
  investigation_id: string;
  /** A fingerprint or certificate entity */
  entity_id: string;
  engine?: "censys" | "shodan";
  /** Every day (24) or every week (168) */
  interval_hours?: 168 | 24;
  severity?: "critical" | "high" | "low" | "medium";
}

export interface argus__api__owner_routes__Code {
  code: string;
}

export interface argus__api__owner_routes__PasswordChange {
  current: string;
  new: string;
}

export interface argus__api__people_routes__ImportRequest {
  investigation_id: string;
  /** The scan's entity ids to add */
  keys: string[];
  /** Also add the relationships between them */
  relationships?: boolean;
}

export interface argus__api__remediation_routes__Policy {
  sla_days?: Record<string, number>;
  auto_create?: "critical" | "high" | "off";
}

export interface argus__api__remediation_routes__Source {
  type: "attack_path" | "exposure" | "manual" | "supplier";
  /** attack_path: the scan */
  investigation_id?: string | null;
  /** attack_path: the path */
  path_id?: string | null;
  /** exposure: the finding */
  finding_id?: string | null;
  /** supplier: the supplier */
  supplier_id?: string | null;
  /** manual: what needs doing */
  title?: string | null;
  description?: string | null;
  severity?: ("critical" | "high" | "low" | "medium") | null;
  target?: string | null;
}

export interface argus__api__retention_routes__Policy {
  /** 0 keeps them forever */
  investigations_days?: number;
  alerts_days?: number;
  /** Closed or archived cases; legal hold always wins */
  cases_days?: number;
}

export interface argus__api__subject_routes__Decision {
  /** Confirming: search from it straight away */
  search?: boolean;
  /** Confirming: preserve the account's page as evidence now */
  capture?: boolean;
  note?: string;
}

export interface argus__api__subject_routes__WatchRequest {
  on: boolean;
}

export interface argus__api__supplier_routes__ImportRequest {
  csv: string;
  basis: string;
  authorized: boolean;
}

export interface argus__api__watch_routes__WatchRequest {
  platform: string;
  handle: string;
  interval_hours?: 168 | 24 | 6;
  /** Capture the profile page as evidence when it changes */
  capture_on_change?: boolean;
}

export interface argus__api__watch_routes__WatchUpdate {
  interval_hours?: (168 | 24 | 6) | null;
  capture_on_change?: boolean | null;
  enabled?: boolean | null;
}

/** Every operation: its path and query parameters, request body and successful answer. */
export interface Operations {
  /** Get Access Policy */
  "GET /api/access-policy": {
    response: unknown;
  };
  /** Set Access Policy */
  "PUT /api/access-policy": {
    body: NetworkPolicy;
    response: unknown;
  };
  /** My Account */
  "GET /api/account": {
    response: unknown;
  };
  /** Update Profile */
  "PATCH /api/account": {
    body: Profile;
    response: unknown;
  };
  /** Confirm Code */
  "POST /api/account/confirm": {
    body: argus__api__account_auth_routes__Code;
    response: unknown;
  };
  /** Delete My Account */
  "POST /api/account/delete": {
    body: DeleteMe;
    response: unknown;
  };
  /** Get Details */
  "GET /api/account/details": {
    response: unknown;
  };
  /** Save Details */
  "POST /api/account/details": {
    body: Details;
    response: unknown;
  };
  /** Change Password */
  "POST /api/account/password": {
    body: argus__api__account_auth_routes__PasswordChange;
    response: unknown;
  };
  /** New Recovery Codes */
  "POST /api/account/recovery-codes": {
    response: unknown;
  };
  /** End Other Sessions */
  "POST /api/account/sessions/end-others": {
    response: unknown;
  };
  /** Start Link */
  "POST /api/account/sign-ins/{name}": {
    path: {
      name: string;
    };
    response: unknown;
  };
  /** Unlink */
  "DELETE /api/account/sign-ins/{name}": {
    path: {
      name: string;
    };
    response: unknown;
  };
  /** List Accounts */
  "GET /api/accounts": {
    response: unknown;
  };
  /** Get Account */
  "GET /api/accounts/{account_id}": {
    path: {
      account_id: string;
    };
    response: unknown;
  };
  /** Update Account */
  "PATCH /api/accounts/{account_id}": {
    path: {
      account_id: string;
    };
    body: AccountUpdate;
    response: unknown;
  };
  /** Account Credits */
  "GET /api/accounts/{account_id}/credits": {
    path: {
      account_id: string;
    };
    response: unknown;
  };
  /** Add Credits */
  "POST /api/accounts/{account_id}/credits": {
    path: {
      account_id: string;
    };
    body: CreditsRequest;
    response: unknown;
  };
  /** Ai Policy */
  "GET /api/ai/policy": {
    response: unknown;
  };
  /** Set Ai Policy */
  "PUT /api/ai/policy": {
    body: AiPolicy;
    response: unknown;
  };
  /** List Alerts */
  "GET /api/alerts": {
    query?: {
      unacknowledged?: boolean;
      limit?: number;
      status?: string | null;
      assignee?: string | null;
    };
    response: unknown;
  };
  /** Alert Assignees */
  "GET /api/alerts/assignees": {
    response: unknown;
  };
  /** Alert Stats */
  "GET /api/alerts/stats": {
    query?: {
      days?: number;
    };
    response: unknown;
  };
  /** Get Alert */
  "GET /api/alerts/{alert_id}": {
    path: {
      alert_id: string;
    };
    response: unknown;
  };
  /** Update Alert */
  "PATCH /api/alerts/{alert_id}": {
    path: {
      alert_id: string;
    };
    body: AlertUpdate;
    response: unknown;
  };
  /** Acknowledge Alert */
  "POST /api/alerts/{alert_id}/acknowledge": {
    path: {
      alert_id: string;
    };
    response: unknown;
  };
  /** Comment Alert */
  "POST /api/alerts/{alert_id}/comments": {
    path: {
      alert_id: string;
    };
    body: AlertComment;
    response: unknown;
  };
  /** Analyst Status */
  "GET /api/analyst": {
    response: unknown;
  };
  /** List Annotations */
  "GET /api/annotations": {
    response: unknown;
  };
  /** List Tags */
  "GET /api/annotations/tags": {
    response: unknown;
  };
  /** Put Annotation */
  "PUT /api/annotations/{entity_id}": {
    path: {
      entity_id: string;
    };
    body: AnnotationBody;
    response: unknown;
  };
  /** Get Approval Policy */
  "GET /api/approval-policy": {
    response: unknown;
  };
  /** Set Approval Policy */
  "PUT /api/approval-policy": {
    body: argus__api__approval_routes__Policy;
    response: unknown;
  };
  /** List Approvals */
  "GET /api/approvals": {
    query?: {
      status?: "all" | "approved" | "expired" | "pending" | "rejected" | "used";
    };
    response: unknown;
  };
  /** Get Approval */
  "GET /api/approvals/{approval_id}": {
    path: {
      approval_id: string;
    };
    response: unknown;
  };
  /** Approve Request */
  "POST /api/approvals/{approval_id}/approve": {
    path: {
      approval_id: string;
    };
    body: argus__api__approval_routes__Decision;
    response: unknown;
  };
  /** Reject Request */
  "POST /api/approvals/{approval_id}/reject": {
    path: {
      approval_id: string;
    };
    body: argus__api__approval_routes__Decision;
    response: unknown;
  };
  /** List Audit Events */
  "GET /api/audit": {
    query?: {
      limit?: number;
      action?: string | null;
      actor_id?: string | null;
      scope?: string | null;
    };
    response: unknown;
  };
  /** List Anchors */
  "GET /api/audit/anchors": {
    query?: {
      limit?: number;
    };
    response: Record<string, unknown>;
  };
  /** Anchor Now */
  "POST /api/audit/anchors": {
    response: Record<string, unknown>;
  };
  /** Anchor Token */
  "GET /api/audit/anchors/{anchor_id}/token": {
    path: {
      anchor_id: string;
    };
    response: unknown;
  };
  /** Export Audit */
  "GET /api/audit/export": {
    query?: {
      format?: "csv" | "jsonl";
      since?: string | null;
      until?: string | null;
      action?: string | null;
      actor_id?: string | null;
      scope?: "all" | "workspace";
    };
    response: unknown;
  };
  /** List Streams */
  "GET /api/audit/streams": {
    response: unknown;
  };
  /** Create Stream */
  "POST /api/audit/streams": {
    body: NewStream;
    response: unknown;
  };
  /** Change Stream */
  "PATCH /api/audit/streams/{stream_id}": {
    path: {
      stream_id: string;
    };
    body: StreamChange;
    response: unknown;
  };
  /** Delete Stream */
  "DELETE /api/audit/streams/{stream_id}": {
    path: {
      stream_id: string;
    };
    response: void;
  };
  /** Verify Audit Chain */
  "GET /api/audit/verify": {
    response: unknown;
  };
  /** Auth Config */
  "GET /api/auth/config": {
    response: unknown;
  };
  /** Logout */
  "POST /api/auth/logout": {
    response: unknown;
  };
  /** My Sessions */
  "GET /api/auth/sessions": {
    response: unknown;
  };
  /** End My Other Sessions */
  "POST /api/auth/sessions/end-others": {
    response: unknown;
  };
  /** End My Session */
  "DELETE /api/auth/sessions/{session_id}": {
    path: {
      session_id: string;
    };
    response: void;
  };
  /** Backup Status */
  "GET /api/backups": {
    response: unknown;
  };
  /** Backup Check */
  "POST /api/backups/check": {
    body: BackupFile;
    response: unknown;
  };
  /** Backup Drill */
  "POST /api/backups/drill": {
    response: unknown;
  };
  /** Backup Restore Cancel */
  "POST /api/backups/restore/cancel": {
    response: unknown;
  };
  /** Backup Run */
  "POST /api/backups/run": {
    response: unknown;
  };
  /** Webhook */
  "POST /api/billing/webhook": {
    response: unknown;
  };
  /** Brand Protection Report */
  "POST /api/brand-protection/report": {
    body: BrandReportRequest;
    response: unknown;
  };
  /** Brand Protection Summary */
  "GET /api/brand-protection/summary": {
    query?: {
      days?: number;
    };
    response: unknown;
  };
  /** List Brand Watches */
  "GET /api/brand-watches": {
    response: unknown;
  };
  /** Create Brand Watch */
  "POST /api/brand-watches": {
    body: BrandWatchRequest;
    response: unknown;
  };
  /** Update Brand Watch */
  "PATCH /api/brand-watches/{watch_id}": {
    path: {
      watch_id: string;
    };
    body: BrandWatchUpdate;
    response: unknown;
  };
  /** Delete Brand Watch */
  "DELETE /api/brand-watches/{watch_id}": {
    path: {
      watch_id: string;
    };
    response: void;
  };
  /** Lookalike Case */
  "POST /api/brand-watches/{watch_id}/lookalikes/{domain}/case": {
    path: {
      watch_id: string;
      domain: string;
    };
    body: LookalikeCase;
    response: unknown;
  };
  /** Run Brand Watch */
  "POST /api/brand-watches/{watch_id}/run": {
    path: {
      watch_id: string;
    };
    response: unknown;
  };
  /** Draft Takedown */
  "POST /api/brand-watches/{watch_id}/takedowns": {
    path: {
      watch_id: string;
    };
    body: TakedownRequest;
    response: unknown;
  };
  /** Takedown Close */
  "POST /api/brand-watches/{watch_id}/takedowns/{domain}/close": {
    path: {
      watch_id: string;
      domain: string;
    };
    body: TakedownClose;
    response: unknown;
  };
  /** Takedown Reported */
  "POST /api/brand-watches/{watch_id}/takedowns/{domain}/reported": {
    path: {
      watch_id: string;
      domain: string;
    };
    response: unknown;
  };
  /** Business Accounts */
  "GET /api/business/accounts": {
    query?: {
      q?: string;
      status?: string;
      plan?: string;
      limit?: number;
    };
    response: unknown;
  };
  /** Business Accounts Csv */
  "GET /api/business/accounts.csv": {
    query?: {
      q?: string;
      status?: string;
      plan?: string;
    };
    response: unknown;
  };
  /** Business Summary */
  "GET /api/business/summary": {
    query?: {
      days?: number;
    };
    response: unknown;
  };
  /** List Campaigns */
  "GET /api/campaigns": {
    response: unknown;
  };
  /** Campaign Takedown */
  "POST /api/campaigns/{campaign_id}/takedown": {
    path: {
      campaign_id: string;
    };
    body: CampaignTakedown;
    response: unknown;
  };
  /** Get Case Policy */
  "GET /api/case-access/policy": {
    response: unknown;
  };
  /** Set Case Policy */
  "PUT /api/case-access/policy": {
    body: PolicyUpdate;
    response: unknown;
  };
  /** Restricted Cases */
  "GET /api/case-access/restricted": {
    response: unknown;
  };
  /** List Cases */
  /** @deprecated */
  "GET /api/cases": {
    response: unknown;
  };
  /** Create Case */
  "POST /api/cases": {
    body: CaseRequest;
    response: unknown;
  };
  /** Get Case */
  "GET /api/cases/{case_id}": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Update Case */
  "PATCH /api/cases/{case_id}": {
    path: {
      case_id: string;
    };
    body: CaseUpdate;
    response: unknown;
  };
  /** Delete Case */
  "DELETE /api/cases/{case_id}": {
    path: {
      case_id: string;
    };
    response: void;
  };
  /** Case Activity */
  "GET /api/cases/{case_id}/activity": {
    path: {
      case_id: string;
    };
    query?: {
      limit?: number;
    };
    response: unknown;
  };
  /** Run Analyst */
  "POST /api/cases/{case_id}/analyst": {
    path: {
      case_id: string;
    };
    body: AnalystRequest;
    response: unknown;
  };
  /** Check Draft */
  "POST /api/cases/{case_id}/analyst/check": {
    path: {
      case_id: string;
    };
    body: Draft;
    response: unknown;
  };
  /** Export Draft */
  "POST /api/cases/{case_id}/analyst/export": {
    path: {
      case_id: string;
    };
    body: Draft;
    response: unknown;
  };
  /** Save Draft */
  "POST /api/cases/{case_id}/analyst/notes": {
    path: {
      case_id: string;
    };
    body: SavedDraft;
    response: unknown;
  };
  /** Analyst Preview */
  "GET /api/cases/{case_id}/analyst/preview": {
    path: {
      case_id: string;
    };
    query?: {
      task?: "brief" | "extract" | "plan" | "report" | "verify";
      extra_chars?: number;
    };
    response: unknown;
  };
  /** Verify Draft */
  "POST /api/cases/{case_id}/analyst/verify": {
    path: {
      case_id: string;
    };
    body: VerifyRequest;
    response: unknown;
  };
  /** List Batches */
  "GET /api/cases/{case_id}/batches": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Start Batch */
  "POST /api/cases/{case_id}/batches": {
    path: {
      case_id: string;
    };
    body: BatchRequest;
    response: unknown;
  };
  /** Batch Preview */
  "GET /api/cases/{case_id}/batches/preview": {
    path: {
      case_id: string;
    };
    query?: {
      kind?: "extract" | "translate";
    };
    response: unknown;
  };
  /** Get Batch */
  "GET /api/cases/{case_id}/batches/{batch_id}": {
    path: {
      case_id: string;
      batch_id: string;
    };
    query?: {
      refresh?: boolean;
    };
    response: unknown;
  };
  /** Cancel Batch */
  "POST /api/cases/{case_id}/batches/{batch_id}/cancel": {
    path: {
      case_id: string;
      batch_id: string;
    };
    response: unknown;
  };
  /** Case Board */
  "GET /api/cases/{case_id}/board": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Add Task */
  "POST /api/cases/{case_id}/board": {
    path: {
      case_id: string;
    };
    body: TaskIn;
    response: unknown;
  };
  /** Change Task */
  "PATCH /api/cases/{case_id}/board/{task_id}": {
    path: {
      case_id: string;
      task_id: string;
    };
    body: TaskEdit;
    response: unknown;
  };
  /** Remove Task */
  "DELETE /api/cases/{case_id}/board/{task_id}": {
    path: {
      case_id: string;
      task_id: string;
    };
    response: void;
  };
  /** Break Glass History */
  "GET /api/cases/{case_id}/break-glass": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Break Glass */
  "POST /api/cases/{case_id}/break-glass": {
    path: {
      case_id: string;
    };
    body: BreakGlassRequest;
    response: unknown;
  };
  /** End Break Glass */
  "DELETE /api/cases/{case_id}/break-glass/{grant_id}": {
    path: {
      case_id: string;
      grant_id: string;
    };
    response: void;
  };
  /** Capture Page */
  "POST /api/cases/{case_id}/captures": {
    path: {
      case_id: string;
    };
    body: CaptureRequest;
    response: unknown;
  };
  /** Check Director */
  "POST /api/cases/{case_id}/checks/director": {
    path: {
      case_id: string;
    };
    body: DirectorCheck;
    response: unknown;
  };
  /** Trace Citations */
  "POST /api/cases/{case_id}/citations/trace": {
    path: {
      case_id: string;
    };
    body: TraceRequest;
    response: unknown;
  };
  /** Get Trace */
  "GET /api/cases/{case_id}/citations/{item_id}": {
    path: {
      case_id: string;
      item_id: string;
    };
    response: unknown;
  };
  /** List Comments */
  "GET /api/cases/{case_id}/comments": {
    path: {
      case_id: string;
    };
    query?: {
      seen?: boolean;
    };
    response: unknown;
  };
  /** Add Comment */
  "POST /api/cases/{case_id}/comments": {
    path: {
      case_id: string;
    };
    body: CommentIn;
    response: unknown;
  };
  /** Change Comment */
  "PATCH /api/cases/{case_id}/comments/{comment_id}": {
    path: {
      case_id: string;
      comment_id: string;
    };
    body: CommentEdit;
    response: unknown;
  };
  /** Remove Comment */
  "DELETE /api/cases/{case_id}/comments/{comment_id}": {
    path: {
      case_id: string;
      comment_id: string;
    };
    response: void;
  };
  /** Coverage Check */
  "POST /api/cases/{case_id}/coverage": {
    path: {
      case_id: string;
    };
    body: CoverageCheck;
    response: unknown;
  };
  /** Read Document */
  "POST /api/cases/{case_id}/documents/read": {
    path: {
      case_id: string;
    };
    body: DocumentRead;
    response: unknown;
  };
  /** Keep Passage */
  "POST /api/cases/{case_id}/documents/{capture_id}/passages": {
    path: {
      case_id: string;
      capture_id: string;
    };
    body: PassageSave;
    response: unknown;
  };
  /** Case Dpia */
  "GET /api/cases/{case_id}/dpia": {
    path: {
      case_id: string;
    };
    query?: {
      format?: string;
    };
    response: unknown;
  };
  /** Entity Profile */
  "GET /api/cases/{case_id}/entities/{item_id}/profile": {
    path: {
      case_id: string;
      item_id: string;
    };
    response: unknown;
  };
  /** Entity Profile Pdf */
  "POST /api/cases/{case_id}/entities/{item_id}/profile.pdf": {
    path: {
      case_id: string;
      item_id: string;
    };
    body: ExportRequest;
    response: unknown;
  };
  /** Translate Document */
  "POST /api/cases/{case_id}/evidence/{capture_id}/translation": {
    path: {
      case_id: string;
      capture_id: string;
    };
    body: TranslateRequest;
    response: unknown;
  };
  /** Save Translation */
  "POST /api/cases/{case_id}/evidence/{capture_id}/translation/note": {
    path: {
      case_id: string;
      capture_id: string;
    };
    body: SavedTranslation;
    response: unknown;
  };
  /** Translation Preview */
  "GET /api/cases/{case_id}/evidence/{capture_id}/translation/preview": {
    path: {
      case_id: string;
      capture_id: string;
    };
    response: unknown;
  };
  /** Export Bundle */
  "GET /api/cases/{case_id}/export": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Image Search */
  "POST /api/cases/{case_id}/image-search": {
    path: {
      case_id: string;
    };
    body: ImageSearch;
    response: unknown;
  };
  /** List Imports */
  "GET /api/cases/{case_id}/imports": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Import Data */
  "POST /api/cases/{case_id}/imports": {
    path: {
      case_id: string;
    };
    body: FormData;
    response: unknown;
  };
  /** Read Import */
  "GET /api/cases/{case_id}/imports/{capture_id}": {
    path: {
      case_id: string;
      capture_id: string;
    };
    response: unknown;
  };
  /** Place Cells */
  "POST /api/cases/{case_id}/imports/{capture_id}/cells": {
    path: {
      case_id: string;
      capture_id: string;
    };
    response: unknown;
  };
  /** Add Item */
  "POST /api/cases/{case_id}/items": {
    path: {
      case_id: string;
    };
    body: ItemRequest;
    response: unknown;
  };
  /** Update Item */
  "PATCH /api/cases/{case_id}/items/{item_id}": {
    path: {
      case_id: string;
      item_id: string;
    };
    body: ItemUpdate;
    response: unknown;
  };
  /** Delete Item */
  "DELETE /api/cases/{case_id}/items/{item_id}": {
    path: {
      case_id: string;
      item_id: string;
    };
    response: void;
  };
  /** Geocode Item */
  "POST /api/cases/{case_id}/items/{item_id}/geocode": {
    path: {
      case_id: string;
      item_id: string;
    };
    response: unknown;
  };
  /** Set Legal Hold */
  "PUT /api/cases/{case_id}/legal-hold": {
    path: {
      case_id: string;
    };
    body: LegalHold;
    response: unknown;
  };
  /** Case Live */
  "GET /api/cases/{case_id}/live": {
    path: {
      case_id: string;
    };
    query?: {
      tab?: string;
      wait?: number;
      case_version?: string;
      comments_version?: string;
      board_version?: string;
      viewers?: string;
    };
    response: unknown;
  };
  /** Leave Case */
  "DELETE /api/cases/{case_id}/live": {
    path: {
      case_id: string;
    };
    response: void;
  };
  /** Case Network */
  "GET /api/cases/{case_id}/network": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Network Report */
  "POST /api/cases/{case_id}/network.pdf": {
    path: {
      case_id: string;
    };
    body: ExportRequest;
    response: unknown;
  };
  /** Case Path */
  "GET /api/cases/{case_id}/network/path": {
    path: {
      case_id: string;
    };
    query: {
      source: string;
      target: string;
    };
    response: unknown;
  };
  /** Case Suggestions */
  "GET /api/cases/{case_id}/network/suggestions": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Page History Lookup */
  "GET /api/cases/{case_id}/page-history": {
    path: {
      case_id: string;
    };
    query: {
      url: string;
    };
    response: unknown;
  };
  /** Case People */
  "GET /api/cases/{case_id}/people": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Case Places */
  "GET /api/cases/{case_id}/places": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Export Places */
  "GET /api/cases/{case_id}/places.kml": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Case Plans */
  "GET /api/cases/{case_id}/plans": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Propose Plan */
  "POST /api/cases/{case_id}/plans": {
    path: {
      case_id: string;
    };
    body: PlanRequest;
    response: unknown;
  };
  /** Dismiss Step */
  "POST /api/cases/{case_id}/plans/{plan_id}/steps/{n}/dismiss": {
    path: {
      case_id: string;
      plan_id: string;
      n: number;
    };
    response: unknown;
  };
  /** Run Step */
  "POST /api/cases/{case_id}/plans/{plan_id}/steps/{n}/run": {
    path: {
      case_id: string;
      plan_id: string;
      n: number;
    };
    body: StepRun;
    response: unknown;
  };
  /** Case Runs */
  "GET /api/cases/{case_id}/playbooks": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Start Run */
  "POST /api/cases/{case_id}/playbooks": {
    path: {
      case_id: string;
    };
    body: PlaybookRequest;
    response: unknown;
  };
  /** Get Run */
  "GET /api/cases/{case_id}/playbooks/{run_id}": {
    path: {
      case_id: string;
      run_id: string;
    };
    response: unknown;
  };
  /** Cancel Run */
  "POST /api/cases/{case_id}/playbooks/{run_id}/cancel": {
    path: {
      case_id: string;
      run_id: string;
    };
    response: unknown;
  };
  /** Case Questions */
  "GET /api/cases/{case_id}/questions": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Add Question */
  "POST /api/cases/{case_id}/questions": {
    path: {
      case_id: string;
    };
    body: QuestionIn;
    response: unknown;
  };
  /** Case Question */
  "GET /api/cases/{case_id}/questions/{question_id}": {
    path: {
      case_id: string;
      question_id: string;
    };
    response: unknown;
  };
  /** Change Question */
  "PATCH /api/cases/{case_id}/questions/{question_id}": {
    path: {
      case_id: string;
      question_id: string;
    };
    body: QuestionEdit;
    response: unknown;
  };
  /** Remove Question */
  "DELETE /api/cases/{case_id}/questions/{question_id}": {
    path: {
      case_id: string;
      question_id: string;
    };
    response: void;
  };
  /** Case Readiness */
  "GET /api/cases/{case_id}/readiness": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Case Report */
  "GET /api/cases/{case_id}/report.html": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Studio List Drafts */
  "GET /api/cases/{case_id}/reports": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Studio Add Draft */
  "POST /api/cases/{case_id}/reports": {
    path: {
      case_id: string;
    };
    body: DraftIn;
    response: unknown;
  };
  /** Studio Get Draft */
  "GET /api/cases/{case_id}/reports/{draft_id}": {
    path: {
      case_id: string;
      draft_id: string;
    };
    query?: {
      redact?: boolean;
    };
    response: unknown;
  };
  /** Studio Save Draft */
  "PATCH /api/cases/{case_id}/reports/{draft_id}": {
    path: {
      case_id: string;
      draft_id: string;
    };
    body: DraftEdit;
    response: unknown;
  };
  /** Studio Delete Draft */
  "DELETE /api/cases/{case_id}/reports/{draft_id}": {
    path: {
      case_id: string;
      draft_id: string;
    };
    response: void;
  };
  /** Studio Export Draft */
  "GET /api/cases/{case_id}/reports/{draft_id}/export": {
    path: {
      case_id: string;
      draft_id: string;
    };
    query?: {
      format?: "docx" | "html" | "pdf";
      redact?: boolean;
    };
    response: unknown;
  };
  /** Case Reviews */
  "GET /api/cases/{case_id}/reviews": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Scan People */
  "GET /api/cases/{case_id}/scan-people": {
    path: {
      case_id: string;
    };
    query?: {
      investigation_id?: string | null;
    };
    response: unknown;
  };
  /** Import Scan People */
  "POST /api/cases/{case_id}/scan-people": {
    path: {
      case_id: string;
    };
    body: argus__api__people_routes__ImportRequest;
    response: unknown;
  };
  /** Window Search */
  "POST /api/cases/{case_id}/search/window": {
    path: {
      case_id: string;
    };
    body: WindowSearch;
    response: unknown;
  };
  /** List Subjects */
  "GET /api/cases/{case_id}/subjects": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Create Subject */
  "POST /api/cases/{case_id}/subjects": {
    path: {
      case_id: string;
    };
    body: SubjectCreate;
    response: unknown;
  };
  /** Get Subject */
  "GET /api/cases/{case_id}/subjects/{subject_id}": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Update Subject */
  "PUT /api/cases/{case_id}/subjects/{subject_id}": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: SubjectUpdate;
    response: unknown;
  };
  /** Delete Subject */
  "DELETE /api/cases/{case_id}/subjects/{subject_id}": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: void;
  };
  /** Subject Associates */
  "GET /api/cases/{case_id}/subjects/{subject_id}/associates": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Get Breaches */
  "GET /api/cases/{case_id}/subjects/{subject_id}/breaches": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Run Breaches */
  "POST /api/cases/{case_id}/subjects/{subject_id}/breaches": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Reveal Password */
  "POST /api/cases/{case_id}/subjects/{subject_id}/breaches/reveal": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: RevealRequest;
    response: unknown;
  };
  /** Challenge Candidate */
  "POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/challenge": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    body: ChallengeRequest;
    response: unknown;
  };
  /** Confirm Candidate */
  "POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/confirm": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    body: argus__api__subject_routes__Decision;
    response: unknown;
  };
  /** Get Grading */
  "GET /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    response: unknown;
  };
  /** Set Grading */
  "PUT /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    body: GradeBody;
    response: unknown;
  };
  /** Clear Grading */
  "DELETE /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    response: unknown;
  };
  /** Weigh Hypotheses */
  "POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    body: HypothesesRequest;
    response: unknown;
  };
  /** Add Hypothesis Evidence */
  "POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses/evidence": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    body: HypothesisEvidence;
    response: unknown;
  };
  /** Remove Hypothesis Evidence */
  "DELETE /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses/evidence/{evidence_id}": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
      evidence_id: string;
    };
    response: unknown;
  };
  /** Read Candidate */
  "POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/read": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    body: ReadRequest;
    response: unknown;
  };
  /** Reject Candidate */
  "POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/reject": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    body: argus__api__subject_routes__Decision;
    response: unknown;
  };
  /** Reopen Candidate */
  "POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/reopen": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    response: unknown;
  };
  /** Get Review */
  "GET /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/review": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    response: unknown;
  };
  /** Review Finding */
  "POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/review": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    body: ReviewVerdict;
    response: unknown;
  };
  /** Ask Review */
  "POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/review/ask": {
    path: {
      case_id: string;
      subject_id: string;
      candidate_id: string;
    };
    body: ReviewAsk;
    response: unknown;
  };
  /** Subject Clusters */
  "GET /api/cases/{case_id}/subjects/{subject_id}/clusters": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Subject Coverage */
  "GET /api/cases/{case_id}/subjects/{subject_id}/coverage": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Add Answers */
  "POST /api/cases/{case_id}/subjects/{subject_id}/coverage/answers": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: Answers;
    response: unknown;
  };
  /** Get Subject Dossier */
  "GET /api/cases/{case_id}/subjects/{subject_id}/dossier": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Subject Dossier */
  "POST /api/cases/{case_id}/subjects/{subject_id}/dossier": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: DossierRequest;
    response: unknown;
  };
  /** Add Client Evidence */
  "POST /api/cases/{case_id}/subjects/{subject_id}/evidence": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: FormData;
    response: unknown;
  };
  /** Remove Client Evidence */
  "DELETE /api/cases/{case_id}/subjects/{subject_id}/evidence/{evidence_id}": {
    path: {
      case_id: string;
      subject_id: string;
      evidence_id: string;
    };
    response: unknown;
  };
  /** Import Export */
  "POST /api/cases/{case_id}/subjects/{subject_id}/exports": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: FormData;
    response: unknown;
  };
  /** Remove Export */
  "DELETE /api/cases/{case_id}/subjects/{subject_id}/exports/{export_id}": {
    path: {
      case_id: string;
      subject_id: string;
      export_id: string;
    };
    response: unknown;
  };
  /** Subject Graph */
  "GET /api/cases/{case_id}/subjects/{subject_id}/graph": {
    path: {
      case_id: string;
      subject_id: string;
    };
    query?: {
      include_rejected?: boolean;
    };
    response: unknown;
  };
  /** Get Leads */
  "GET /api/cases/{case_id}/subjects/{subject_id}/leads": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Lead Answer */
  "POST /api/cases/{case_id}/subjects/{subject_id}/leads/answer": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: LeadAnswer;
    response: unknown;
  };
  /** Lead Excerpt */
  "POST /api/cases/{case_id}/subjects/{subject_id}/leads/excerpt": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: LeadExcerpt;
    response: unknown;
  };
  /** Follow Lead */
  "POST /api/cases/{case_id}/subjects/{subject_id}/leads/follow": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: LeadFollow;
    response: unknown;
  };
  /** Lead Page */
  "POST /api/cases/{case_id}/subjects/{subject_id}/leads/page": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: FormData;
    response: unknown;
  };
  /** Remove Lead Page */
  "DELETE /api/cases/{case_id}/subjects/{subject_id}/leads/page/{candidate}": {
    path: {
      case_id: string;
      subject_id: string;
      candidate: string;
    };
    response: unknown;
  };
  /** Keep Lead */
  "POST /api/cases/{case_id}/subjects/{subject_id}/leads/{clue_id}/keep": {
    path: {
      case_id: string;
      subject_id: string;
      clue_id: string;
    };
    body: LeadKeep;
    response: unknown;
  };
  /** Forget Learned */
  "POST /api/cases/{case_id}/subjects/{subject_id}/learned/forget": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: ForgetRequest;
    response: unknown;
  };
  /** Name Variants */
  "POST /api/cases/{case_id}/subjects/{subject_id}/name-variants": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Subject Next Checks */
  "GET /api/cases/{case_id}/subjects/{subject_id}/next-checks": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Set Subject Options */
  "PUT /api/cases/{case_id}/subjects/{subject_id}/options": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: SubjectOptions;
    response: unknown;
  };
  /** Add Photo */
  "POST /api/cases/{case_id}/subjects/{subject_id}/photo": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: FormData;
    response: unknown;
  };
  /** Remove Photo */
  "DELETE /api/cases/{case_id}/subjects/{subject_id}/photo": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Recheck Findings */
  "POST /api/cases/{case_id}/subjects/{subject_id}/recheck": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Run Subject */
  "POST /api/cases/{case_id}/subjects/{subject_id}/run": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: RunRequest;
    response: unknown;
  };
  /** Cancel Subject Run */
  "POST /api/cases/{case_id}/subjects/{subject_id}/run/cancel": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Accept Suggestions */
  "POST /api/cases/{case_id}/subjects/{subject_id}/suggestions/accept": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: SuggestionDecision;
    response: unknown;
  };
  /** Dismiss Suggestions */
  "POST /api/cases/{case_id}/subjects/{subject_id}/suggestions/dismiss": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: SuggestionDecision;
    response: unknown;
  };
  /** Subject Timeline */
  "GET /api/cases/{case_id}/subjects/{subject_id}/timeline": {
    path: {
      case_id: string;
      subject_id: string;
    };
    query?: {
      include_open?: boolean;
    };
    response: unknown;
  };
  /** Guess Usernames */
  "POST /api/cases/{case_id}/subjects/{subject_id}/usernames/guess": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Subject Wallets */
  "GET /api/cases/{case_id}/subjects/{subject_id}/wallets": {
    path: {
      case_id: string;
      subject_id: string;
    };
    response: unknown;
  };
  /** Set Watch */
  "PUT /api/cases/{case_id}/subjects/{subject_id}/watch": {
    path: {
      case_id: string;
      subject_id: string;
    };
    body: argus__api__subject_routes__WatchRequest;
    response: unknown;
  };
  /** Case Timeline */
  "GET /api/cases/{case_id}/timeline": {
    path: {
      case_id: string;
    };
    query?: {
      facts?: boolean;
    };
    response: unknown;
  };
  /** Export Timeline */
  "GET /api/cases/{case_id}/timeline.csv": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Upload Evidence */
  "POST /api/cases/{case_id}/uploads": {
    path: {
      case_id: string;
    };
    body: FormData;
    response: unknown;
  };
  /** List Account Watches */
  "GET /api/cases/{case_id}/watches": {
    path: {
      case_id: string;
    };
    response: unknown;
  };
  /** Add Account Watch */
  "POST /api/cases/{case_id}/watches": {
    path: {
      case_id: string;
    };
    body: argus__api__watch_routes__WatchRequest;
    response: unknown;
  };
  /** Update Account Watch */
  "PATCH /api/cases/{case_id}/watches/{watch_id}": {
    path: {
      case_id: string;
      watch_id: string;
    };
    body: argus__api__watch_routes__WatchUpdate;
    response: unknown;
  };
  /** Delete Account Watch */
  "DELETE /api/cases/{case_id}/watches/{watch_id}": {
    path: {
      case_id: string;
      watch_id: string;
    };
    response: void;
  };
  /** Check Account Watch */
  "POST /api/cases/{case_id}/watches/{watch_id}/check": {
    path: {
      case_id: string;
      watch_id: string;
    };
    response: unknown;
  };
  /** Account Watch History */
  "GET /api/cases/{case_id}/watches/{watch_id}/history": {
    path: {
      case_id: string;
      watch_id: string;
    };
    response: unknown;
  };
  /** Compliance */
  "GET /api/compliance": {
    response: unknown;
  };
  /** Evidence Pack */
  "GET /api/compliance/evidence.json": {
    response: unknown;
  };
  /** Export Framework Csv */
  "GET /api/compliance/{framework_id}/export.csv": {
    path: {
      framework_id: string;
    };
    response: unknown;
  };
  /** Demo Status */
  "GET /api/demo": {
    response: unknown;
  };
  /** Load Demo Investigation */
  "POST /api/demo": {
    response: unknown;
  };
  /** Remove Demo */
  "DELETE /api/demo": {
    response: void;
  };
  /** Search Entities */
  "GET /api/entities/search": {
    query: {
      q: string;
      type?: EntityType | null;
      limit?: number;
    };
    response: unknown;
  };
  /** Get Capture */
  "GET /api/evidence/{capture_id}": {
    path: {
      capture_id: string;
    };
    response: unknown;
  };
  /** Get File */
  "GET /api/evidence/{capture_id}/files/{name}": {
    path: {
      capture_id: string;
      name: string;
    };
    query?: {
      download?: boolean;
    };
    response: unknown;
  };
  /** Evidence Clean Copy */
  "GET /api/evidence/{capture_id}/files/{name}/clean": {
    path: {
      capture_id: string;
      name: string;
    };
    response: unknown;
  };
  /** Evidence Error Level */
  "GET /api/evidence/{capture_id}/files/{name}/error-level": {
    path: {
      capture_id: string;
      name: string;
    };
    response: unknown;
  };
  /** Inspect Evidence File */
  "GET /api/evidence/{capture_id}/files/{name}/inspect": {
    path: {
      capture_id: string;
      name: string;
    };
    response: unknown;
  };
  /** Get Timestamp */
  "GET /api/evidence/{capture_id}/timestamp.tsr": {
    path: {
      capture_id: string;
    };
    response: unknown;
  };
  /** Verify Capture */
  "POST /api/evidence/{capture_id}/verify": {
    path: {
      capture_id: string;
    };
    response: unknown;
  };
  /** Executive Overview */
  "GET /api/executive": {
    query?: {
      days?: number;
    };
    response: unknown;
  };
  /** Board Report */
  "POST /api/executive/report": {
    body: BoardReportRequest;
    response: unknown;
  };
  /** Exposure Overview */
  "GET /api/exposure": {
    query?: {
      status?: "accepted" | "all" | "open" | "resolved";
      reveal?: boolean;
    };
    response: unknown;
  };
  /** Export Exposure */
  "GET /api/exposure/export.csv": {
    query?: {
      status?: "all" | "open";
    };
    response: unknown;
  };
  /** Set Status */
  "POST /api/exposure/findings/status": {
    body: StatusRequest;
    response: unknown;
  };
  /** Create Selector Watch */
  "POST /api/exposure/selectors": {
    body: SelectorWatchRequest;
    response: unknown;
  };
  /** Create Watch */
  "POST /api/exposure/watches": {
    body: argus__api__exposure_routes__WatchRequest;
    response: unknown;
  };
  /** Update Watch */
  "PATCH /api/exposure/watches/{watch_id}": {
    path: {
      watch_id: string;
    };
    body: argus__api__exposure_routes__WatchUpdate;
    response: unknown;
  };
  /** Delete Watch */
  "DELETE /api/exposure/watches/{watch_id}": {
    path: {
      watch_id: string;
    };
    response: void;
  };
  /** Check Now */
  "POST /api/exposure/watches/{watch_id}/check": {
    path: {
      watch_id: string;
    };
    response: unknown;
  };
  /** List Fingerprint Watches */
  "GET /api/fingerprint-watches": {
    response: unknown;
  };
  /** Create Fingerprint Watch */
  "POST /api/fingerprint-watches": {
    body: argus__api__fingerprint_watch_routes__WatchRequest;
    response: unknown;
  };
  /** Delete Fingerprint Watch */
  "DELETE /api/fingerprint-watches/{watch_id}": {
    path: {
      watch_id: string;
    };
    response: void;
  };
  /** Run Fingerprint Watch */
  "POST /api/fingerprint-watches/{watch_id}/run": {
    path: {
      watch_id: string;
    };
    response: unknown;
  };
  /** Health */
  "GET /api/health": {
    response: unknown;
  };
  /** Hunt */
  "POST /api/hunt": {
    body: HuntRequest;
    response: unknown;
  };
  /** Image Search Status */
  "GET /api/image-search": {
    response: unknown;
  };
  /** Inbox */
  "GET /api/inbox": {
    query?: {
      unread?: boolean;
      limit?: number;
    };
    response: unknown;
  };
  /** Inbox Read */
  "POST /api/inbox/read": {
    body: InboxRead;
    response: unknown;
  };
  /** Last Integrity Check */
  "GET /api/integrity": {
    response: unknown;
  };
  /** Run Integrity Check */
  "POST /api/integrity/check": {
    response: unknown;
  };
  /** Internet Search Status */
  "GET /api/internet-search": {
    response: unknown;
  };
  /** Investigate */
  "POST /api/investigate": {
    body: InvestigateRequest;
    response: unknown;
  };
  /** Get Investigation */
  "GET /api/investigation/{inv_id}": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Delete Investigation */
  "DELETE /api/investigation/{inv_id}": {
    path: {
      inv_id: string;
    };
    response: void;
  };
  /** Get Attack Mapping */
  "GET /api/investigation/{inv_id}/attack": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Cancel Investigation */
  "POST /api/investigation/{inv_id}/cancel": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Diff Investigation */
  "GET /api/investigation/{inv_id}/diff": {
    path: {
      inv_id: string;
    };
    query?: {
      against?: string | null;
    };
    response: unknown;
  };
  /** Export Graph Csv */
  "GET /api/investigation/{inv_id}/export/csv": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Export Graph Json */
  "GET /api/investigation/{inv_id}/export/json": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Export Attack Navigator */
  "GET /api/investigation/{inv_id}/export/navigator": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Export Stix */
  "GET /api/investigation/{inv_id}/export/stix": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Get Investigation Graph */
  "GET /api/investigation/{inv_id}/graph": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Intel */
  "GET /api/investigation/{inv_id}/intel": {
    path: {
      inv_id: string;
    };
    response: Record<string, unknown>;
  };
  /** Lookup */
  "POST /api/investigation/{inv_id}/intel/lookup": {
    path: {
      inv_id: string;
    };
    body?: LookupRequest | null;
    response: Record<string, unknown>;
  };
  /** Push */
  "POST /api/investigation/{inv_id}/intel/{channel_id}/push": {
    path: {
      inv_id: string;
      channel_id: string;
    };
    response: Record<string, unknown>;
  };
  /** Internet Search Pivot */
  "POST /api/investigation/{inv_id}/internet-search": {
    path: {
      inv_id: string;
    };
    body?: InternetSearchRequest | null;
    response: unknown;
  };
  /** Link Analysis */
  "GET /api/investigation/{inv_id}/links": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Get Attack Paths */
  "GET /api/investigation/{inv_id}/paths": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Get People */
  "GET /api/investigation/{inv_id}/people": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Query Graph */
  "POST /api/investigation/{inv_id}/query": {
    path: {
      inv_id: string;
    };
    body?: GraphQueryRequest | null;
    response: unknown;
  };
  /** Get Rating */
  "GET /api/investigation/{inv_id}/rating": {
    path: {
      inv_id: string;
    };
    response: unknown;
  };
  /** Generate Report */
  "POST /api/investigation/{inv_id}/report": {
    path: {
      inv_id: string;
    };
    body?: ReportRequest | null;
    response: unknown;
  };
  /** List Investigations */
  /** @deprecated */
  "GET /api/investigations": {
    query?: {
      limit?: number;
      offset?: number;
      status?: InvestigationStatus | null;
      target?: string | null;
    };
    response: unknown;
  };
  /** List Keys */
  "GET /api/keys": {
    query?: {
      scope?: string;
    };
    response: unknown;
  };
  /** Create Key */
  "POST /api/keys": {
    body: CreateKeyRequest;
    response: unknown;
  };
  /** Key Report */
  "GET /api/keys/report": {
    response: unknown;
  };
  /** Set Key Networks */
  "PATCH /api/keys/{key_id}": {
    path: {
      key_id: string;
    };
    body: KeyNetworks;
    response: unknown;
  };
  /** Revoke Key */
  "DELETE /api/keys/{key_id}": {
    path: {
      key_id: string;
    };
    response: void;
  };
  /** Rotate Key */
  "POST /api/keys/{key_id}/rotate": {
    path: {
      key_id: string;
    };
    body: RotateKey;
    response: unknown;
  };
  /** Knowledge Entity */
  /** @deprecated */
  "GET /api/knowledge/entity": {
    query: {
      type: string;
      value: string;
      investigation_id: string;
    };
    response: Record<string, unknown>;
  };
  /** Sightings */
  "GET /api/knowledge/sightings": {
    query: {
      type: string;
      value: string;
      investigation_id?: string | null;
    };
    response: Record<string, unknown>;
  };
  /** Legal Index */
  "GET /api/legal": {
    response: unknown;
  };
  /** Live */
  "GET /api/live": {
    response: unknown;
  };
  /** Map Tile */
  "GET /api/map/tiles/{z}/{x}/{y}.png": {
    path: {
      z: number;
      x: number;
      y: number;
    };
    response: unknown;
  };
  /** Whoami */
  "GET /api/me": {
    response: unknown;
  };
  /** Mfa Setup */
  "POST /api/mfa/setup": {
    response: unknown;
  };
  /** Mfa Setup Finish */
  "POST /api/mfa/setup/finish": {
    body: argus__api__account_auth_routes__Code;
    response: unknown;
  };
  /** List Modules */
  "GET /api/modules": {
    response: unknown;
  };
  /** List Monitors */
  "GET /api/monitors": {
    response: unknown;
  };
  /** Create Monitor */
  "POST /api/monitors": {
    body: CreateMonitorRequest;
    response: unknown;
  };
  /** Update Monitor */
  "PATCH /api/monitors/{monitor_id}": {
    path: {
      monitor_id: string;
    };
    body: UpdateMonitorRequest;
    response: unknown;
  };
  /** Delete Monitor */
  "DELETE /api/monitors/{monitor_id}": {
    path: {
      monitor_id: string;
    };
    response: void;
  };
  /** Capabilities */
  "GET /api/notifications/capabilities": {
    response: unknown;
  };
  /** List Channels */
  "GET /api/notifications/channels": {
    response: unknown;
  };
  /** Create Channel */
  "POST /api/notifications/channels": {
    body: CreateChannelRequest;
    response: unknown;
  };
  /** Update Channel */
  "PATCH /api/notifications/channels/{channel_id}": {
    path: {
      channel_id: string;
    };
    body: UpdateChannelRequest;
    response: unknown;
  };
  /** Delete Channel */
  "DELETE /api/notifications/channels/{channel_id}": {
    path: {
      channel_id: string;
    };
    response: void;
  };
  /** Rotate Secret */
  "POST /api/notifications/channels/{channel_id}/rotate-secret": {
    path: {
      channel_id: string;
    };
    response: unknown;
  };
  /** Send Test */
  "POST /api/notifications/channels/{channel_id}/test": {
    path: {
      channel_id: string;
    };
    response: unknown;
  };
  /** List Deliveries */
  "GET /api/notifications/deliveries": {
    query?: {
      channel_id?: string | null;
      status?: ("cancelled" | "delivered" | "failed" | "pending" | "sending") | null;
      limit?: number;
    };
    response: unknown;
  };
  /** Retry Delivery */
  "POST /api/notifications/deliveries/{delivery_id}/retry": {
    path: {
      delivery_id: string;
    };
    response: unknown;
  };
  /** Onboarding */
  "GET /api/onboarding": {
    response: unknown;
  };
  /** List Routes */
  "GET /api/opsec/routes": {
    response: unknown;
  };
  /** Verify Route */
  "POST /api/opsec/routes/{name}/check": {
    path: {
      name: string;
    };
    response: unknown;
  };
  /** Owner Authenticator Finish */
  "POST /api/owner/authenticator/finish": {
    body: argus__api__owner_routes__Code;
    response: unknown;
  };
  /** Owner Authenticator Start */
  "POST /api/owner/authenticator/start": {
    response: unknown;
  };
  /** Owner Confirm */
  "POST /api/owner/confirm": {
    body: argus__api__owner_routes__Code;
    response: unknown;
  };
  /** Console Activity */
  "GET /api/owner/console/activity": {
    query?: {
      limit?: number;
      action?: string;
    };
    response: unknown;
  };
  /** Console Ai Usage */
  "GET /api/owner/console/ai-usage": {
    response: unknown;
  };
  /** Console Alerts */
  "GET /api/owner/console/alerts": {
    response: unknown;
  };
  /** Console Alerts Test */
  "POST /api/owner/console/alerts/test": {
    response: unknown;
  };
  /** Console Config */
  "GET /api/owner/console/config": {
    response: unknown;
  };
  /** Console Config Save */
  "PUT /api/owner/console/config": {
    body: ConfigChange;
    response: unknown;
  };
  /** Search Costs */
  "GET /api/owner/console/costs": {
    query?: {
      days?: number;
    };
    response: unknown;
  };
  /** Ct Follower */
  "GET /api/owner/console/ct": {
    response: unknown;
  };
  /** Encryption Status */
  "GET /api/owner/console/encryption": {
    response: unknown;
  };
  /** Encryption Destroy */
  "DELETE /api/owner/console/encryption/keys/{kid}": {
    path: {
      kid: string;
    };
    body: DestroyKey;
    response: void;
  };
  /** Encryption Rewrap */
  "POST /api/owner/console/encryption/rewrap": {
    response: unknown;
  };
  /** Encryption Rotate */
  "POST /api/owner/console/encryption/rotate": {
    response: unknown;
  };
  /** Evidence Storage */
  "GET /api/owner/console/evidence-storage": {
    response: unknown;
  };
  /** Move Evidence */
  "POST /api/owner/console/evidence-storage/move": {
    response: unknown;
  };
  /** List Incidents */
  "GET /api/owner/console/incidents": {
    response: unknown;
  };
  /** New Incident */
  "POST /api/owner/console/incidents": {
    body: NewIncident;
    response: unknown;
  };
  /** Incident Update */
  "POST /api/owner/console/incidents/{incident_id}": {
    path: {
      incident_id: string;
    };
    body: IncidentUpdate;
    response: unknown;
  };
  /** Incident Delete */
  "DELETE /api/owner/console/incidents/{incident_id}": {
    path: {
      incident_id: string;
    };
    response: void;
  };
  /** Console Jobs */
  "GET /api/owner/console/jobs": {
    response: unknown;
  };
  /** Console Job */
  "GET /api/owner/console/jobs/{job_id}": {
    path: {
      job_id: string;
    };
    query?: {
      wait?: number;
    };
    response: unknown;
  };
  /** Console Job Cancel */
  "POST /api/owner/console/jobs/{job_id}/cancel": {
    path: {
      job_id: string;
    };
    response: unknown;
  };
  /** Console Job Retry */
  "POST /api/owner/console/jobs/{job_id}/retry": {
    path: {
      job_id: string;
    };
    response: unknown;
  };
  /** Console Keys */
  "GET /api/owner/console/keys": {
    response: unknown;
  };
  /** Console Revoke Key */
  "POST /api/owner/console/keys/{key_id}/revoke": {
    path: {
      key_id: string;
    };
    response: unknown;
  };
  /** Knowledge Graph */
  "GET /api/owner/console/knowledge-graph": {
    response: unknown;
  };
  /** Backfill Knowledge */
  "POST /api/owner/console/knowledge-graph/backfill": {
    response: unknown;
  };
  /** Console Overview */
  "GET /api/owner/console/overview": {
    response: unknown;
  };
  /** Console Plans */
  "GET /api/owner/console/plans": {
    response: unknown;
  };
  /** Console Plans Save */
  "PUT /api/owner/console/plans": {
    body: PlansChange;
    response: unknown;
  };
  /** Register Copies */
  "GET /api/owner/console/registers": {
    response: unknown;
  };
  /** Refresh Register Copy */
  "POST /api/owner/console/registers/{register}/refresh": {
    path: {
      register: string;
    };
    response: unknown;
  };
  /** Scoring Quality Everywhere */
  "GET /api/owner/console/scoring": {
    response: unknown;
  };
  /** Source Health */
  "GET /api/owner/console/sources/health": {
    response: unknown;
  };
  /** Check Sources Now */
  "POST /api/owner/console/sources/health/check": {
    response: unknown;
  };
  /** Paid Source Usage */
  "GET /api/owner/console/sources/usage": {
    response: unknown;
  };
  /** Console Test Email */
  "POST /api/owner/console/test-email": {
    body?: TestEmail | null;
    response: unknown;
  };
  /** Console Test Stripe */
  "POST /api/owner/console/test-stripe": {
    response: unknown;
  };
  /** Upgrade Check */
  "GET /api/owner/console/upgrade-check": {
    response: unknown;
  };
  /** Owner Login */
  "POST /api/owner/login": {
    body: Login;
    response: unknown;
  };
  /** Owner Logout */
  "POST /api/owner/logout": {
    response: unknown;
  };
  /** Owner Password */
  "POST /api/owner/password": {
    body: argus__api__owner_routes__PasswordChange;
    response: unknown;
  };
  /** Owner Recovery Codes */
  "POST /api/owner/recovery-codes": {
    response: unknown;
  };
  /** Owner Security */
  "GET /api/owner/security": {
    response: unknown;
  };
  /** Owner End Session */
  "POST /api/owner/sessions/end": {
    body: EndSession;
    response: unknown;
  };
  /** Owner End Others */
  "POST /api/owner/sessions/end-others": {
    response: unknown;
  };
  /** Owner Setup Finish */
  "POST /api/owner/setup/finish": {
    body: SetupFinish;
    response: unknown;
  };
  /** Owner Setup Start */
  "POST /api/owner/setup/start": {
    body: SetupStart;
    response: unknown;
  };
  /** Owner State */
  "GET /api/owner/state": {
    response: unknown;
  };
  /** Owner Verify */
  "POST /api/owner/verify": {
    body: argus__api__owner_routes__Code;
    response: unknown;
  };
  /** Password Reset */
  "POST /api/password-reset": {
    body: ResetRequest;
    response: unknown;
  };
  /** Password Reset Confirm */
  "POST /api/password-reset/confirm": {
    body: ResetConfirm;
    response: unknown;
  };
  /** My Plan */
  "GET /api/plan": {
    response: unknown;
  };
  /** Plan Checkout */
  "POST /api/plan/checkout": {
    body: Choice;
    response: unknown;
  };
  /** Plan Portal */
  "POST /api/plan/portal": {
    response: unknown;
  };
  /** Change Seats */
  "POST /api/plan/seats": {
    body: Seats;
    response: unknown;
  };
  /** Start Trial */
  "POST /api/plan/trial": {
    response: unknown;
  };
  /** List Playbooks */
  "GET /api/playbooks": {
    response: unknown;
  };
  /** List Plugins */
  "GET /api/plugins": {
    response: unknown;
  };
  /** Public Pricing */
  "GET /api/pricing": {
    response: unknown;
  };
  /** List Requests */
  "GET /api/privacy/requests": {
    response: unknown;
  };
  /** Create Request */
  "POST /api/privacy/requests": {
    body: RequestCreate;
    response: unknown;
  };
  /** Get Request */
  "GET /api/privacy/requests/{request_id}": {
    path: {
      request_id: string;
    };
    response: unknown;
  };
  /** Update Request */
  "PATCH /api/privacy/requests/{request_id}": {
    path: {
      request_id: string;
    };
    body: RequestUpdate;
    response: unknown;
  };
  /** Delete Request */
  "DELETE /api/privacy/requests/{request_id}": {
    path: {
      request_id: string;
    };
    response: void;
  };
  /** Erase Request */
  "POST /api/privacy/requests/{request_id}/erase": {
    path: {
      request_id: string;
    };
    response: unknown;
  };
  /** Plan Erasure */
  "GET /api/privacy/requests/{request_id}/erasure": {
    path: {
      request_id: string;
    };
    response: unknown;
  };
  /** Export Request */
  "GET /api/privacy/requests/{request_id}/export": {
    path: {
      request_id: string;
    };
    response: unknown;
  };
  /** Records Of Processing */
  "GET /api/privacy/ropa": {
    query?: {
      format?: string;
    };
    response: unknown;
  };
  /** Query Help */
  "GET /api/query/help": {
    response: unknown;
  };
  /** Workspace Quota */
  "GET /api/quota": {
    response: unknown;
  };
  /** Set Workspace Quota */
  "PUT /api/quota": {
    body: Limits;
    response: unknown;
  };
  /** Ransomware Hub */
  "GET /api/ransomware": {
    query?: {
      group?: string;
      country?: string;
      sector?: string;
      q?: string;
      limit?: number;
    };
    response: unknown;
  };
  /** Portfolio */
  "GET /api/ratings": {
    response: unknown;
  };
  /** Relationship Kinds */
  "GET /api/relationship-kinds": {
    response: unknown;
  };
  /** List Tasks */
  "GET /api/remediation": {
    query?: {
      status?: "accepted" | "active" | "all" | "closed" | "fixed" | "in_progress" | "open" | "verified";
      assignee?: string | null;
      severity?: ("critical" | "high" | "low" | "medium") | null;
      source_type?: ("attack_path" | "exposure" | "manual" | "supplier") | null;
      overdue?: boolean;
    };
    response: unknown;
  };
  /** Create Task */
  "POST /api/remediation": {
    body: CreateTask;
    response: unknown;
  };
  /** Export Tasks */
  "GET /api/remediation/export.csv": {
    response: unknown;
  };
  /** Get Policy */
  "GET /api/remediation/policy": {
    response: unknown;
  };
  /** Set Policy */
  "PUT /api/remediation/policy": {
    body: argus__api__remediation_routes__Policy;
    response: unknown;
  };
  /** Get Task */
  "GET /api/remediation/{task_id}": {
    path: {
      task_id: string;
    };
    response: unknown;
  };
  /** Update Task */
  "PATCH /api/remediation/{task_id}": {
    path: {
      task_id: string;
    };
    body: UpdateTask;
    response: unknown;
  };
  /** Delete Task */
  "DELETE /api/remediation/{task_id}": {
    path: {
      task_id: string;
    };
    response: void;
  };
  /** Comment */
  "POST /api/remediation/{task_id}/comments": {
    path: {
      task_id: string;
    };
    body: Comment;
    response: unknown;
  };
  /** Rescan */
  "POST /api/remediation/{task_id}/rescan": {
    path: {
      task_id: string;
    };
    response: unknown;
  };
  /** Report Signing Key */
  "GET /api/report-signing-key": {
    response: unknown;
  };
  /** Studio Report Templates */
  "GET /api/report-templates": {
    query?: {
      language?: string;
    };
    response: unknown;
  };
  /** List Reports */
  "GET /api/reports": {
    query?: {
      investigation_id?: string | null;
      limit?: number;
    };
    response: unknown;
  };
  /** Get Branding */
  "GET /api/reports/branding": {
    response: unknown;
  };
  /** Set Branding */
  "PUT /api/reports/branding": {
    body: BrandingRequest;
    response: unknown;
  };
  /** Get Logo */
  "GET /api/reports/branding/logo": {
    response: unknown;
  };
  /** List Schedules */
  "GET /api/reports/schedules": {
    response: unknown;
  };
  /** Create Schedule */
  "POST /api/reports/schedules": {
    body: ScheduleRequest;
    response: unknown;
  };
  /** Update Schedule */
  "PATCH /api/reports/schedules/{schedule_id}": {
    path: {
      schedule_id: string;
    };
    body: ScheduleUpdate;
    response: unknown;
  };
  /** Delete Schedule */
  "DELETE /api/reports/schedules/{schedule_id}": {
    path: {
      schedule_id: string;
    };
    response: void;
  };
  /** Run Schedule Now */
  "POST /api/reports/schedules/{schedule_id}/run": {
    path: {
      schedule_id: string;
    };
    response: unknown;
  };
  /** Verify Signed Report */
  "POST /api/reports/verify": {
    body: FormData;
    response: unknown;
  };
  /** Verify Report */
  "GET /api/reports/verify/{sha256}": {
    path: {
      sha256: string;
    };
    response: unknown;
  };
  /** Download Report File */
  "GET /api/reports/{report_id}/file": {
    path: {
      report_id: string;
    };
    response: unknown;
  };
  /** Get Retention */
  "GET /api/retention": {
    response: unknown;
  };
  /** Set Retention */
  "PUT /api/retention": {
    body: argus__api__retention_routes__Policy;
    response: unknown;
  };
  /** Run Retention */
  "POST /api/retention/run": {
    response: unknown;
  };
  /** Review */
  "GET /api/review": {
    response: Record<string, unknown>;
  };
  /** List Saved Queries */
  "GET /api/saved-queries": {
    response: unknown;
  };
  /** Create Saved Query */
  "POST /api/saved-queries": {
    body: SavedQueryRequest;
    response: unknown;
  };
  /** Update Saved Query */
  "PATCH /api/saved-queries/{query_id}": {
    path: {
      query_id: string;
    };
    body: SavedQueryUpdate;
    response: unknown;
  };
  /** Delete Saved Query */
  "DELETE /api/saved-queries/{query_id}": {
    path: {
      query_id: string;
    };
    response: void;
  };
  /** Hunt Saved */
  "POST /api/saved-queries/{query_id}/hunt": {
    path: {
      query_id: string;
    };
    response: unknown;
  };
  /** Start Scan */
  "POST /api/scan": {
    body: StartScanRequest;
    response: unknown;
  };
  /** Preflight */
  "POST /api/scan/preflight": {
    body: PreflightRequest;
    response: unknown;
  };
  /** List Group Roles */
  "GET /api/scim/group-roles": {
    response: unknown;
  };
  /** Set Group Role */
  "PUT /api/scim/group-roles": {
    body: GroupRole;
    response: unknown;
  };
  /** Account Sign In */
  "POST /api/signin": {
    body: SignIn;
    response: unknown;
  };
  /** Sign In Cancel */
  "POST /api/signin/cancel": {
    response: void;
  };
  /** Sign In Code */
  "POST /api/signin/code": {
    body: argus__api__account_auth_routes__Code;
    response: unknown;
  };
  /** Signin State */
  "GET /api/signin/state": {
    response: unknown;
  };
  /** Sign Up */
  "POST /api/signup": {
    body: SignUp;
    response: unknown;
  };
  /** Resend Email Code */
  "POST /api/signup/resend": {
    response: unknown;
  };
  /** Verify Email */
  "POST /api/signup/verify": {
    body: argus__api__account_auth_routes__Code;
    response: unknown;
  };
  /** Status Json */
  "GET /api/status": {
    response: unknown;
  };
  /** List Suppliers */
  "GET /api/suppliers": {
    response: unknown;
  };
  /** Create Supplier */
  "POST /api/suppliers": {
    body: SupplierRequest;
    response: unknown;
  };
  /** Export Register */
  "GET /api/suppliers/export.csv": {
    response: unknown;
  };
  /** Import Suppliers */
  "POST /api/suppliers/import": {
    body: argus__api__supplier_routes__ImportRequest;
    response: unknown;
  };
  /** Update Supplier */
  "PATCH /api/suppliers/{supplier_id}": {
    path: {
      supplier_id: string;
    };
    body: SupplierUpdate;
    response: unknown;
  };
  /** Delete Supplier */
  "DELETE /api/suppliers/{supplier_id}": {
    path: {
      supplier_id: string;
    };
    response: void;
  };
  /** Assess Now */
  "POST /api/suppliers/{supplier_id}/assess": {
    path: {
      supplier_id: string;
    };
    response: unknown;
  };
  /** Sun Tool */
  "GET /api/tools/sun": {
    query: {
      lat: number;
      lon: number;
      at: string;
    };
    response: unknown;
  };
  /** List Users */
  "GET /api/users": {
    response: (Record<string, unknown>)[];
  };
  /** Update User */
  "PATCH /api/users/{user_id}": {
    path: {
      user_id: string;
    };
    body: UpdateUserRequest;
    response: unknown;
  };
  /** Sign User Out */
  "POST /api/users/{user_id}/sign-out": {
    path: {
      user_id: string;
    };
    response: unknown;
  };
  /** Index */
  "GET /api/v2": {
    response: Record<string, unknown>;
  };
  /** Cases */
  "GET /api/v2/cases": {
    query?: {
      limit?: number;
      cursor?: string | null;
    };
    response: Record<string, unknown>;
  };
  /** Change Feed */
  "GET /api/v2/changes": {
    query?: {
      limit?: number;
      cursor?: string | null;
      since?: string | null;
      type?: string | null;
      include?: string;
    };
    response: Record<string, unknown>;
  };
  /** Cost Per Search */
  "GET /api/v2/costs": {
    query?: {
      days?: number;
    };
    response: Record<string, unknown>;
  };
  /** Dns History */
  "GET /api/v2/dns": {
    query?: {
      name?: string | null;
      value?: string | null;
      zone?: string | null;
    };
    response: Record<string, unknown>;
  };
  /** Entities */
  "GET /api/v2/entities": {
    query?: {
      type?: string | null;
      value?: string | null;
      limit?: number;
      cursor?: string | null;
    };
    response: Record<string, unknown>;
  };
  /** Entity */
  "GET /api/v2/entities/{entity_id}": {
    path: {
      entity_id: string;
    };
    response: Record<string, unknown>;
  };
  /** Entity Changes */
  "GET /api/v2/entities/{entity_id}/changes": {
    path: {
      entity_id: string;
    };
    query?: {
      limit?: number;
      cursor?: string | null;
      since?: string | null;
      include?: string;
    };
    response: Record<string, unknown>;
  };
  /** Claims */
  "GET /api/v2/entities/{entity_id}/claims": {
    path: {
      entity_id: string;
    };
    query?: {
      limit?: number;
      cursor?: string | null;
    };
    response: Record<string, unknown>;
  };
  /** Not The Same */
  "POST /api/v2/entities/{entity_id}/distinct": {
    path: {
      entity_id: string;
    };
    body: Body_not_the_same;
    response: Record<string, unknown>;
  };
  /** Matches */
  "GET /api/v2/entities/{entity_id}/matches": {
    path: {
      entity_id: string;
    };
    response: Record<string, unknown>;
  };
  /** Merge */
  "POST /api/v2/entities/{entity_id}/merge": {
    path: {
      entity_id: string;
    };
    body: Body_merge;
    response: Record<string, unknown>;
  };
  /** Index Search */
  "GET /api/v2/index": {
    query: {
      q: string;
      case_id?: string | null;
      limit?: number;
    };
    response: Record<string, unknown>;
  };
  /** Index Export */
  "GET /api/v2/index/export": {
    query: {
      url: string;
    };
    response: unknown;
  };
  /** Index History */
  "GET /api/v2/index/history": {
    query: {
      url: string;
    };
    response: Record<string, unknown>;
  };
  /** Index Status */
  "GET /api/v2/index/status": {
    response: Record<string, unknown>;
  };
  /** Investigations */
  "GET /api/v2/investigations": {
    query?: {
      limit?: number;
      cursor?: string | null;
      status?: string | null;
      target?: string | null;
    };
    response: Record<string, unknown>;
  };
  /** Undo Merge */
  "POST /api/v2/merges/{merge_id}/undo": {
    path: {
      merge_id: string;
    };
    response: Record<string, unknown>;
  };
  /** Name Lookup */
  "GET /api/v2/names": {
    query: {
      q: string;
      compare?: string | null;
    };
    response: Record<string, unknown>;
  };
  /** Place Lookup */
  "GET /api/v2/places": {
    query: {
      q: string;
    };
    response: Record<string, unknown>;
  };
  /** Graph Query Help */
  "GET /api/v2/query": {
    response: Record<string, unknown>;
  };
  /** Query */
  "POST /api/v2/query": {
    body: Body_query;
    response: Record<string, unknown>;
  };
  /** Register List */
  "GET /api/v2/registers": {
    response: Record<string, unknown>;
  };
  /** Register Changes */
  "GET /api/v2/registers/changes": {
    query?: {
      register?: string | null;
      id?: string | null;
      since?: string | null;
      limit?: number;
    };
    response: Record<string, unknown>;
  };
  /** Register Records */
  "GET /api/v2/registers/{register}/records": {
    path: {
      register: string;
    };
    query?: {
      name?: string | null;
      id?: string | null;
      removed?: boolean;
      limit?: number;
    };
    response: Record<string, unknown>;
  };
  /** Reviews */
  "GET /api/v2/reviews": {
    query?: {
      limit?: number;
      cursor?: string | null;
      status?: string;
    };
    response: Record<string, unknown>;
  };
  /** Decide Review */
  "POST /api/v2/reviews/{review_id}": {
    path: {
      review_id: string;
    };
    body: Body_decide_review;
    response: Record<string, unknown>;
  };
  /** Scoring Calibration */
  "GET /api/v2/scoring/calibration": {
    response: Record<string, unknown>;
  };
  /** Set Scoring Calibration */
  "PUT /api/v2/scoring/calibration": {
    body: Body_set_scoring_calibration;
    response: Record<string, unknown>;
  };
  /** Fit Scoring Calibration */
  "POST /api/v2/scoring/calibration/fit": {
    response: Record<string, unknown>;
  };
  /** Scoring Labelled */
  "GET /api/v2/scoring/labelled": {
    response: Record<string, unknown>;
  };
  /** Scoring Quality */
  "GET /api/v2/scoring/quality": {
    response: Record<string, unknown>;
  };
  /** Disable Vault */
  "POST /api/vault/disable": {
    body: Passphrase;
    response: unknown;
  };
  /** Enable Vault */
  "POST /api/vault/enable": {
    body: EnableRequest;
    response: unknown;
  };
  /** Lock Vault */
  "POST /api/vault/lock": {
    response: unknown;
  };
  /** Change Passphrase */
  "POST /api/vault/passphrase": {
    body: ChangeRequest;
    response: unknown;
  };
  /** New Recovery Code */
  "POST /api/vault/recovery-code": {
    body: Passphrase;
    response: unknown;
  };
  /** Vault Status */
  "GET /api/vault/status": {
    response: unknown;
  };
  /** Unlock Vault */
  "POST /api/vault/unlock": {
    body: UnlockRequest;
    response: unknown;
  };
  /** Watchable Platforms */
  "GET /api/watchable-platforms": {
    response: unknown;
  };
  /** Data State */
  "GET /api/workspace-data": {
    response: unknown;
  };
  /** Close Workspace */
  "POST /api/workspace-data/close": {
    body: Confirm;
    response: unknown;
  };
  /** Export Data */
  "GET /api/workspace-data/export": {
    response: unknown;
  };
  /** Reopen Workspace */
  "POST /api/workspace-data/reopen": {
    response: unknown;
  };
  /** List Workspaces */
  "GET /api/workspaces": {
    response: unknown;
  };
  /** Create Workspace */
  "POST /api/workspaces": {
    body: WorkspaceBody;
    response: unknown;
  };
  /** Rename Workspace */
  "PATCH /api/workspaces/{ref}": {
    path: {
      ref: string;
    };
    body: WorkspaceBody;
    response: unknown;
  };
  /** Delete Workspace */
  "DELETE /api/workspaces/{ref}": {
    path: {
      ref: string;
    };
    response: void;
  };
  /** List Members */
  "GET /api/workspaces/{ref}/members": {
    path: {
      ref: string;
    };
    response: unknown;
  };
  /** Add Member */
  "POST /api/workspaces/{ref}/members": {
    path: {
      ref: string;
    };
    body: AddMemberBody;
    response: unknown;
  };
  /** Set Member Role */
  "PUT /api/workspaces/{ref}/members/{user_id}": {
    path: {
      ref: string;
      user_id: string;
    };
    body: MemberRoleBody;
    response: unknown;
  };
  /** Remove Member */
  "DELETE /api/workspaces/{ref}/members/{user_id}": {
    path: {
      ref: string;
      user_id: string;
    };
    response: void;
  };
  /** Issue Ws Ticket */
  "POST /api/ws-ticket": {
    response: unknown;
  };
  /** Oidc Callback */
  "GET /auth/oidc/callback": {
    query?: {
      code?: string | null;
      state?: string | null;
      error?: string | null;
    };
    response: unknown;
  };
  /** Oidc Login */
  "GET /auth/oidc/login": {
    query?: {
      return_to?: string | null;
    };
    response: unknown;
  };
  /** Saml Acs */
  "POST /auth/saml/acs": {
    body?: FormData;
    response: unknown;
  };
  /** Saml Login */
  "GET /auth/saml/login": {
    query?: {
      return_to?: string | null;
    };
    response: unknown;
  };
  /** Saml Metadata */
  "GET /auth/saml/metadata": {
    response: unknown;
  };
  /** Button Callback */
  "GET /auth/{name}/callback": {
    path: {
      name: string;
    };
    query?: {
      code?: string | null;
      state?: string | null;
      error?: string | null;
    };
    response: unknown;
  };
  /** Button Login */
  "GET /auth/{name}/login": {
    path: {
      name: string;
    };
    query?: {
      link?: boolean;
    };
    response: unknown;
  };
  /** Scim List Groups */
  "GET /scim/v2/Groups": {
    query?: {
      filter?: string | null;
      startIndex?: number;
      count?: number;
    };
    response: unknown;
  };
  /** Scim Create Group */
  "POST /scim/v2/Groups": {
    response: unknown;
  };
  /** Scim Get Group */
  "GET /scim/v2/Groups/{group_id}": {
    path: {
      group_id: string;
    };
    response: unknown;
  };
  /** Scim Replace Group */
  "PUT /scim/v2/Groups/{group_id}": {
    path: {
      group_id: string;
    };
    response: unknown;
  };
  /** Scim Patch Group */
  "PATCH /scim/v2/Groups/{group_id}": {
    path: {
      group_id: string;
    };
    response: unknown;
  };
  /** Scim Delete Group */
  "DELETE /scim/v2/Groups/{group_id}": {
    path: {
      group_id: string;
    };
    response: void;
  };
  /** Scim Resource Types */
  "GET /scim/v2/ResourceTypes": {
    response: unknown;
  };
  /** Scim Schemas */
  "GET /scim/v2/Schemas": {
    response: unknown;
  };
  /** Scim Service Provider Config */
  "GET /scim/v2/ServiceProviderConfig": {
    response: unknown;
  };
  /** Scim List Users */
  "GET /scim/v2/Users": {
    query?: {
      filter?: string | null;
      startIndex?: number;
      count?: number;
    };
    response: unknown;
  };
  /** Scim Create User */
  "POST /scim/v2/Users": {
    response: unknown;
  };
  /** Scim Get User */
  "GET /scim/v2/Users/{user_id}": {
    path: {
      user_id: string;
    };
    response: unknown;
  };
  /** Scim Replace User */
  "PUT /scim/v2/Users/{user_id}": {
    path: {
      user_id: string;
    };
    response: unknown;
  };
  /** Scim Patch User */
  "PATCH /scim/v2/Users/{user_id}": {
    path: {
      user_id: string;
    };
    response: unknown;
  };
  /** Scim Delete User */
  "DELETE /scim/v2/Users/{user_id}": {
    path: {
      user_id: string;
    };
    response: void;
  };
  /** Discovery */
  "GET /taxii2/": {
    response: unknown;
  };
  /** Api Root */
  "GET /taxii2/{workspace}/": {
    path: {
      workspace: string;
    };
    response: unknown;
  };
  /** List Collections */
  "GET /taxii2/{workspace}/collections/": {
    path: {
      workspace: string;
    };
    response: unknown;
  };
  /** Get Collection */
  "GET /taxii2/{workspace}/collections/{collection}/": {
    path: {
      collection: string;
      workspace: string;
    };
    response: unknown;
  };
  /** Get Manifest */
  "GET /taxii2/{workspace}/collections/{collection}/manifest/": {
    path: {
      collection: string;
      workspace: string;
    };
    query?: {
      added_after?: string | null;
      limit?: number;
      next?: string | null;
    };
    response: unknown;
  };
  /** Get Objects */
  "GET /taxii2/{workspace}/collections/{collection}/objects/": {
    path: {
      collection: string;
      workspace: string;
    };
    query?: {
      added_after?: string | null;
      limit?: number;
      next?: string | null;
    };
    response: unknown;
  };
  /** Get Object */
  "GET /taxii2/{workspace}/collections/{collection}/objects/{object_id}/": {
    path: {
      collection: string;
      object_id: string;
      workspace: string;
    };
    response: unknown;
  };
}

export type OperationKey = keyof Operations;
