"""Generated from Argus' OpenAPI document by ``python -m argus.api.sdk_python --write``. Don't edit by hand.

Every schema as a ``TypedDict`` (annotations are strings, read by type checkers only), and ``OPERATIONS``:
each operation's path and query parameters and body, as ``ArgusClient.call()`` checks them.
"""

# ruff: noqa
# fmt: off
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal, TypeAlias, TypedDict

if TYPE_CHECKING:
    from typing_extensions import NotRequired

__all__ = ["OPERATIONS"]

AccountUpdate = TypedDict(
    'AccountUpdate',
    {
        'plan': "NotRequired[Literal['business', 'personal', 'professional', 'trial'] | None]",
        'status': "NotRequired[Literal['active', 'cancelled', 'past_due', 'suspended', 'trialing'] | None]",
        'valid_until': 'NotRequired[str | None]',
        'name': 'NotRequired[str | None]',
        'billing_reference': 'NotRequired[str | None]',
    },
)

AddMemberBody = TypedDict(
    'AddMemberBody',
    {
        'email': 'str',
        'role': 'NotRequired[Role]',
    },
)

Address = TypedDict(
    'Address',
    {
        'line1': 'str',
        'line2': 'NotRequired[str]',
        'city': 'str',
        'region': 'NotRequired[str]',
        'postcode': 'str',
        'country': 'str',
    },
)

AiPolicy = TypedDict(
    'AiPolicy',
    {
        'enabled': 'bool',
        'monthly_budget_usd': 'NotRequired[float | None]',
    },
)

AlertComment = TypedDict(
    'AlertComment',
    {
        'body': 'str',
    },
)

AlertUpdate = TypedDict(
    'AlertUpdate',
    {
        'status': "NotRequired[Literal['false_positive', 'investigating', 'open', 'resolved'] | None]",
        'assignee': 'NotRequired[str | None]',
        'note': 'NotRequired[str]',
    },
)

AnalystRequest = TypedDict(
    'AnalystRequest',
    {
        'task': "Literal['brief', 'extract', 'report']",
        'acknowledged': 'NotRequired[bool]',
        'documents': 'NotRequired[list[str] | None]',
    },
)

AnnotationBody = TypedDict(
    'AnnotationBody',
    {
        'entity_type': 'EntityType',
        'value': 'str',
        'tags': 'NotRequired[list[str]]',
        'note': 'NotRequired[str]',
    },
)

Answer = TypedDict(
    'Answer',
    {
        'field': 'str',
        'value': 'str',
    },
)

Answers = TypedDict(
    'Answers',
    {
        'answers': 'list[Answer]',
    },
)

BackupFile = TypedDict(
    'BackupFile',
    {
        'file': 'str',
        'password': 'str',
    },
)

BatchRequest = TypedDict(
    'BatchRequest',
    {
        'kind': "Literal['extract', 'translate']",
        'to': "NotRequired[Literal['Arabic', 'Chinese', 'Dutch', 'English', 'French', 'German', 'Hindi', 'Italian', 'Japanese', 'Korean', 'Persian', 'Polish', 'Portuguese', 'Romanian', 'Russian', 'Spanish', 'Turkish', 'Ukrainian']]",
        'documents': 'NotRequired[list[str] | None]',
        'acknowledged': 'NotRequired[bool]',
    },
)

BoardReportRequest = TypedDict(
    'BoardReportRequest',
    {
        'days': 'NotRequired[Literal[180, 30, 90]]',
        'tlp': "NotRequired[Literal['AMBER', 'AMBER+STRICT', 'CLEAR', 'GREEN', 'RED']]",
        'prepared_for': 'NotRequired[str]',
    },
)

Body_add_client_evidence = TypedDict(
    'Body_add_client_evidence',
    {
        'file': 'str',
        'source': 'str',
        'other': 'NotRequired[str]',
    },
)

Body_add_photo = TypedDict(
    'Body_add_photo',
    {
        'file': 'str',
    },
)

Body_decide_review = TypedDict(
    'Body_decide_review',
    {
        'status': 'str',
        'note': 'NotRequired[str]',
    },
)

Body_import_data = TypedDict(
    'Body_import_data',
    {
        'file': 'str',
        'kind': 'NotRequired[str]',
        'note': 'NotRequired[str]',
    },
)

Body_import_export = TypedDict(
    'Body_import_export',
    {
        'file': 'str',
        'whose': 'str',
        'consent': 'NotRequired[str]',
    },
)

Body_lead_page = TypedDict(
    'Body_lead_page',
    {
        'candidate': 'str',
        'saved_on': 'NotRequired[str]',
        'file': 'str',
    },
)

Body_merge = TypedDict(
    'Body_merge',
    {
        'into': 'str',
        'reason': 'NotRequired[str]',
    },
)

Body_not_the_same = TypedDict(
    'Body_not_the_same',
    {
        'other': 'str',
        'reason': 'NotRequired[str]',
    },
)

Body_query = TypedDict(
    'Body_query',
    {
        'query': 'str',
    },
)

Body_saml_acs = TypedDict(
    'Body_saml_acs',
    {
        'SAMLResponse': 'NotRequired[str | None]',
        'RelayState': 'NotRequired[str | None]',
    },
)

Body_set_scoring_calibration = TypedDict(
    'Body_set_scoring_calibration',
    {
        'enabled': 'bool',
    },
)

Body_upload_evidence = TypedDict(
    'Body_upload_evidence',
    {
        'file': 'str',
        'note': 'NotRequired[str]',
    },
)

Body_verify_signed_report = TypedDict(
    'Body_verify_signed_report',
    {
        'file': 'str',
    },
)

BrandReportRequest = TypedDict(
    'BrandReportRequest',
    {
        'days': 'NotRequired[int]',
        'tlp': "NotRequired[Literal['AMBER', 'AMBER+STRICT', 'CLEAR', 'GREEN', 'RED']]",
        'prepared_for': 'NotRequired[str]',
    },
)

BrandWatchRequest = TypedDict(
    'BrandWatchRequest',
    {
        'domain': 'str',
        'allow': 'NotRequired[list[str]]',
        'interval_hours': 'NotRequired[Literal[168, 24]]',
        'web_check': 'NotRequired[str]',
        'reference_urls': 'NotRequired[list[str]]',
    },
)

BrandWatchUpdate = TypedDict(
    'BrandWatchUpdate',
    {
        'allow': 'NotRequired[list[str] | None]',
        'web_check': 'NotRequired[str | None]',
        'reference_urls': 'NotRequired[list[str] | None]',
    },
)

BrandingRequest = TypedDict(
    'BrandingRequest',
    {
        'organisation': 'str',
        'accent': 'NotRequired[str]',
        'footer_note': 'NotRequired[str]',
        'logo': 'NotRequired[str | None]',
    },
)

BreakGlassRequest = TypedDict(
    'BreakGlassRequest',
    {
        'reason': 'str',
        'hours': 'NotRequired[int | None]',
    },
)

CampaignTakedown = TypedDict(
    'CampaignTakedown',
    {
        'organisation': 'NotRequired[str]',
    },
)

CaptureRequest = TypedDict(
    'CaptureRequest',
    {
        'url': 'str',
        'note': 'NotRequired[str]',
        'egress': 'NotRequired[str | None]',
    },
)

CaseRequest = TypedDict(
    'CaseRequest',
    {
        'title': 'str',
        'purpose': 'str',
        'summary': 'NotRequired[str]',
        'restricted': 'NotRequired[bool]',
        'members': 'NotRequired[list[str]]',
        'tags': 'NotRequired[list[str]]',
        'egress': 'NotRequired[str]',
        'opsec_mode': "NotRequired[Literal['anonymous', 'standard']]",
        'authorization': 'NotRequired[str]',
        'lawful_basis': 'NotRequired[str]',
        'confirmed': 'bool',
    },
)

CaseUpdate = TypedDict(
    'CaseUpdate',
    {
        'title': 'NotRequired[str | None]',
        'purpose': 'NotRequired[str | None]',
        'summary': 'NotRequired[str | None]',
        'status': "NotRequired[Literal['archived', 'closed', 'open'] | None]",
        'restricted': 'NotRequired[bool | None]',
        'members': 'NotRequired[list[str] | None]',
        'tags': 'NotRequired[list[str] | None]',
        'egress': 'NotRequired[str | None]',
        'opsec_mode': "NotRequired[Literal['anonymous', 'standard'] | None]",
        'authorization': 'NotRequired[str | None]',
        'lawful_basis': 'NotRequired[str | None]',
        'close_reason': 'NotRequired[str | None]',
    },
)

ChallengeRequest = TypedDict(
    'ChallengeRequest',
    {
        'namesakes': 'NotRequired[bool]',
        'save': 'NotRequired[bool]',
    },
)

ChangeRequest = TypedDict(
    'ChangeRequest',
    {
        'current': 'str',
        'new': 'str',
    },
)

Choice = TypedDict(
    'Choice',
    {
        'plan': "Literal['business', 'personal', 'professional']",
        'seats': 'NotRequired[int]',
    },
)

Comment = TypedDict(
    'Comment',
    {
        'text': 'str',
    },
)

CommentEdit = TypedDict(
    'CommentEdit',
    {
        'body': 'NotRequired[str | None]',
        'mentions': 'NotRequired[list[str] | None]',
        'resolved': 'NotRequired[bool | None]',
    },
)

CommentIn = TypedDict(
    'CommentIn',
    {
        'target_type': "NotRequired[Literal['capture', 'case', 'item']]",
        'target_id': 'NotRequired[str]',
        'parent_id': 'NotRequired[str | None]',
        'body': 'str',
        'mentions': 'NotRequired[list[str]]',
    },
)

ConfigChange = TypedDict(
    'ConfigChange',
    {
        'values': 'NotRequired[dict[str, Any]]',
    },
)

Confirm = TypedDict(
    'Confirm',
    {
        'confirm': 'str',
    },
)

CoverageCheck = TypedDict(
    'CoverageCheck',
    {
        'role': 'str',
        'organisation': 'str',
        'when': 'str',
        'person': 'NotRequired[str]',
        'site': 'NotRequired[str]',
        'save': 'NotRequired[bool]',
    },
)

CoverageQuestion = TypedDict(
    'CoverageQuestion',
    {
        'role': 'str',
        'organisation': 'str',
        'when': 'str',
        'person': 'NotRequired[str]',
        'site': 'NotRequired[str]',
    },
)

CreateChannelRequest = TypedDict(
    'CreateChannelRequest',
    {
        'name': 'str',
        'type': "Literal['elastic', 'email', 'jira', 'misp', 'opencti', 'sentinel', 'servicenow', 'slack', 'splunk', 'teams', 'webhook']",
        'min_severity': "NotRequired[Literal['critical', 'high', 'low', 'medium']]",
        'enabled': 'NotRequired[bool]',
        'destination': 'Destination',
    },
)

CreateKeyRequest = TypedDict(
    'CreateKeyRequest',
    {
        'name': 'str',
        'role': 'NotRequired[Role]',
        'platform': 'NotRequired[bool]',
        'expires_in_days': 'NotRequired[int | None]',
        'allowed_networks': 'NotRequired[list[str]]',
    },
)

CreateMonitorRequest = TypedDict(
    'CreateMonitorRequest',
    {
        'target': 'str',
        'target_type': 'NotRequired[EntityType | None]',
        'interval_hours': 'NotRequired[int]',
        'max_depth': 'NotRequired[int]',
        'passive_only': 'NotRequired[bool]',
        'purpose': 'str',
        'authorized': 'bool',
    },
)

CreateTask = TypedDict(
    'CreateTask',
    {
        'source': 'argus__api__remediation_routes__Source',
        'assignee': 'NotRequired[str | None]',
        'due_at': 'NotRequired[str | None]',
        'external_ref': 'NotRequired[str | None]',
        'note': 'NotRequired[str]',
    },
)

CreditsRequest = TypedDict(
    'CreditsRequest',
    {
        'amount': 'int',
        'kind': 'NotRequired[str]',
        'detail': 'NotRequired[str]',
    },
)

DeleteMe = TypedDict(
    'DeleteMe',
    {
        'confirm': 'str',
    },
)

# Where a channel sends. Which fields apply depends on the channel type (see docs/API.md). Credentials (``api_token``, ``password``, ``token``, ``client_secret``, ``api_key``) are write-only: they are e
Destination = TypedDict(
    'Destination',
    {
        'url': 'NotRequired[str | None]',
        'recipients': 'NotRequired[list[str] | str | None]',
        'project_key': 'NotRequired[str | None]',
        'issue_type': 'NotRequired[str | None]',
        'email': 'NotRequired[str | None]',
        'api_token': 'NotRequired[str | None]',
        'sync_status': 'NotRequired[bool | None]',
        'username': 'NotRequired[str | None]',
        'password': 'NotRequired[str | None]',
        'assignment_group': 'NotRequired[str | None]',
        'token': 'NotRequired[str | None]',
        'index': 'NotRequired[str | None]',
        'sourcetype': 'NotRequired[str | None]',
        'dce_url': 'NotRequired[str | None]',
        'dcr_id': 'NotRequired[str | None]',
        'stream': 'NotRequired[str | None]',
        'tenant_id': 'NotRequired[str | None]',
        'client_id': 'NotRequired[str | None]',
        'client_secret': 'NotRequired[str | None]',
        'api_key': 'NotRequired[str | None]',
        'distribution': 'NotRequired[int | None]',
        'report_sightings': 'NotRequired[bool | None]',
    },
)

DestroyKey = TypedDict(
    'DestroyKey',
    {
        'confirm': 'str',
    },
)

Details = TypedDict(
    'Details',
    {
        'first_name': 'str',
        'last_name': 'NotRequired[str]',
        'preferred_name': 'NotRequired[str]',
        'account_type': "NotRequired[Literal['business', 'personal']]",
        'business_name': 'NotRequired[str]',
        'address': 'NotRequired[Address | None]',
        'tax_id': 'NotRequired[str]',
    },
)

DirectorCheck = TypedDict(
    'DirectorCheck',
    {
        'name': 'str',
        'company_number': 'NotRequired[str]',
        'date': 'NotRequired[str]',
        'notice': 'NotRequired[str]',
        'basis': "NotRequired[Literal['award', 'published', 'signed'] | None]",
        'save': 'NotRequired[bool]',
    },
)

DocumentRead = TypedDict(
    'DocumentRead',
    {
        'url': 'NotRequired[str]',
        'capture_id': 'NotRequired[str]',
        'terms': 'NotRequired[list[str]]',
        'question': 'NotRequired[CoverageQuestion | None]',
    },
)

DossierRequest = TypedDict(
    'DossierRequest',
    {
        'ai_acknowledged': 'bool',
    },
)

Draft = TypedDict(
    'Draft',
    {
        'markdown': 'str',
        'sources': 'NotRequired[dict[str, argus__api__analyst_routes__Source]]',
        'contradicted': 'NotRequired[list[str]]',
    },
)

DraftEdit = TypedDict(
    'DraftEdit',
    {
        'version': 'int',
        'title': 'NotRequired[str | None]',
        'blocks': 'NotRequired[list[dict[str, Any]] | None]',
        'redactions': 'NotRequired[list[str] | None]',
    },
)

DraftIn = TypedDict(
    'DraftIn',
    {
        'title': 'NotRequired[str]',
        'template': "NotRequired[Literal['blank', 'brief', 'due_diligence', 'summary']]",
        'language': 'NotRequired[str]',
    },
)

EnableRequest = TypedDict(
    'EnableRequest',
    {
        'passphrase': 'str',
        'understood': 'bool',
    },
)

EndSession = TypedDict(
    'EndSession',
    {
        'id': 'str',
    },
)

EntityType: TypeAlias = "Literal['asn', 'breach', 'certificate', 'crypto_wallet', 'dns_record', 'domain', 'email', 'generic', 'ip_address', 'location', 'organization', 'person', 'phone', 'port', 'social_profile', 'subdomain', 'technology', 'url', 'username', 'vulnerability']"

Error = TypedDict(
    'Error',
    {
        'detail': 'Any',
    },
)

EvidenceIn = TypedDict(
    'EvidenceIn',
    {
        'id': 'str',
        'text': 'str',
        'credibility': "NotRequired[Literal['high', 'low', 'medium']]",
        'relevance': "NotRequired[Literal['high', 'low', 'medium']]",
        'ref': 'NotRequired[EvidenceRef | None]',
    },
)

EvidenceRef = TypedDict(
    'EvidenceRef',
    {
        'type': "Literal['capture', 'item']",
        'id': 'str',
    },
)

ExportRequest = TypedDict(
    'ExportRequest',
    {
        'chart_png': 'NotRequired[str | None]',
        'as_of': 'NotRequired[str | None]',
    },
)

ForgetRequest = TypedDict(
    'ForgetRequest',
    {
        'ids': 'list[str]',
    },
)

GradeBody = TypedDict(
    'GradeBody',
    {
        'reliability': 'str',
        'credibility': 'str',
        'why': 'str',
    },
)

GraphQueryRequest = TypedDict(
    'GraphQueryRequest',
    {
        'query': 'str',
    },
)

GroupRole = TypedDict(
    'GroupRole',
    {
        'group': 'str',
        'workspace_id': 'str',
        'role': "Literal['admin', 'analyst', 'viewer'] | None",
    },
)

HTTPValidationError = TypedDict(
    'HTTPValidationError',
    {
        'detail': 'NotRequired[list[ValidationError]]',
    },
)

HuntRequest = TypedDict(
    'HuntRequest',
    {
        'query': 'str',
        'investigations': 'NotRequired[int]',
        'include_running': 'NotRequired[bool]',
    },
)

HypothesesRequest = TypedDict(
    'HypothesesRequest',
    {
        'other': 'NotRequired[str | None]',
        'save': 'NotRequired[bool]',
    },
)

HypothesisEvidence = TypedDict(
    'HypothesisEvidence',
    {
        'text': 'str',
        'supports': 'str',
        'strength': 'NotRequired[str]',
        'source': 'NotRequired[str]',
        'reliability': 'NotRequired[str]',
    },
)

HypothesisIn = TypedDict(
    'HypothesisIn',
    {
        'id': 'str',
        'text': 'str',
    },
)

Identifiers = TypedDict(
    'Identifiers',
    {
        'names': 'NotRequired[list[str]]',
        'emails': 'NotRequired[list[str]]',
        'phones': 'NotRequired[list[str]]',
        'usernames': 'NotRequired[list[str]]',
        'wallets': 'NotRequired[list[str]]',
    },
)

ImageSearch = TypedDict(
    'ImageSearch',
    {
        'image_url': 'str',
    },
)

InboxRead = TypedDict(
    'InboxRead',
    {
        'ids': 'NotRequired[list[str] | None]',
        'case_id': 'NotRequired[str | None]',
    },
)

IncidentUpdate = TypedDict(
    'IncidentUpdate',
    {
        'status': "Literal['identified', 'investigating', 'monitoring', 'resolved', 'scheduled']",
        'message': 'str',
    },
)

InternetSearchRequest = TypedDict(
    'InternetSearchRequest',
    {
        'entity_id': 'str',
        'engine': "NotRequired[Literal['censys', 'shodan']]",
        'mode': "NotRequired[Literal['count', 'search']]",
    },
)

InvestigateRequest = TypedDict(
    'InvestigateRequest',
    {
        'identifier': 'str',
        'name': 'NotRequired[str]',
        'purpose': 'str',
        'authorization': 'NotRequired[str]',
        'lawful_basis': 'NotRequired[str]',
        'rounds': 'NotRequired[int]',
        'confirmed': 'bool',
    },
)

InvestigationStatus: TypeAlias = "Literal['cancelled', 'completed', 'failed', 'initializing', 'paused', 'running']"

ItemRequest = TypedDict(
    'ItemRequest',
    {
        'kind': "Literal['entity', 'event', 'link', 'note', 'scan']",
        'title': 'NotRequired[str]',
        'body': 'NotRequired[str]',
        'data': 'NotRequired[dict[str, Any]]',
        'occurred_at': 'NotRequired[str | None]',
    },
)

ItemUpdate = TypedDict(
    'ItemUpdate',
    {
        'title': 'NotRequired[str | None]',
        'body': 'NotRequired[str | None]',
        'data': 'NotRequired[dict[str, Any] | None]',
        'occurred_at': 'NotRequired[str | None]',
    },
)

KeyNetworks = TypedDict(
    'KeyNetworks',
    {
        'allowed_networks': 'list[str]',
    },
)

Known = TypedDict(
    'Known',
    {
        'names': 'NotRequired[list[str]]',
        'usernames': 'NotRequired[list[str]]',
        'emails': 'NotRequired[list[str]]',
        'phones': 'NotRequired[list[str]]',
        'profiles': 'NotRequired[list[str]]',
        'websites': 'NotRequired[list[str]]',
        'wallets': 'NotRequired[list[str]]',
        'city': 'NotRequired[str]',
        'employer': 'NotRequired[str]',
        'birth_year': 'NotRequired[int | None]',
        'utc_offset': 'NotRequired[str | None]',
        'people_data_basis': 'NotRequired[str | None]',
        'schools': 'NotRequired[list[str]]',
        'past_employers': 'NotRequired[list[str]]',
    },
)

LeadAnswer = TypedDict(
    'LeadAnswer',
    {
        'candidate': 'str',
        'text': 'str',
    },
)

LeadExcerpt = TypedDict(
    'LeadExcerpt',
    {
        'candidate': 'str',
        'text': 'NotRequired[str]',
    },
)

LeadFollow = TypedDict(
    'LeadFollow',
    {
        'candidate': 'str',
        'clue': 'str',
    },
)

LeadKeep = TypedDict(
    'LeadKeep',
    {
        'candidate': 'str',
    },
)

LegalHold = TypedDict(
    'LegalHold',
    {
        'hold': 'bool',
        'note': 'NotRequired[str]',
    },
)

# None: the server's default; 0: no limit.
Limits = TypedDict(
    'Limits',
    {
        'scans_per_day': 'NotRequired[int | None]',
        'evidence_mb': 'NotRequired[int | None]',
        'watches': 'NotRequired[int | None]',
        'api_keys': 'NotRequired[int | None]',
    },
)

Login = TypedDict(
    'Login',
    {
        'email': 'str',
        'password': 'str',
    },
)

LookalikeCase = TypedDict(
    'LookalikeCase',
    {
        'case_id': 'NotRequired[str | None]',
        'capture': 'NotRequired[bool]',
        'confirmed': 'NotRequired[bool]',
    },
)

LookupRequest = TypedDict(
    'LookupRequest',
    {
        'channel_ids': 'NotRequired[list[str] | None]',
    },
)

MemberRoleBody = TypedDict(
    'MemberRoleBody',
    {
        'role': 'Role',
    },
)

NetworkPolicy = TypedDict(
    'NetworkPolicy',
    {
        'allowed_networks': 'list[str]',
    },
)

NewIncident = TypedDict(
    'NewIncident',
    {
        'title': 'str',
        'impact': "Literal['maintenance', 'major', 'minor']",
        'components': "NotRequired[list[Literal['app', 'email', 'payments', 'scans']]]",
        'status': "NotRequired[Literal['identified', 'investigating', 'monitoring', 'scheduled']]",
        'message': 'str',
    },
)

NewStream = TypedDict(
    'NewStream',
    {
        'channel_id': 'str',
        'platform': 'NotRequired[bool]',
        'start': "NotRequired[Literal['beginning', 'now']]",
    },
)

PassageSave = TypedDict(
    'PassageSave',
    {
        'index': 'int',
        'quote': 'str',
        'note': 'NotRequired[str]',
    },
)

Passphrase = TypedDict(
    'Passphrase',
    {
        'passphrase': 'str',
    },
)

PlanRequest = TypedDict(
    'PlanRequest',
    {
        'goal': 'NotRequired[str]',
        'acknowledged': 'NotRequired[bool]',
    },
)

PlansChange = TypedDict(
    'PlansChange',
    {
        'plans': 'dict[str, dict[str, Any]]',
    },
)

PlaybookRequest = TypedDict(
    'PlaybookRequest',
    {
        'playbook': 'str',
        'seed': 'str',
        'confirmed': 'bool',
        'ai_brief': 'NotRequired[bool]',
        'ai_acknowledged': 'NotRequired[bool]',
    },
)

PolicyUpdate = TypedDict(
    'PolicyUpdate',
    {
        'require_basis': 'NotRequired[str | None]',
        'break_glass': 'NotRequired[bool | None]',
        'break_glass_hours': 'NotRequired[int | None]',
    },
)

PreflightRequest = TypedDict(
    'PreflightRequest',
    {
        'target': 'str',
        'target_type': 'NotRequired[EntityType | None]',
        'passive_only': 'NotRequired[bool]',
    },
)

Profile = TypedDict(
    'Profile',
    {
        'first_name': 'NotRequired[str | None]',
        'last_name': 'NotRequired[str | None]',
        'preferred_name': 'NotRequired[str | None]',
    },
)

QuestionEdit = TypedDict(
    'QuestionEdit',
    {
        'version': 'NotRequired[int | None]',
        'question': 'NotRequired[str | None]',
        'hypotheses': 'NotRequired[list[HypothesisIn] | None]',
        'evidence': 'NotRequired[list[EvidenceIn] | None]',
        'ratings': "NotRequired[dict[str, Literal['C', 'CC', 'I', 'II', 'N', 'NA']] | None]",
        'cells': "NotRequired[dict[str, Literal['C', 'CC', 'I', 'II', 'N', 'NA']] | None]",
        'status': "NotRequired[Literal['concluded', 'open'] | None]",
        'conclusion': 'NotRequired[str | None]',
    },
)

QuestionIn = TypedDict(
    'QuestionIn',
    {
        'question': 'str',
        'hypotheses': 'NotRequired[list[HypothesisIn]]',
        'evidence': 'NotRequired[list[EvidenceIn]]',
    },
)

ReadRequest = TypedDict(
    'ReadRequest',
    {
        'ai_acknowledged': 'bool',
    },
)

ReportRequest = TypedDict(
    'ReportRequest',
    {
        'prepared_for': 'NotRequired[str]',
        'tlp': "NotRequired[Literal['AMBER', 'AMBER+STRICT', 'CLEAR', 'GREEN', 'RED']]",
        'include_inventory': 'NotRequired[bool]',
        'compare_previous': 'NotRequired[bool]',
        'include_personal_details': 'NotRequired[bool]',
    },
)

RequestCreate = TypedDict(
    'RequestCreate',
    {
        'kind': "Literal['access', 'erasure']",
        'label': 'str',
        'identifiers': 'Identifiers',
        'received_at': 'NotRequired[str | None]',
        'note': 'NotRequired[str]',
    },
)

RequestUpdate = TypedDict(
    'RequestUpdate',
    {
        'status': "NotRequired[Literal['answered', 'closed', 'open', 'refused'] | None]",
        'note': 'NotRequired[str | None]',
    },
)

ResetConfirm = TypedDict(
    'ResetConfirm',
    {
        'token': 'str',
        'password': 'str',
    },
)

ResetRequest = TypedDict(
    'ResetRequest',
    {
        'email': 'str',
    },
)

RevealRequest = TypedDict(
    'RevealRequest',
    {
        'identifier': 'str',
        'breach': 'str',
        'hash': 'str',
        'reason': 'str',
    },
)

ReviewAsk = TypedDict(
    'ReviewAsk',
    {
        'note': 'NotRequired[str]',
    },
)

ReviewVerdict = TypedDict(
    'ReviewVerdict',
    {
        'verdict': 'str',
        'reasons': 'str',
    },
)

Role: TypeAlias = "Literal['admin', 'analyst', 'viewer']"

RotateKey = TypedDict(
    'RotateKey',
    {
        'overlap_hours': 'NotRequired[int]',
    },
)

RunRequest = TypedDict(
    'RunRequest',
    {
        'confirmed': 'bool',
        'rounds': 'NotRequired[int]',
        'fresh': 'NotRequired[bool]',
    },
)

SavedDraft = TypedDict(
    'SavedDraft',
    {
        'markdown': 'str',
        'sources': 'NotRequired[dict[str, argus__api__analyst_routes__Source]]',
        'contradicted': 'NotRequired[list[str]]',
        'task': "NotRequired[Literal['brief', 'report']]",
        'title': 'NotRequired[str]',
        'model': 'NotRequired[str | None]',
        'generated_at': 'NotRequired[str | None]',
    },
)

SavedQueryRequest = TypedDict(
    'SavedQueryRequest',
    {
        'name': 'str',
        'query': 'str',
        'description': 'NotRequired[str]',
        'alert': 'NotRequired[bool]',
        'severity': "NotRequired[Literal['critical', 'high', 'low', 'medium']]",
    },
)

SavedQueryUpdate = TypedDict(
    'SavedQueryUpdate',
    {
        'name': 'NotRequired[str | None]',
        'query': 'NotRequired[str | None]',
        'description': 'NotRequired[str | None]',
        'alert': 'NotRequired[bool | None]',
        'severity': "NotRequired[Literal['critical', 'high', 'low', 'medium'] | None]",
    },
)

SavedTranslation = TypedDict(
    'SavedTranslation',
    {
        'to': "NotRequired[Literal['Arabic', 'Chinese', 'Dutch', 'English', 'French', 'German', 'Hindi', 'Italian', 'Japanese', 'Korean', 'Persian', 'Polish', 'Portuguese', 'Romanian', 'Russian', 'Spanish', 'Turkish', 'Ukrainian']]",
        'language': 'NotRequired[str]',
        'paragraphs': 'list[str]',
        'model': 'NotRequired[str | None]',
        'generated_at': 'NotRequired[str | None]',
    },
)

ScheduleOptions = TypedDict(
    'ScheduleOptions',
    {
        'kind': "NotRequired[Literal['assessment', 'board', 'brand']]",
        'period_days': 'NotRequired[Literal[180, 30, 90]]',
        'prepared_for': 'NotRequired[str]',
        'tlp': "NotRequired[Literal['AMBER', 'AMBER+STRICT', 'CLEAR', 'GREEN', 'RED']]",
        'include_inventory': 'NotRequired[bool]',
        'compare_previous': 'NotRequired[bool]',
    },
)

ScheduleRequest = TypedDict(
    'ScheduleRequest',
    {
        'name': 'str',
        'target': 'NotRequired[str]',
        'frequency': "NotRequired[Literal['monthly', 'weekly']]",
        'weekday': 'NotRequired[int | None]',
        'day_of_month': 'NotRequired[int | None]',
        'hour': 'NotRequired[int]',
        'minute': 'NotRequired[int]',
        'timezone': 'NotRequired[str]',
        'channel_ids': 'list[str]',
        'skip_unchanged': 'NotRequired[bool]',
        'enabled': 'NotRequired[bool]',
        'options': 'NotRequired[ScheduleOptions]',
    },
)

ScheduleUpdate = TypedDict(
    'ScheduleUpdate',
    {
        'name': 'NotRequired[str | None]',
        'frequency': "NotRequired[Literal['monthly', 'weekly'] | None]",
        'weekday': 'NotRequired[int | None]',
        'day_of_month': 'NotRequired[int | None]',
        'hour': 'NotRequired[int | None]',
        'minute': 'NotRequired[int | None]',
        'timezone': 'NotRequired[str | None]',
        'channel_ids': 'NotRequired[list[str] | None]',
        'skip_unchanged': 'NotRequired[bool | None]',
        'enabled': 'NotRequired[bool | None]',
        'options': 'NotRequired[ScheduleOptions | None]',
    },
)

Seats = TypedDict(
    'Seats',
    {
        'seats': 'int',
    },
)

SelectorWatchRequest = TypedDict(
    'SelectorWatchRequest',
    {
        'selector': 'str',
        'label': 'NotRequired[str]',
        'basis': 'str',
        'authorized': 'bool',
    },
)

SetupFinish = TypedDict(
    'SetupFinish',
    {
        'email': 'str',
        'setup_key': 'str',
        'password': 'str',
        'code': 'str',
    },
)

SetupStart = TypedDict(
    'SetupStart',
    {
        'email': 'str',
        'setup_key': 'str',
    },
)

SignIn = TypedDict(
    'SignIn',
    {
        'email': 'str',
        'password': 'str',
    },
)

SignUp = TypedDict(
    'SignUp',
    {
        'email': 'str',
        'password': 'str',
        'first_name': 'str',
        'last_name': 'NotRequired[str]',
        'setup_key': 'NotRequired[str]',
    },
)

StartScanRequest = TypedDict(
    'StartScanRequest',
    {
        'target': 'str',
        'target_type': 'NotRequired[EntityType | None]',
        'max_depth': 'NotRequired[int]',
        'passive_only': 'NotRequired[bool]',
        'enabled_modules': 'NotRequired[list[str] | None]',
        'concurrency_limit': 'NotRequired[int]',
        'purpose': 'str',
        'authorized': 'bool',
        'egress': 'NotRequired[str | None]',
        'case_id': 'NotRequired[str | None]',
        'handle_variants': 'NotRequired[bool]',
    },
)

StatusRequest = TypedDict(
    'StatusRequest',
    {
        'ids': 'list[str]',
        'status': "Literal['accepted', 'open', 'resolved']",
        'note': 'NotRequired[str]',
    },
)

StepRun = TypedDict(
    'StepRun',
    {
        'necessity_confirmed': 'NotRequired[bool]',
    },
)

StreamChange = TypedDict(
    'StreamChange',
    {
        'enabled': 'bool',
    },
)

SubjectCreate = TypedDict(
    'SubjectCreate',
    {
        'name': 'str',
        'known': 'NotRequired[Known]',
        'confirmed': 'bool',
    },
)

SubjectOptions = TypedDict(
    'SubjectOptions',
    {
        'capture_likely': 'NotRequired[bool | None]',
        'auto_search_found': 'NotRequired[bool | None]',
        'review_all': 'NotRequired[bool | None]',
    },
)

SubjectUpdate = TypedDict(
    'SubjectUpdate',
    {
        'name': 'NotRequired[str | None]',
        'known': 'NotRequired[Known | None]',
    },
)

SuggestionDecision = TypedDict(
    'SuggestionDecision',
    {
        'ids': 'list[str]',
        'search': 'NotRequired[bool]',
    },
)

SupplierRequest = TypedDict(
    'SupplierRequest',
    {
        'name': 'str',
        'domain': 'str',
        'tier': "NotRequired[Literal['critical', 'high', 'low', 'medium']]",
        'data_access': "NotRequired[Literal['internal', 'none', 'personal', 'sensitive']]",
        'owner': 'NotRequired[str]',
        'notes': 'NotRequired[str]',
        'basis': 'str',
        'authorized': 'bool',
    },
)

SupplierUpdate = TypedDict(
    'SupplierUpdate',
    {
        'name': 'NotRequired[str | None]',
        'tier': "NotRequired[Literal['critical', 'high', 'low', 'medium'] | None]",
        'data_access': "NotRequired[Literal['internal', 'none', 'personal', 'sensitive'] | None]",
        'owner': 'NotRequired[str | None]',
        'notes': 'NotRequired[str | None]',
        'min_grade_override': "NotRequired[Literal['A', 'B', 'C', 'D', 'F'] | None]",
    },
)

TakedownClose = TypedDict(
    'TakedownClose',
    {
        'reason': 'NotRequired[str]',
    },
)

TakedownRequest = TypedDict(
    'TakedownRequest',
    {
        'domain': 'str',
        'organisation': 'NotRequired[str]',
    },
)

TaskEdit = TypedDict(
    'TaskEdit',
    {
        'kind': "NotRequired[Literal['lead', 'task'] | None]",
        'title': 'NotRequired[str | None]',
        'body': 'NotRequired[str | None]',
        'assignee': 'NotRequired[str | None]',
        'due_on': 'NotRequired[str | None]',
        'status': "NotRequired[Literal['doing', 'done', 'dropped', 'todo'] | None]",
        'index': 'NotRequired[int | None]',
        'target_type': "NotRequired[Literal['capture', 'item'] | None]",
        'target_id': 'NotRequired[str | None]',
    },
)

TaskIn = TypedDict(
    'TaskIn',
    {
        'kind': "NotRequired[Literal['lead', 'task']]",
        'title': 'str',
        'body': 'NotRequired[str]',
        'assignee': 'NotRequired[str | None]',
        'due_on': 'NotRequired[str | None]',
        'status': "NotRequired[Literal['doing', 'done', 'dropped', 'todo']]",
        'target_type': "NotRequired[Literal['capture', 'item'] | None]",
        'target_id': 'NotRequired[str | None]',
    },
)

TestEmail = TypedDict(
    'TestEmail',
    {
        'to': 'NotRequired[str]',
    },
)

TraceRequest = TypedDict(
    'TraceRequest',
    {
        'capture_id': 'str',
        'index': 'int',
        'quote': 'str',
        'terms': 'NotRequired[list[str]]',
        'wait': 'NotRequired[bool]',
    },
)

TranslateRequest = TypedDict(
    'TranslateRequest',
    {
        'to': "NotRequired[Literal['Arabic', 'Chinese', 'Dutch', 'English', 'French', 'German', 'Hindi', 'Italian', 'Japanese', 'Korean', 'Persian', 'Polish', 'Portuguese', 'Romanian', 'Russian', 'Spanish', 'Turkish', 'Ukrainian']]",
        'acknowledged': 'NotRequired[bool]',
    },
)

UnlockRequest = TypedDict(
    'UnlockRequest',
    {
        'passphrase': 'NotRequired[str | None]',
        'recovery_code': 'NotRequired[str | None]',
    },
)

UpdateChannelRequest = TypedDict(
    'UpdateChannelRequest',
    {
        'name': 'NotRequired[str | None]',
        'min_severity': "NotRequired[Literal['critical', 'high', 'low', 'medium'] | None]",
        'enabled': 'NotRequired[bool | None]',
        'destination': 'NotRequired[Destination | None]',
    },
)

UpdateMonitorRequest = TypedDict(
    'UpdateMonitorRequest',
    {
        'enabled': 'bool',
    },
)

UpdateTask = TypedDict(
    'UpdateTask',
    {
        'status': "NotRequired[Literal['accepted', 'fixed', 'in_progress', 'open', 'verified'] | None]",
        'assignee': 'NotRequired[str | None]',
        'due_at': 'NotRequired[str | None]',
        'severity': "NotRequired[Literal['critical', 'high', 'low', 'medium'] | None]",
        'title': 'NotRequired[str | None]',
        'description': 'NotRequired[str | None]',
        'external_ref': 'NotRequired[str | None]',
        'accepted_until': 'NotRequired[str | None]',
        'note': 'NotRequired[str]',
    },
)

UpdateUserRequest = TypedDict(
    'UpdateUserRequest',
    {
        'role': 'NotRequired[Role | None]',
        'disabled': 'NotRequired[bool | None]',
    },
)

ValidationError = TypedDict(
    'ValidationError',
    {
        'loc': 'list[str | int]',
        'msg': 'str',
        'type': 'str',
        'input': 'NotRequired[Any]',
        'ctx': 'NotRequired[dict[str, Any]]',
    },
)

VerifyRequest = TypedDict(
    'VerifyRequest',
    {
        'markdown': 'NotRequired[str]',
        'sources': 'NotRequired[dict[str, argus__api__analyst_routes__Source]]',
        'note': 'NotRequired[str | None]',
        'acknowledged': 'NotRequired[bool]',
    },
)

WindowSearch = TypedDict(
    'WindowSearch',
    {
        'query': 'NotRequired[str]',
        'since': 'str',
        'until': 'NotRequired[str]',
        'news': 'NotRequired[bool]',
        'site': 'NotRequired[str]',
        'save': 'NotRequired[bool]',
    },
)

WorkspaceBody = TypedDict(
    'WorkspaceBody',
    {
        'name': 'str',
    },
)

argus__api__account_auth_routes__Code = TypedDict(
    'argus__api__account_auth_routes__Code',
    {
        'code': 'str',
    },
)

argus__api__account_auth_routes__PasswordChange = TypedDict(
    'argus__api__account_auth_routes__PasswordChange',
    {
        'current_password': 'NotRequired[str]',
        'new_password': 'str',
    },
)

argus__api__analyst_routes__Source = TypedDict(
    'argus__api__analyst_routes__Source',
    {
        'kind': "Literal['document', 'entity', 'event', 'link', 'note', 'scan']",
        'id': 'str',
        'title': 'NotRequired[str]',
    },
)

argus__api__approval_routes__Decision = TypedDict(
    'argus__api__approval_routes__Decision',
    {
        'note': 'NotRequired[str]',
    },
)

argus__api__approval_routes__Policy = TypedDict(
    'argus__api__approval_routes__Policy',
    {
        'actions': 'list[str]',
    },
)

argus__api__exposure_routes__WatchRequest = TypedDict(
    'argus__api__exposure_routes__WatchRequest',
    {
        'domain': 'str',
        'organisation': 'NotRequired[str]',
        'basis': 'str',
        'authorized': 'bool',
    },
)

argus__api__exposure_routes__WatchUpdate = TypedDict(
    'argus__api__exposure_routes__WatchUpdate',
    {
        'enabled': 'NotRequired[bool | None]',
        'organisation': 'NotRequired[str | None]',
        'interval_hours': 'NotRequired[int | None]',
    },
)

argus__api__fingerprint_watch_routes__WatchRequest = TypedDict(
    'argus__api__fingerprint_watch_routes__WatchRequest',
    {
        'investigation_id': 'str',
        'entity_id': 'str',
        'engine': "NotRequired[Literal['censys', 'shodan']]",
        'interval_hours': 'NotRequired[Literal[168, 24]]',
        'severity': "NotRequired[Literal['critical', 'high', 'low', 'medium']]",
    },
)

argus__api__owner_routes__Code = TypedDict(
    'argus__api__owner_routes__Code',
    {
        'code': 'str',
    },
)

argus__api__owner_routes__PasswordChange = TypedDict(
    'argus__api__owner_routes__PasswordChange',
    {
        'current': 'str',
        'new': 'str',
    },
)

argus__api__people_routes__ImportRequest = TypedDict(
    'argus__api__people_routes__ImportRequest',
    {
        'investigation_id': 'str',
        'keys': 'list[str]',
        'relationships': 'NotRequired[bool]',
    },
)

argus__api__remediation_routes__Policy = TypedDict(
    'argus__api__remediation_routes__Policy',
    {
        'sla_days': 'NotRequired[dict[str, int]]',
        'auto_create': "NotRequired[Literal['critical', 'high', 'off']]",
    },
)

argus__api__remediation_routes__Source = TypedDict(
    'argus__api__remediation_routes__Source',
    {
        'type': "Literal['attack_path', 'exposure', 'manual', 'supplier']",
        'investigation_id': 'NotRequired[str | None]',
        'path_id': 'NotRequired[str | None]',
        'finding_id': 'NotRequired[str | None]',
        'supplier_id': 'NotRequired[str | None]',
        'title': 'NotRequired[str | None]',
        'description': 'NotRequired[str | None]',
        'severity': "NotRequired[Literal['critical', 'high', 'low', 'medium'] | None]",
        'target': 'NotRequired[str | None]',
    },
)

argus__api__retention_routes__Policy = TypedDict(
    'argus__api__retention_routes__Policy',
    {
        'investigations_days': 'NotRequired[int]',
        'alerts_days': 'NotRequired[int]',
        'cases_days': 'NotRequired[int]',
    },
)

argus__api__subject_routes__Decision = TypedDict(
    'argus__api__subject_routes__Decision',
    {
        'search': 'NotRequired[bool]',
        'capture': 'NotRequired[bool]',
        'note': 'NotRequired[str]',
    },
)

argus__api__subject_routes__WatchRequest = TypedDict(
    'argus__api__subject_routes__WatchRequest',
    {
        'on': 'bool',
    },
)

argus__api__supplier_routes__ImportRequest = TypedDict(
    'argus__api__supplier_routes__ImportRequest',
    {
        'csv': 'str',
        'basis': 'str',
        'authorized': 'bool',
    },
)

argus__api__watch_routes__WatchRequest = TypedDict(
    'argus__api__watch_routes__WatchRequest',
    {
        'platform': 'str',
        'handle': 'str',
        'interval_hours': 'NotRequired[Literal[168, 24, 6]]',
        'capture_on_change': 'NotRequired[bool]',
    },
)

argus__api__watch_routes__WatchUpdate = TypedDict(
    'argus__api__watch_routes__WatchUpdate',
    {
        'interval_hours': 'NotRequired[Literal[168, 24, 6] | None]',
        'capture_on_change': 'NotRequired[bool | None]',
        'enabled': 'NotRequired[bool | None]',
    },
)

OPERATIONS: dict[str, dict[str, Any]] = {
    'GET /api/access-policy': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Access Policy', 'deprecated': False},
    'PUT /api/access-policy': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'NetworkPolicy', 'summary': 'Set Access Policy', 'deprecated': False},
    'GET /api/account': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'My Account', 'deprecated': False},
    'PATCH /api/account': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Profile', 'summary': 'Update Profile', 'deprecated': False},
    'POST /api/account/confirm': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__account_auth_routes__Code', 'summary': 'Confirm Code', 'deprecated': False},
    'POST /api/account/delete': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'DeleteMe', 'summary': 'Delete My Account', 'deprecated': False},
    'GET /api/account/details': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Details', 'deprecated': False},
    'POST /api/account/details': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Details', 'summary': 'Save Details', 'deprecated': False},
    'POST /api/account/password': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__account_auth_routes__PasswordChange', 'summary': 'Change Password', 'deprecated': False},
    'POST /api/account/recovery-codes': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'New Recovery Codes', 'deprecated': False},
    'POST /api/account/sessions/end-others': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'End Other Sessions', 'deprecated': False},
    'POST /api/account/sign-ins/{name}': {'path': ('name',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Start Link', 'deprecated': False},
    'DELETE /api/account/sign-ins/{name}': {'path': ('name',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Unlink', 'deprecated': False},
    'GET /api/accounts': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Accounts', 'deprecated': False},
    'GET /api/accounts/{account_id}': {'path': ('account_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Account', 'deprecated': False},
    'PATCH /api/accounts/{account_id}': {'path': ('account_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'AccountUpdate', 'summary': 'Update Account', 'deprecated': False},
    'GET /api/accounts/{account_id}/credits': {'path': ('account_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Account Credits', 'deprecated': False},
    'POST /api/accounts/{account_id}/credits': {'path': ('account_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CreditsRequest', 'summary': 'Add Credits', 'deprecated': False},
    'GET /api/ai/policy': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Ai Policy', 'deprecated': False},
    'PUT /api/ai/policy': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'AiPolicy', 'summary': 'Set Ai Policy', 'deprecated': False},
    'GET /api/alerts': {'path': (), 'query': ('unacknowledged', 'limit', 'status', 'assignee'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Alerts', 'deprecated': False},
    'GET /api/alerts/assignees': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Alert Assignees', 'deprecated': False},
    'GET /api/alerts/stats': {'path': (), 'query': ('days',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Alert Stats', 'deprecated': False},
    'GET /api/alerts/{alert_id}': {'path': ('alert_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Alert', 'deprecated': False},
    'PATCH /api/alerts/{alert_id}': {'path': ('alert_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'AlertUpdate', 'summary': 'Update Alert', 'deprecated': False},
    'POST /api/alerts/{alert_id}/acknowledge': {'path': ('alert_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Acknowledge Alert', 'deprecated': False},
    'POST /api/alerts/{alert_id}/comments': {'path': ('alert_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'AlertComment', 'summary': 'Comment Alert', 'deprecated': False},
    'GET /api/analyst': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Analyst Status', 'deprecated': False},
    'GET /api/annotations': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Annotations', 'deprecated': False},
    'GET /api/annotations/tags': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Tags', 'deprecated': False},
    'PUT /api/annotations/{entity_id}': {'path': ('entity_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'AnnotationBody', 'summary': 'Put Annotation', 'deprecated': False},
    'GET /api/approval-policy': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Approval Policy', 'deprecated': False},
    'PUT /api/approval-policy': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__approval_routes__Policy', 'summary': 'Set Approval Policy', 'deprecated': False},
    'GET /api/approvals': {'path': (), 'query': ('status',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Approvals', 'deprecated': False},
    'GET /api/approvals/{approval_id}': {'path': ('approval_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Approval', 'deprecated': False},
    'POST /api/approvals/{approval_id}/approve': {'path': ('approval_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__approval_routes__Decision', 'summary': 'Approve Request', 'deprecated': False},
    'POST /api/approvals/{approval_id}/reject': {'path': ('approval_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__approval_routes__Decision', 'summary': 'Reject Request', 'deprecated': False},
    'GET /api/audit': {'path': (), 'query': ('limit', 'action', 'actor_id', 'scope'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Audit Events', 'deprecated': False},
    'GET /api/audit/anchors': {'path': (), 'query': ('limit',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Anchors', 'deprecated': False},
    'POST /api/audit/anchors': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Anchor Now', 'deprecated': False},
    'GET /api/audit/anchors/{anchor_id}/token': {'path': ('anchor_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Anchor Token', 'deprecated': False},
    'GET /api/audit/export': {'path': (), 'query': ('format', 'since', 'until', 'action', 'actor_id', 'scope'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Audit', 'deprecated': False},
    'GET /api/audit/streams': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Streams', 'deprecated': False},
    'POST /api/audit/streams': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'NewStream', 'summary': 'Create Stream', 'deprecated': False},
    'PATCH /api/audit/streams/{stream_id}': {'path': ('stream_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'StreamChange', 'summary': 'Change Stream', 'deprecated': False},
    'DELETE /api/audit/streams/{stream_id}': {'path': ('stream_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Stream', 'deprecated': False},
    'GET /api/audit/verify': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Verify Audit Chain', 'deprecated': False},
    'GET /api/auth/config': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Auth Config', 'deprecated': False},
    'POST /api/auth/logout': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Logout', 'deprecated': False},
    'GET /api/auth/sessions': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'My Sessions', 'deprecated': False},
    'POST /api/auth/sessions/end-others': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'End My Other Sessions', 'deprecated': False},
    'DELETE /api/auth/sessions/{session_id}': {'path': ('session_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'End My Session', 'deprecated': False},
    'GET /api/backups': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Backup Status', 'deprecated': False},
    'POST /api/backups/check': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'BackupFile', 'summary': 'Backup Check', 'deprecated': False},
    'POST /api/backups/drill': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Backup Drill', 'deprecated': False},
    'POST /api/backups/restore/cancel': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Backup Restore Cancel', 'deprecated': False},
    'POST /api/backups/run': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Backup Run', 'deprecated': False},
    'POST /api/billing/webhook': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Webhook', 'deprecated': False},
    'POST /api/brand-protection/report': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'BrandReportRequest', 'summary': 'Brand Protection Report', 'deprecated': False},
    'GET /api/brand-protection/summary': {'path': (), 'query': ('days',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Brand Protection Summary', 'deprecated': False},
    'GET /api/brand-watches': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Brand Watches', 'deprecated': False},
    'POST /api/brand-watches': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'BrandWatchRequest', 'summary': 'Create Brand Watch', 'deprecated': False},
    'PATCH /api/brand-watches/{watch_id}': {'path': ('watch_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'BrandWatchUpdate', 'summary': 'Update Brand Watch', 'deprecated': False},
    'DELETE /api/brand-watches/{watch_id}': {'path': ('watch_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Brand Watch', 'deprecated': False},
    'POST /api/brand-watches/{watch_id}/lookalikes/{domain}/case': {'path': ('watch_id', 'domain'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'LookalikeCase', 'summary': 'Lookalike Case', 'deprecated': False},
    'POST /api/brand-watches/{watch_id}/run': {'path': ('watch_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Run Brand Watch', 'deprecated': False},
    'POST /api/brand-watches/{watch_id}/takedowns': {'path': ('watch_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'TakedownRequest', 'summary': 'Draft Takedown', 'deprecated': False},
    'POST /api/brand-watches/{watch_id}/takedowns/{domain}/close': {'path': ('watch_id', 'domain'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'TakedownClose', 'summary': 'Takedown Close', 'deprecated': False},
    'POST /api/brand-watches/{watch_id}/takedowns/{domain}/reported': {'path': ('watch_id', 'domain'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Takedown Reported', 'deprecated': False},
    'GET /api/business/accounts': {'path': (), 'query': ('q', 'status', 'plan', 'limit'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Business Accounts', 'deprecated': False},
    'GET /api/business/accounts.csv': {'path': (), 'query': ('q', 'status', 'plan'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Business Accounts Csv', 'deprecated': False},
    'GET /api/business/summary': {'path': (), 'query': ('days',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Business Summary', 'deprecated': False},
    'GET /api/campaigns': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Campaigns', 'deprecated': False},
    'POST /api/campaigns/{campaign_id}/takedown': {'path': ('campaign_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CampaignTakedown', 'summary': 'Campaign Takedown', 'deprecated': False},
    'GET /api/case-access/policy': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Case Policy', 'deprecated': False},
    'PUT /api/case-access/policy': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'PolicyUpdate', 'summary': 'Set Case Policy', 'deprecated': False},
    'GET /api/case-access/restricted': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Restricted Cases', 'deprecated': False},
    'GET /api/cases': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Cases', 'deprecated': True},
    'POST /api/cases': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CaseRequest', 'summary': 'Create Case', 'deprecated': False},
    'GET /api/cases/{case_id}': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Case', 'deprecated': False},
    'PATCH /api/cases/{case_id}': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CaseUpdate', 'summary': 'Update Case', 'deprecated': False},
    'DELETE /api/cases/{case_id}': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Case', 'deprecated': False},
    'GET /api/cases/{case_id}/activity': {'path': ('case_id',), 'query': ('limit',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Activity', 'deprecated': False},
    'POST /api/cases/{case_id}/analyst': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'AnalystRequest', 'summary': 'Run Analyst', 'deprecated': False},
    'POST /api/cases/{case_id}/analyst/check': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Draft', 'summary': 'Check Draft', 'deprecated': False},
    'POST /api/cases/{case_id}/analyst/export': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Draft', 'summary': 'Export Draft', 'deprecated': False},
    'POST /api/cases/{case_id}/analyst/notes': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SavedDraft', 'summary': 'Save Draft', 'deprecated': False},
    'GET /api/cases/{case_id}/analyst/preview': {'path': ('case_id',), 'query': ('task', 'extra_chars'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Analyst Preview', 'deprecated': False},
    'POST /api/cases/{case_id}/analyst/verify': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'VerifyRequest', 'summary': 'Verify Draft', 'deprecated': False},
    'GET /api/cases/{case_id}/batches': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Batches', 'deprecated': False},
    'POST /api/cases/{case_id}/batches': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'BatchRequest', 'summary': 'Start Batch', 'deprecated': False},
    'GET /api/cases/{case_id}/batches/preview': {'path': ('case_id',), 'query': ('kind',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Batch Preview', 'deprecated': False},
    'GET /api/cases/{case_id}/batches/{batch_id}': {'path': ('case_id', 'batch_id'), 'query': ('refresh',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Batch', 'deprecated': False},
    'POST /api/cases/{case_id}/batches/{batch_id}/cancel': {'path': ('case_id', 'batch_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Cancel Batch', 'deprecated': False},
    'GET /api/cases/{case_id}/board': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Board', 'deprecated': False},
    'POST /api/cases/{case_id}/board': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'TaskIn', 'summary': 'Add Task', 'deprecated': False},
    'PATCH /api/cases/{case_id}/board/{task_id}': {'path': ('case_id', 'task_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'TaskEdit', 'summary': 'Change Task', 'deprecated': False},
    'DELETE /api/cases/{case_id}/board/{task_id}': {'path': ('case_id', 'task_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Task', 'deprecated': False},
    'GET /api/cases/{case_id}/break-glass': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Break Glass History', 'deprecated': False},
    'POST /api/cases/{case_id}/break-glass': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'BreakGlassRequest', 'summary': 'Break Glass', 'deprecated': False},
    'DELETE /api/cases/{case_id}/break-glass/{grant_id}': {'path': ('case_id', 'grant_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'End Break Glass', 'deprecated': False},
    'POST /api/cases/{case_id}/captures': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CaptureRequest', 'summary': 'Capture Page', 'deprecated': False},
    'POST /api/cases/{case_id}/checks/director': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'DirectorCheck', 'summary': 'Check Director', 'deprecated': False},
    'POST /api/cases/{case_id}/citations/trace': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'TraceRequest', 'summary': 'Trace Citations', 'deprecated': False},
    'GET /api/cases/{case_id}/citations/{item_id}': {'path': ('case_id', 'item_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Trace', 'deprecated': False},
    'GET /api/cases/{case_id}/comments': {'path': ('case_id',), 'query': ('seen',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Comments', 'deprecated': False},
    'POST /api/cases/{case_id}/comments': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CommentIn', 'summary': 'Add Comment', 'deprecated': False},
    'PATCH /api/cases/{case_id}/comments/{comment_id}': {'path': ('case_id', 'comment_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CommentEdit', 'summary': 'Change Comment', 'deprecated': False},
    'DELETE /api/cases/{case_id}/comments/{comment_id}': {'path': ('case_id', 'comment_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Comment', 'deprecated': False},
    'POST /api/cases/{case_id}/coverage': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CoverageCheck', 'summary': 'Coverage Check', 'deprecated': False},
    'POST /api/cases/{case_id}/documents/read': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'DocumentRead', 'summary': 'Read Document', 'deprecated': False},
    'POST /api/cases/{case_id}/documents/{capture_id}/passages': {'path': ('case_id', 'capture_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'PassageSave', 'summary': 'Keep Passage', 'deprecated': False},
    'GET /api/cases/{case_id}/dpia': {'path': ('case_id',), 'query': ('format',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Dpia', 'deprecated': False},
    'GET /api/cases/{case_id}/entities/{item_id}/profile': {'path': ('case_id', 'item_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Entity Profile', 'deprecated': False},
    'POST /api/cases/{case_id}/entities/{item_id}/profile.pdf': {'path': ('case_id', 'item_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ExportRequest', 'summary': 'Entity Profile Pdf', 'deprecated': False},
    'POST /api/cases/{case_id}/evidence/{capture_id}/translation': {'path': ('case_id', 'capture_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'TranslateRequest', 'summary': 'Translate Document', 'deprecated': False},
    'POST /api/cases/{case_id}/evidence/{capture_id}/translation/note': {'path': ('case_id', 'capture_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SavedTranslation', 'summary': 'Save Translation', 'deprecated': False},
    'GET /api/cases/{case_id}/evidence/{capture_id}/translation/preview': {'path': ('case_id', 'capture_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Translation Preview', 'deprecated': False},
    'GET /api/cases/{case_id}/export': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Bundle', 'deprecated': False},
    'POST /api/cases/{case_id}/image-search': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ImageSearch', 'summary': 'Image Search', 'deprecated': False},
    'GET /api/cases/{case_id}/imports': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Imports', 'deprecated': False},
    'POST /api/cases/{case_id}/imports': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'form', 'body_required': True, 'body_type': None, 'summary': 'Import Data', 'deprecated': False},
    'GET /api/cases/{case_id}/imports/{capture_id}': {'path': ('case_id', 'capture_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Read Import', 'deprecated': False},
    'POST /api/cases/{case_id}/imports/{capture_id}/cells': {'path': ('case_id', 'capture_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Place Cells', 'deprecated': False},
    'POST /api/cases/{case_id}/items': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ItemRequest', 'summary': 'Add Item', 'deprecated': False},
    'PATCH /api/cases/{case_id}/items/{item_id}': {'path': ('case_id', 'item_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ItemUpdate', 'summary': 'Update Item', 'deprecated': False},
    'DELETE /api/cases/{case_id}/items/{item_id}': {'path': ('case_id', 'item_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Item', 'deprecated': False},
    'POST /api/cases/{case_id}/items/{item_id}/geocode': {'path': ('case_id', 'item_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Geocode Item', 'deprecated': False},
    'PUT /api/cases/{case_id}/legal-hold': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'LegalHold', 'summary': 'Set Legal Hold', 'deprecated': False},
    'GET /api/cases/{case_id}/live': {'path': ('case_id',), 'query': ('tab', 'wait', 'case_version', 'comments_version', 'board_version', 'viewers'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Live', 'deprecated': False},
    'DELETE /api/cases/{case_id}/live': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Leave Case', 'deprecated': False},
    'GET /api/cases/{case_id}/network': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Network', 'deprecated': False},
    'POST /api/cases/{case_id}/network.pdf': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ExportRequest', 'summary': 'Network Report', 'deprecated': False},
    'GET /api/cases/{case_id}/network/path': {'path': ('case_id',), 'query': ('source', 'target'), 'required_query': ('source', 'target'), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Path', 'deprecated': False},
    'GET /api/cases/{case_id}/network/suggestions': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Suggestions', 'deprecated': False},
    'GET /api/cases/{case_id}/page-history': {'path': ('case_id',), 'query': ('url',), 'required_query': ('url',), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Page History Lookup', 'deprecated': False},
    'GET /api/cases/{case_id}/people': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case People', 'deprecated': False},
    'GET /api/cases/{case_id}/places': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Places', 'deprecated': False},
    'GET /api/cases/{case_id}/places.kml': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Places', 'deprecated': False},
    'GET /api/cases/{case_id}/plans': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Plans', 'deprecated': False},
    'POST /api/cases/{case_id}/plans': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'PlanRequest', 'summary': 'Propose Plan', 'deprecated': False},
    'POST /api/cases/{case_id}/plans/{plan_id}/steps/{n}/dismiss': {'path': ('case_id', 'plan_id', 'n'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Dismiss Step', 'deprecated': False},
    'POST /api/cases/{case_id}/plans/{plan_id}/steps/{n}/run': {'path': ('case_id', 'plan_id', 'n'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'StepRun', 'summary': 'Run Step', 'deprecated': False},
    'GET /api/cases/{case_id}/playbooks': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Runs', 'deprecated': False},
    'POST /api/cases/{case_id}/playbooks': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'PlaybookRequest', 'summary': 'Start Run', 'deprecated': False},
    'GET /api/cases/{case_id}/playbooks/{run_id}': {'path': ('case_id', 'run_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Run', 'deprecated': False},
    'POST /api/cases/{case_id}/playbooks/{run_id}/cancel': {'path': ('case_id', 'run_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Cancel Run', 'deprecated': False},
    'GET /api/cases/{case_id}/questions': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Questions', 'deprecated': False},
    'POST /api/cases/{case_id}/questions': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'QuestionIn', 'summary': 'Add Question', 'deprecated': False},
    'GET /api/cases/{case_id}/questions/{question_id}': {'path': ('case_id', 'question_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Question', 'deprecated': False},
    'PATCH /api/cases/{case_id}/questions/{question_id}': {'path': ('case_id', 'question_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'QuestionEdit', 'summary': 'Change Question', 'deprecated': False},
    'DELETE /api/cases/{case_id}/questions/{question_id}': {'path': ('case_id', 'question_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Question', 'deprecated': False},
    'GET /api/cases/{case_id}/readiness': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Readiness', 'deprecated': False},
    'GET /api/cases/{case_id}/report.html': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Report', 'deprecated': False},
    'GET /api/cases/{case_id}/reports': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Studio List Drafts', 'deprecated': False},
    'POST /api/cases/{case_id}/reports': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'DraftIn', 'summary': 'Studio Add Draft', 'deprecated': False},
    'GET /api/cases/{case_id}/reports/{draft_id}': {'path': ('case_id', 'draft_id'), 'query': ('redact',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Studio Get Draft', 'deprecated': False},
    'PATCH /api/cases/{case_id}/reports/{draft_id}': {'path': ('case_id', 'draft_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'DraftEdit', 'summary': 'Studio Save Draft', 'deprecated': False},
    'DELETE /api/cases/{case_id}/reports/{draft_id}': {'path': ('case_id', 'draft_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Studio Delete Draft', 'deprecated': False},
    'GET /api/cases/{case_id}/reports/{draft_id}/export': {'path': ('case_id', 'draft_id'), 'query': ('format', 'redact'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Studio Export Draft', 'deprecated': False},
    'GET /api/cases/{case_id}/reviews': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Reviews', 'deprecated': False},
    'GET /api/cases/{case_id}/scan-people': {'path': ('case_id',), 'query': ('investigation_id',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scan People', 'deprecated': False},
    'POST /api/cases/{case_id}/scan-people': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__people_routes__ImportRequest', 'summary': 'Import Scan People', 'deprecated': False},
    'POST /api/cases/{case_id}/search/window': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'WindowSearch', 'summary': 'Window Search', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Subjects', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SubjectCreate', 'summary': 'Create Subject', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Subject', 'deprecated': False},
    'PUT /api/cases/{case_id}/subjects/{subject_id}': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SubjectUpdate', 'summary': 'Update Subject', 'deprecated': False},
    'DELETE /api/cases/{case_id}/subjects/{subject_id}': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Subject', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/associates': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Subject Associates', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/breaches': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Breaches', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/breaches': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Run Breaches', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/breaches/reveal': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'RevealRequest', 'summary': 'Reveal Password', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/challenge': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ChallengeRequest', 'summary': 'Challenge Candidate', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/confirm': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__subject_routes__Decision', 'summary': 'Confirm Candidate', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Grading', 'deprecated': False},
    'PUT /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'GradeBody', 'summary': 'Set Grading', 'deprecated': False},
    'DELETE /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/grading': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Clear Grading', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'HypothesesRequest', 'summary': 'Weigh Hypotheses', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses/evidence': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'HypothesisEvidence', 'summary': 'Add Hypothesis Evidence', 'deprecated': False},
    'DELETE /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/hypotheses/evidence/{evidence_id}': {'path': ('case_id', 'subject_id', 'candidate_id', 'evidence_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Hypothesis Evidence', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/read': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ReadRequest', 'summary': 'Read Candidate', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/reject': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__subject_routes__Decision', 'summary': 'Reject Candidate', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/reopen': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Reopen Candidate', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/review': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Review', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/review': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ReviewVerdict', 'summary': 'Review Finding', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/candidates/{candidate_id}/review/ask': {'path': ('case_id', 'subject_id', 'candidate_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ReviewAsk', 'summary': 'Ask Review', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/clusters': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Subject Clusters', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/coverage': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Subject Coverage', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/coverage/answers': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Answers', 'summary': 'Add Answers', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/dossier': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Subject Dossier', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/dossier': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'DossierRequest', 'summary': 'Subject Dossier', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/evidence': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'form', 'body_required': True, 'body_type': None, 'summary': 'Add Client Evidence', 'deprecated': False},
    'DELETE /api/cases/{case_id}/subjects/{subject_id}/evidence/{evidence_id}': {'path': ('case_id', 'subject_id', 'evidence_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Client Evidence', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/exports': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'form', 'body_required': True, 'body_type': None, 'summary': 'Import Export', 'deprecated': False},
    'DELETE /api/cases/{case_id}/subjects/{subject_id}/exports/{export_id}': {'path': ('case_id', 'subject_id', 'export_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Export', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/graph': {'path': ('case_id', 'subject_id'), 'query': ('include_rejected',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Subject Graph', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/leads': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Leads', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/leads/answer': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'LeadAnswer', 'summary': 'Lead Answer', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/leads/excerpt': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'LeadExcerpt', 'summary': 'Lead Excerpt', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/leads/follow': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'LeadFollow', 'summary': 'Follow Lead', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/leads/page': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'form', 'body_required': True, 'body_type': None, 'summary': 'Lead Page', 'deprecated': False},
    'DELETE /api/cases/{case_id}/subjects/{subject_id}/leads/page/{candidate}': {'path': ('case_id', 'subject_id', 'candidate'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Lead Page', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/leads/{clue_id}/keep': {'path': ('case_id', 'subject_id', 'clue_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'LeadKeep', 'summary': 'Keep Lead', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/learned/forget': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ForgetRequest', 'summary': 'Forget Learned', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/name-variants': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Name Variants', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/next-checks': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Subject Next Checks', 'deprecated': False},
    'PUT /api/cases/{case_id}/subjects/{subject_id}/options': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SubjectOptions', 'summary': 'Set Subject Options', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/photo': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'form', 'body_required': True, 'body_type': None, 'summary': 'Add Photo', 'deprecated': False},
    'DELETE /api/cases/{case_id}/subjects/{subject_id}/photo': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Photo', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/recheck': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Recheck Findings', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/run': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'RunRequest', 'summary': 'Run Subject', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/run/cancel': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Cancel Subject Run', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/suggestions/accept': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SuggestionDecision', 'summary': 'Accept Suggestions', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/suggestions/dismiss': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SuggestionDecision', 'summary': 'Dismiss Suggestions', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/timeline': {'path': ('case_id', 'subject_id'), 'query': ('include_open',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Subject Timeline', 'deprecated': False},
    'POST /api/cases/{case_id}/subjects/{subject_id}/usernames/guess': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Guess Usernames', 'deprecated': False},
    'GET /api/cases/{case_id}/subjects/{subject_id}/wallets': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Subject Wallets', 'deprecated': False},
    'PUT /api/cases/{case_id}/subjects/{subject_id}/watch': {'path': ('case_id', 'subject_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__subject_routes__WatchRequest', 'summary': 'Set Watch', 'deprecated': False},
    'GET /api/cases/{case_id}/timeline': {'path': ('case_id',), 'query': ('facts',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Case Timeline', 'deprecated': False},
    'GET /api/cases/{case_id}/timeline.csv': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Timeline', 'deprecated': False},
    'POST /api/cases/{case_id}/uploads': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'form', 'body_required': True, 'body_type': None, 'summary': 'Upload Evidence', 'deprecated': False},
    'GET /api/cases/{case_id}/watches': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Account Watches', 'deprecated': False},
    'POST /api/cases/{case_id}/watches': {'path': ('case_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__watch_routes__WatchRequest', 'summary': 'Add Account Watch', 'deprecated': False},
    'PATCH /api/cases/{case_id}/watches/{watch_id}': {'path': ('case_id', 'watch_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__watch_routes__WatchUpdate', 'summary': 'Update Account Watch', 'deprecated': False},
    'DELETE /api/cases/{case_id}/watches/{watch_id}': {'path': ('case_id', 'watch_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Account Watch', 'deprecated': False},
    'POST /api/cases/{case_id}/watches/{watch_id}/check': {'path': ('case_id', 'watch_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Check Account Watch', 'deprecated': False},
    'GET /api/cases/{case_id}/watches/{watch_id}/history': {'path': ('case_id', 'watch_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Account Watch History', 'deprecated': False},
    'GET /api/compliance': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Compliance', 'deprecated': False},
    'GET /api/compliance/evidence.json': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Evidence Pack', 'deprecated': False},
    'GET /api/compliance/{framework_id}/export.csv': {'path': ('framework_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Framework Csv', 'deprecated': False},
    'GET /api/demo': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Demo Status', 'deprecated': False},
    'POST /api/demo': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Load Demo Investigation', 'deprecated': False},
    'DELETE /api/demo': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Demo', 'deprecated': False},
    'GET /api/entities/search': {'path': (), 'query': ('q', 'type', 'limit'), 'required_query': ('q',), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Search Entities', 'deprecated': False},
    'GET /api/evidence/{capture_id}': {'path': ('capture_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Capture', 'deprecated': False},
    'GET /api/evidence/{capture_id}/files/{name}': {'path': ('capture_id', 'name'), 'query': ('download',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get File', 'deprecated': False},
    'GET /api/evidence/{capture_id}/files/{name}/clean': {'path': ('capture_id', 'name'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Evidence Clean Copy', 'deprecated': False},
    'GET /api/evidence/{capture_id}/files/{name}/error-level': {'path': ('capture_id', 'name'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Evidence Error Level', 'deprecated': False},
    'GET /api/evidence/{capture_id}/files/{name}/inspect': {'path': ('capture_id', 'name'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Inspect Evidence File', 'deprecated': False},
    'GET /api/evidence/{capture_id}/timestamp.tsr': {'path': ('capture_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Timestamp', 'deprecated': False},
    'POST /api/evidence/{capture_id}/verify': {'path': ('capture_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Verify Capture', 'deprecated': False},
    'GET /api/executive': {'path': (), 'query': ('days',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Executive Overview', 'deprecated': False},
    'POST /api/executive/report': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'BoardReportRequest', 'summary': 'Board Report', 'deprecated': False},
    'GET /api/exposure': {'path': (), 'query': ('status', 'reveal'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Exposure Overview', 'deprecated': False},
    'GET /api/exposure/export.csv': {'path': (), 'query': ('status',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Exposure', 'deprecated': False},
    'POST /api/exposure/findings/status': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'StatusRequest', 'summary': 'Set Status', 'deprecated': False},
    'POST /api/exposure/selectors': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SelectorWatchRequest', 'summary': 'Create Selector Watch', 'deprecated': False},
    'POST /api/exposure/watches': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__exposure_routes__WatchRequest', 'summary': 'Create Watch', 'deprecated': False},
    'PATCH /api/exposure/watches/{watch_id}': {'path': ('watch_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__exposure_routes__WatchUpdate', 'summary': 'Update Watch', 'deprecated': False},
    'DELETE /api/exposure/watches/{watch_id}': {'path': ('watch_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Watch', 'deprecated': False},
    'POST /api/exposure/watches/{watch_id}/check': {'path': ('watch_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Check Now', 'deprecated': False},
    'GET /api/fingerprint-watches': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Fingerprint Watches', 'deprecated': False},
    'POST /api/fingerprint-watches': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__fingerprint_watch_routes__WatchRequest', 'summary': 'Create Fingerprint Watch', 'deprecated': False},
    'DELETE /api/fingerprint-watches/{watch_id}': {'path': ('watch_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Fingerprint Watch', 'deprecated': False},
    'POST /api/fingerprint-watches/{watch_id}/run': {'path': ('watch_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Run Fingerprint Watch', 'deprecated': False},
    'GET /api/health': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Health', 'deprecated': False},
    'POST /api/hunt': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'HuntRequest', 'summary': 'Hunt', 'deprecated': False},
    'GET /api/image-search': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Image Search Status', 'deprecated': False},
    'GET /api/inbox': {'path': (), 'query': ('unread', 'limit'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Inbox', 'deprecated': False},
    'POST /api/inbox/read': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'InboxRead', 'summary': 'Inbox Read', 'deprecated': False},
    'GET /api/integrity': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Last Integrity Check', 'deprecated': False},
    'POST /api/integrity/check': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Run Integrity Check', 'deprecated': False},
    'GET /api/internet-search': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Internet Search Status', 'deprecated': False},
    'POST /api/investigate': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'InvestigateRequest', 'summary': 'Investigate', 'deprecated': False},
    'GET /api/investigation/{inv_id}': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Investigation', 'deprecated': False},
    'DELETE /api/investigation/{inv_id}': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Investigation', 'deprecated': False},
    'GET /api/investigation/{inv_id}/attack': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Attack Mapping', 'deprecated': False},
    'POST /api/investigation/{inv_id}/cancel': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Cancel Investigation', 'deprecated': False},
    'GET /api/investigation/{inv_id}/diff': {'path': ('inv_id',), 'query': ('against',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Diff Investigation', 'deprecated': False},
    'GET /api/investigation/{inv_id}/export/csv': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Graph Csv', 'deprecated': False},
    'GET /api/investigation/{inv_id}/export/json': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Graph Json', 'deprecated': False},
    'GET /api/investigation/{inv_id}/export/navigator': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Attack Navigator', 'deprecated': False},
    'GET /api/investigation/{inv_id}/export/stix': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Stix', 'deprecated': False},
    'GET /api/investigation/{inv_id}/graph': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Investigation Graph', 'deprecated': False},
    'GET /api/investigation/{inv_id}/intel': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Intel', 'deprecated': False},
    'POST /api/investigation/{inv_id}/intel/lookup': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': False, 'body_type': 'LookupRequest | None', 'summary': 'Lookup', 'deprecated': False},
    'POST /api/investigation/{inv_id}/intel/{channel_id}/push': {'path': ('inv_id', 'channel_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Push', 'deprecated': False},
    'POST /api/investigation/{inv_id}/internet-search': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': False, 'body_type': 'InternetSearchRequest | None', 'summary': 'Internet Search Pivot', 'deprecated': False},
    'GET /api/investigation/{inv_id}/links': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Link Analysis', 'deprecated': False},
    'GET /api/investigation/{inv_id}/paths': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Attack Paths', 'deprecated': False},
    'GET /api/investigation/{inv_id}/people': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get People', 'deprecated': False},
    'POST /api/investigation/{inv_id}/query': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': False, 'body_type': 'GraphQueryRequest | None', 'summary': 'Query Graph', 'deprecated': False},
    'GET /api/investigation/{inv_id}/rating': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Rating', 'deprecated': False},
    'POST /api/investigation/{inv_id}/report': {'path': ('inv_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': False, 'body_type': 'ReportRequest | None', 'summary': 'Generate Report', 'deprecated': False},
    'GET /api/investigations': {'path': (), 'query': ('limit', 'offset', 'status', 'target'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Investigations', 'deprecated': True},
    'GET /api/keys': {'path': (), 'query': ('scope',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Keys', 'deprecated': False},
    'POST /api/keys': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CreateKeyRequest', 'summary': 'Create Key', 'deprecated': False},
    'GET /api/keys/report': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Key Report', 'deprecated': False},
    'PATCH /api/keys/{key_id}': {'path': ('key_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'KeyNetworks', 'summary': 'Set Key Networks', 'deprecated': False},
    'DELETE /api/keys/{key_id}': {'path': ('key_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Revoke Key', 'deprecated': False},
    'POST /api/keys/{key_id}/rotate': {'path': ('key_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'RotateKey', 'summary': 'Rotate Key', 'deprecated': False},
    'GET /api/knowledge/entity': {'path': (), 'query': ('type', 'value', 'investigation_id'), 'required_query': ('type', 'value', 'investigation_id'), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Knowledge Entity', 'deprecated': True},
    'GET /api/knowledge/sightings': {'path': (), 'query': ('type', 'value', 'investigation_id'), 'required_query': ('type', 'value'), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Sightings', 'deprecated': False},
    'GET /api/legal': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Legal Index', 'deprecated': False},
    'GET /api/live': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Live', 'deprecated': False},
    'GET /api/map/tiles/{z}/{x}/{y}.png': {'path': ('z', 'x', 'y'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Map Tile', 'deprecated': False},
    'GET /api/me': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Whoami', 'deprecated': False},
    'POST /api/mfa/setup': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Mfa Setup', 'deprecated': False},
    'POST /api/mfa/setup/finish': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__account_auth_routes__Code', 'summary': 'Mfa Setup Finish', 'deprecated': False},
    'GET /api/modules': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Modules', 'deprecated': False},
    'GET /api/monitors': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Monitors', 'deprecated': False},
    'POST /api/monitors': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CreateMonitorRequest', 'summary': 'Create Monitor', 'deprecated': False},
    'PATCH /api/monitors/{monitor_id}': {'path': ('monitor_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'UpdateMonitorRequest', 'summary': 'Update Monitor', 'deprecated': False},
    'DELETE /api/monitors/{monitor_id}': {'path': ('monitor_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Monitor', 'deprecated': False},
    'GET /api/notifications/capabilities': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Capabilities', 'deprecated': False},
    'GET /api/notifications/channels': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Channels', 'deprecated': False},
    'POST /api/notifications/channels': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CreateChannelRequest', 'summary': 'Create Channel', 'deprecated': False},
    'PATCH /api/notifications/channels/{channel_id}': {'path': ('channel_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'UpdateChannelRequest', 'summary': 'Update Channel', 'deprecated': False},
    'DELETE /api/notifications/channels/{channel_id}': {'path': ('channel_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Channel', 'deprecated': False},
    'POST /api/notifications/channels/{channel_id}/rotate-secret': {'path': ('channel_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Rotate Secret', 'deprecated': False},
    'POST /api/notifications/channels/{channel_id}/test': {'path': ('channel_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Send Test', 'deprecated': False},
    'GET /api/notifications/deliveries': {'path': (), 'query': ('channel_id', 'status', 'limit'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Deliveries', 'deprecated': False},
    'POST /api/notifications/deliveries/{delivery_id}/retry': {'path': ('delivery_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Retry Delivery', 'deprecated': False},
    'GET /api/onboarding': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Onboarding', 'deprecated': False},
    'GET /api/opsec/routes': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Routes', 'deprecated': False},
    'POST /api/opsec/routes/{name}/check': {'path': ('name',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Verify Route', 'deprecated': False},
    'POST /api/owner/authenticator/finish': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__owner_routes__Code', 'summary': 'Owner Authenticator Finish', 'deprecated': False},
    'POST /api/owner/authenticator/start': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Owner Authenticator Start', 'deprecated': False},
    'POST /api/owner/confirm': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__owner_routes__Code', 'summary': 'Owner Confirm', 'deprecated': False},
    'GET /api/owner/console/activity': {'path': (), 'query': ('limit', 'action'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Activity', 'deprecated': False},
    'GET /api/owner/console/ai-usage': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Ai Usage', 'deprecated': False},
    'GET /api/owner/console/alerts': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Alerts', 'deprecated': False},
    'POST /api/owner/console/alerts/test': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Alerts Test', 'deprecated': False},
    'GET /api/owner/console/config': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Config', 'deprecated': False},
    'PUT /api/owner/console/config': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ConfigChange', 'summary': 'Console Config Save', 'deprecated': False},
    'GET /api/owner/console/costs': {'path': (), 'query': ('days',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Search Costs', 'deprecated': False},
    'GET /api/owner/console/ct': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Ct Follower', 'deprecated': False},
    'GET /api/owner/console/encryption': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Encryption Status', 'deprecated': False},
    'DELETE /api/owner/console/encryption/keys/{kid}': {'path': ('kid',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'DestroyKey', 'summary': 'Encryption Destroy', 'deprecated': False},
    'POST /api/owner/console/encryption/rewrap': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Encryption Rewrap', 'deprecated': False},
    'POST /api/owner/console/encryption/rotate': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Encryption Rotate', 'deprecated': False},
    'GET /api/owner/console/evidence-storage': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Evidence Storage', 'deprecated': False},
    'POST /api/owner/console/evidence-storage/move': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Move Evidence', 'deprecated': False},
    'GET /api/owner/console/incidents': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Incidents', 'deprecated': False},
    'POST /api/owner/console/incidents': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'NewIncident', 'summary': 'New Incident', 'deprecated': False},
    'POST /api/owner/console/incidents/{incident_id}': {'path': ('incident_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'IncidentUpdate', 'summary': 'Incident Update', 'deprecated': False},
    'DELETE /api/owner/console/incidents/{incident_id}': {'path': ('incident_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Incident Delete', 'deprecated': False},
    'GET /api/owner/console/jobs': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Jobs', 'deprecated': False},
    'GET /api/owner/console/jobs/{job_id}': {'path': ('job_id',), 'query': ('wait',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Job', 'deprecated': False},
    'POST /api/owner/console/jobs/{job_id}/cancel': {'path': ('job_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Job Cancel', 'deprecated': False},
    'POST /api/owner/console/jobs/{job_id}/retry': {'path': ('job_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Job Retry', 'deprecated': False},
    'GET /api/owner/console/keys': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Keys', 'deprecated': False},
    'POST /api/owner/console/keys/{key_id}/revoke': {'path': ('key_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Revoke Key', 'deprecated': False},
    'GET /api/owner/console/knowledge-graph': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Knowledge Graph', 'deprecated': False},
    'POST /api/owner/console/knowledge-graph/backfill': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Backfill Knowledge', 'deprecated': False},
    'GET /api/owner/console/overview': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Overview', 'deprecated': False},
    'GET /api/owner/console/plans': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Plans', 'deprecated': False},
    'PUT /api/owner/console/plans': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'PlansChange', 'summary': 'Console Plans Save', 'deprecated': False},
    'GET /api/owner/console/registers': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Register Copies', 'deprecated': False},
    'POST /api/owner/console/registers/{register}/refresh': {'path': ('register',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Refresh Register Copy', 'deprecated': False},
    'GET /api/owner/console/scoring': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scoring Quality Everywhere', 'deprecated': False},
    'GET /api/owner/console/sources/health': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Source Health', 'deprecated': False},
    'POST /api/owner/console/sources/health/check': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Check Sources Now', 'deprecated': False},
    'GET /api/owner/console/sources/usage': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Paid Source Usage', 'deprecated': False},
    'POST /api/owner/console/test-email': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': False, 'body_type': 'TestEmail | None', 'summary': 'Console Test Email', 'deprecated': False},
    'POST /api/owner/console/test-stripe': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Console Test Stripe', 'deprecated': False},
    'GET /api/owner/console/upgrade-check': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Upgrade Check', 'deprecated': False},
    'POST /api/owner/login': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Login', 'summary': 'Owner Login', 'deprecated': False},
    'POST /api/owner/logout': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Owner Logout', 'deprecated': False},
    'POST /api/owner/password': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__owner_routes__PasswordChange', 'summary': 'Owner Password', 'deprecated': False},
    'POST /api/owner/recovery-codes': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Owner Recovery Codes', 'deprecated': False},
    'GET /api/owner/security': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Owner Security', 'deprecated': False},
    'POST /api/owner/sessions/end': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'EndSession', 'summary': 'Owner End Session', 'deprecated': False},
    'POST /api/owner/sessions/end-others': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Owner End Others', 'deprecated': False},
    'POST /api/owner/setup/finish': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SetupFinish', 'summary': 'Owner Setup Finish', 'deprecated': False},
    'POST /api/owner/setup/start': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SetupStart', 'summary': 'Owner Setup Start', 'deprecated': False},
    'GET /api/owner/state': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Owner State', 'deprecated': False},
    'POST /api/owner/verify': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__owner_routes__Code', 'summary': 'Owner Verify', 'deprecated': False},
    'POST /api/password-reset': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ResetRequest', 'summary': 'Password Reset', 'deprecated': False},
    'POST /api/password-reset/confirm': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ResetConfirm', 'summary': 'Password Reset Confirm', 'deprecated': False},
    'GET /api/plan': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'My Plan', 'deprecated': False},
    'POST /api/plan/checkout': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Choice', 'summary': 'Plan Checkout', 'deprecated': False},
    'POST /api/plan/portal': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Plan Portal', 'deprecated': False},
    'POST /api/plan/seats': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Seats', 'summary': 'Change Seats', 'deprecated': False},
    'POST /api/plan/trial': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Start Trial', 'deprecated': False},
    'GET /api/playbooks': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Playbooks', 'deprecated': False},
    'GET /api/plugins': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Plugins', 'deprecated': False},
    'GET /api/pricing': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Public Pricing', 'deprecated': False},
    'GET /api/privacy/requests': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Requests', 'deprecated': False},
    'POST /api/privacy/requests': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'RequestCreate', 'summary': 'Create Request', 'deprecated': False},
    'GET /api/privacy/requests/{request_id}': {'path': ('request_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Request', 'deprecated': False},
    'PATCH /api/privacy/requests/{request_id}': {'path': ('request_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'RequestUpdate', 'summary': 'Update Request', 'deprecated': False},
    'DELETE /api/privacy/requests/{request_id}': {'path': ('request_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Request', 'deprecated': False},
    'POST /api/privacy/requests/{request_id}/erase': {'path': ('request_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Erase Request', 'deprecated': False},
    'GET /api/privacy/requests/{request_id}/erasure': {'path': ('request_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Plan Erasure', 'deprecated': False},
    'GET /api/privacy/requests/{request_id}/export': {'path': ('request_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Request', 'deprecated': False},
    'GET /api/privacy/ropa': {'path': (), 'query': ('format',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Records Of Processing', 'deprecated': False},
    'GET /api/query/help': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Query Help', 'deprecated': False},
    'GET /api/quota': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Workspace Quota', 'deprecated': False},
    'PUT /api/quota': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Limits', 'summary': 'Set Workspace Quota', 'deprecated': False},
    'GET /api/ransomware': {'path': (), 'query': ('group', 'country', 'sector', 'q', 'limit'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Ransomware Hub', 'deprecated': False},
    'GET /api/ratings': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Portfolio', 'deprecated': False},
    'GET /api/relationship-kinds': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Relationship Kinds', 'deprecated': False},
    'GET /api/remediation': {'path': (), 'query': ('status', 'assignee', 'severity', 'source_type', 'overdue'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Tasks', 'deprecated': False},
    'POST /api/remediation': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'CreateTask', 'summary': 'Create Task', 'deprecated': False},
    'GET /api/remediation/export.csv': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Tasks', 'deprecated': False},
    'GET /api/remediation/policy': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Policy', 'deprecated': False},
    'PUT /api/remediation/policy': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__remediation_routes__Policy', 'summary': 'Set Policy', 'deprecated': False},
    'GET /api/remediation/{task_id}': {'path': ('task_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Task', 'deprecated': False},
    'PATCH /api/remediation/{task_id}': {'path': ('task_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'UpdateTask', 'summary': 'Update Task', 'deprecated': False},
    'DELETE /api/remediation/{task_id}': {'path': ('task_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Task', 'deprecated': False},
    'POST /api/remediation/{task_id}/comments': {'path': ('task_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Comment', 'summary': 'Comment', 'deprecated': False},
    'POST /api/remediation/{task_id}/rescan': {'path': ('task_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Rescan', 'deprecated': False},
    'GET /api/report-signing-key': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Report Signing Key', 'deprecated': False},
    'GET /api/report-templates': {'path': (), 'query': ('language',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Studio Report Templates', 'deprecated': False},
    'GET /api/reports': {'path': (), 'query': ('investigation_id', 'limit'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Reports', 'deprecated': False},
    'GET /api/reports/branding': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Branding', 'deprecated': False},
    'PUT /api/reports/branding': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'BrandingRequest', 'summary': 'Set Branding', 'deprecated': False},
    'GET /api/reports/branding/logo': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Logo', 'deprecated': False},
    'GET /api/reports/schedules': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Schedules', 'deprecated': False},
    'POST /api/reports/schedules': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ScheduleRequest', 'summary': 'Create Schedule', 'deprecated': False},
    'PATCH /api/reports/schedules/{schedule_id}': {'path': ('schedule_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ScheduleUpdate', 'summary': 'Update Schedule', 'deprecated': False},
    'DELETE /api/reports/schedules/{schedule_id}': {'path': ('schedule_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Schedule', 'deprecated': False},
    'POST /api/reports/schedules/{schedule_id}/run': {'path': ('schedule_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Run Schedule Now', 'deprecated': False},
    'POST /api/reports/verify': {'path': (), 'query': (), 'required_query': (), 'body': 'form', 'body_required': True, 'body_type': None, 'summary': 'Verify Signed Report', 'deprecated': False},
    'GET /api/reports/verify/{sha256}': {'path': ('sha256',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Verify Report', 'deprecated': False},
    'GET /api/reports/{report_id}/file': {'path': ('report_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Download Report File', 'deprecated': False},
    'GET /api/retention': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Retention', 'deprecated': False},
    'PUT /api/retention': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__retention_routes__Policy', 'summary': 'Set Retention', 'deprecated': False},
    'POST /api/retention/run': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Run Retention', 'deprecated': False},
    'GET /api/review': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Review', 'deprecated': False},
    'GET /api/saved-queries': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Saved Queries', 'deprecated': False},
    'POST /api/saved-queries': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SavedQueryRequest', 'summary': 'Create Saved Query', 'deprecated': False},
    'PATCH /api/saved-queries/{query_id}': {'path': ('query_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SavedQueryUpdate', 'summary': 'Update Saved Query', 'deprecated': False},
    'DELETE /api/saved-queries/{query_id}': {'path': ('query_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Saved Query', 'deprecated': False},
    'POST /api/saved-queries/{query_id}/hunt': {'path': ('query_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Hunt Saved', 'deprecated': False},
    'POST /api/scan': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'StartScanRequest', 'summary': 'Start Scan', 'deprecated': False},
    'POST /api/scan/preflight': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'PreflightRequest', 'summary': 'Preflight', 'deprecated': False},
    'GET /api/scim/group-roles': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Group Roles', 'deprecated': False},
    'PUT /api/scim/group-roles': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'GroupRole', 'summary': 'Set Group Role', 'deprecated': False},
    'POST /api/signin': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SignIn', 'summary': 'Account Sign In', 'deprecated': False},
    'POST /api/signin/cancel': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Sign In Cancel', 'deprecated': False},
    'POST /api/signin/code': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__account_auth_routes__Code', 'summary': 'Sign In Code', 'deprecated': False},
    'GET /api/signin/state': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Signin State', 'deprecated': False},
    'POST /api/signup': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SignUp', 'summary': 'Sign Up', 'deprecated': False},
    'POST /api/signup/resend': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Resend Email Code', 'deprecated': False},
    'POST /api/signup/verify': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__account_auth_routes__Code', 'summary': 'Verify Email', 'deprecated': False},
    'GET /api/status': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Status Json', 'deprecated': False},
    'GET /api/suppliers': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Suppliers', 'deprecated': False},
    'POST /api/suppliers': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SupplierRequest', 'summary': 'Create Supplier', 'deprecated': False},
    'GET /api/suppliers/export.csv': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Register', 'deprecated': False},
    'POST /api/suppliers/import': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'argus__api__supplier_routes__ImportRequest', 'summary': 'Import Suppliers', 'deprecated': False},
    'PATCH /api/suppliers/{supplier_id}': {'path': ('supplier_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'SupplierUpdate', 'summary': 'Update Supplier', 'deprecated': False},
    'DELETE /api/suppliers/{supplier_id}': {'path': ('supplier_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Supplier', 'deprecated': False},
    'POST /api/suppliers/{supplier_id}/assess': {'path': ('supplier_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Assess Now', 'deprecated': False},
    'GET /api/tools/sun': {'path': (), 'query': ('lat', 'lon', 'at'), 'required_query': ('lat', 'lon', 'at'), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Sun Tool', 'deprecated': False},
    'GET /api/users': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Users', 'deprecated': False},
    'PATCH /api/users/{user_id}': {'path': ('user_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'UpdateUserRequest', 'summary': 'Update User', 'deprecated': False},
    'POST /api/users/{user_id}/sign-out': {'path': ('user_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Sign User Out', 'deprecated': False},
    'GET /api/v2': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Index', 'deprecated': False},
    'GET /api/v2/cases': {'path': (), 'query': ('limit', 'cursor'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Cases', 'deprecated': False},
    'GET /api/v2/changes': {'path': (), 'query': ('limit', 'cursor', 'since', 'type', 'include'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Change Feed', 'deprecated': False},
    'GET /api/v2/costs': {'path': (), 'query': ('days',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Cost Per Search', 'deprecated': False},
    'GET /api/v2/dns': {'path': (), 'query': ('name', 'value', 'zone'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Dns History', 'deprecated': False},
    'GET /api/v2/entities': {'path': (), 'query': ('type', 'value', 'limit', 'cursor'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Entities', 'deprecated': False},
    'GET /api/v2/entities/{entity_id}': {'path': ('entity_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Entity', 'deprecated': False},
    'GET /api/v2/entities/{entity_id}/changes': {'path': ('entity_id',), 'query': ('limit', 'cursor', 'since', 'include'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Entity Changes', 'deprecated': False},
    'GET /api/v2/entities/{entity_id}/claims': {'path': ('entity_id',), 'query': ('limit', 'cursor'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Claims', 'deprecated': False},
    'POST /api/v2/entities/{entity_id}/distinct': {'path': ('entity_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Body_not_the_same', 'summary': 'Not The Same', 'deprecated': False},
    'GET /api/v2/entities/{entity_id}/matches': {'path': ('entity_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Matches', 'deprecated': False},
    'POST /api/v2/entities/{entity_id}/merge': {'path': ('entity_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Body_merge', 'summary': 'Merge', 'deprecated': False},
    'GET /api/v2/index': {'path': (), 'query': ('q', 'case_id', 'limit'), 'required_query': ('q',), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Index Search', 'deprecated': False},
    'GET /api/v2/index/export': {'path': (), 'query': ('url',), 'required_query': ('url',), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Index Export', 'deprecated': False},
    'GET /api/v2/index/history': {'path': (), 'query': ('url',), 'required_query': ('url',), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Index History', 'deprecated': False},
    'GET /api/v2/index/status': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Index Status', 'deprecated': False},
    'GET /api/v2/investigations': {'path': (), 'query': ('limit', 'cursor', 'status', 'target'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Investigations', 'deprecated': False},
    'POST /api/v2/merges/{merge_id}/undo': {'path': ('merge_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Undo Merge', 'deprecated': False},
    'GET /api/v2/names': {'path': (), 'query': ('q', 'compare'), 'required_query': ('q',), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Name Lookup', 'deprecated': False},
    'GET /api/v2/places': {'path': (), 'query': ('q',), 'required_query': ('q',), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Place Lookup', 'deprecated': False},
    'GET /api/v2/query': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Graph Query Help', 'deprecated': False},
    'POST /api/v2/query': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Body_query', 'summary': 'Query', 'deprecated': False},
    'GET /api/v2/registers': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Register List', 'deprecated': False},
    'GET /api/v2/registers/changes': {'path': (), 'query': ('register', 'id', 'since', 'limit'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Register Changes', 'deprecated': False},
    'GET /api/v2/registers/{register}/records': {'path': ('register',), 'query': ('name', 'id', 'removed', 'limit'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Register Records', 'deprecated': False},
    'GET /api/v2/reviews': {'path': (), 'query': ('limit', 'cursor', 'status'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Reviews', 'deprecated': False},
    'POST /api/v2/reviews/{review_id}': {'path': ('review_id',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Body_decide_review', 'summary': 'Decide Review', 'deprecated': False},
    'GET /api/v2/scoring/calibration': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scoring Calibration', 'deprecated': False},
    'PUT /api/v2/scoring/calibration': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Body_set_scoring_calibration', 'summary': 'Set Scoring Calibration', 'deprecated': False},
    'POST /api/v2/scoring/calibration/fit': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Fit Scoring Calibration', 'deprecated': False},
    'GET /api/v2/scoring/labelled': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scoring Labelled', 'deprecated': False},
    'GET /api/v2/scoring/quality': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scoring Quality', 'deprecated': False},
    'POST /api/vault/disable': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Passphrase', 'summary': 'Disable Vault', 'deprecated': False},
    'POST /api/vault/enable': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'EnableRequest', 'summary': 'Enable Vault', 'deprecated': False},
    'POST /api/vault/lock': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Lock Vault', 'deprecated': False},
    'POST /api/vault/passphrase': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'ChangeRequest', 'summary': 'Change Passphrase', 'deprecated': False},
    'POST /api/vault/recovery-code': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Passphrase', 'summary': 'New Recovery Code', 'deprecated': False},
    'GET /api/vault/status': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Vault Status', 'deprecated': False},
    'POST /api/vault/unlock': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'UnlockRequest', 'summary': 'Unlock Vault', 'deprecated': False},
    'GET /api/watchable-platforms': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Watchable Platforms', 'deprecated': False},
    'GET /api/workspace-data': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Data State', 'deprecated': False},
    'POST /api/workspace-data/close': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'Confirm', 'summary': 'Close Workspace', 'deprecated': False},
    'GET /api/workspace-data/export': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Export Data', 'deprecated': False},
    'POST /api/workspace-data/reopen': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Reopen Workspace', 'deprecated': False},
    'GET /api/workspaces': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Workspaces', 'deprecated': False},
    'POST /api/workspaces': {'path': (), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'WorkspaceBody', 'summary': 'Create Workspace', 'deprecated': False},
    'PATCH /api/workspaces/{ref}': {'path': ('ref',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'WorkspaceBody', 'summary': 'Rename Workspace', 'deprecated': False},
    'DELETE /api/workspaces/{ref}': {'path': ('ref',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Delete Workspace', 'deprecated': False},
    'GET /api/workspaces/{ref}/members': {'path': ('ref',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Members', 'deprecated': False},
    'POST /api/workspaces/{ref}/members': {'path': ('ref',), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'AddMemberBody', 'summary': 'Add Member', 'deprecated': False},
    'PUT /api/workspaces/{ref}/members/{user_id}': {'path': ('ref', 'user_id'), 'query': (), 'required_query': (), 'body': 'json', 'body_required': True, 'body_type': 'MemberRoleBody', 'summary': 'Set Member Role', 'deprecated': False},
    'DELETE /api/workspaces/{ref}/members/{user_id}': {'path': ('ref', 'user_id'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Remove Member', 'deprecated': False},
    'POST /api/ws-ticket': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Issue Ws Ticket', 'deprecated': False},
    'GET /auth/oidc/callback': {'path': (), 'query': ('code', 'state', 'error'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Oidc Callback', 'deprecated': False},
    'GET /auth/oidc/login': {'path': (), 'query': ('return_to',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Oidc Login', 'deprecated': False},
    'POST /auth/saml/acs': {'path': (), 'query': (), 'required_query': (), 'body': 'form', 'body_required': False, 'body_type': None, 'summary': 'Saml Acs', 'deprecated': False},
    'GET /auth/saml/login': {'path': (), 'query': ('return_to',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Saml Login', 'deprecated': False},
    'GET /auth/saml/metadata': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Saml Metadata', 'deprecated': False},
    'GET /auth/{name}/callback': {'path': ('name',), 'query': ('code', 'state', 'error'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Button Callback', 'deprecated': False},
    'GET /auth/{name}/login': {'path': ('name',), 'query': ('link',), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Button Login', 'deprecated': False},
    'GET /scim/v2/Groups': {'path': (), 'query': ('filter', 'startIndex', 'count'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim List Groups', 'deprecated': False},
    'POST /scim/v2/Groups': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Create Group', 'deprecated': False},
    'GET /scim/v2/Groups/{group_id}': {'path': ('group_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Get Group', 'deprecated': False},
    'PUT /scim/v2/Groups/{group_id}': {'path': ('group_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Replace Group', 'deprecated': False},
    'PATCH /scim/v2/Groups/{group_id}': {'path': ('group_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Patch Group', 'deprecated': False},
    'DELETE /scim/v2/Groups/{group_id}': {'path': ('group_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Delete Group', 'deprecated': False},
    'GET /scim/v2/ResourceTypes': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Resource Types', 'deprecated': False},
    'GET /scim/v2/Schemas': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Schemas', 'deprecated': False},
    'GET /scim/v2/ServiceProviderConfig': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Service Provider Config', 'deprecated': False},
    'GET /scim/v2/Users': {'path': (), 'query': ('filter', 'startIndex', 'count'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim List Users', 'deprecated': False},
    'POST /scim/v2/Users': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Create User', 'deprecated': False},
    'GET /scim/v2/Users/{user_id}': {'path': ('user_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Get User', 'deprecated': False},
    'PUT /scim/v2/Users/{user_id}': {'path': ('user_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Replace User', 'deprecated': False},
    'PATCH /scim/v2/Users/{user_id}': {'path': ('user_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Patch User', 'deprecated': False},
    'DELETE /scim/v2/Users/{user_id}': {'path': ('user_id',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Scim Delete User', 'deprecated': False},
    'GET /taxii2/': {'path': (), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Discovery', 'deprecated': False},
    'GET /taxii2/{workspace}/': {'path': ('workspace',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Api Root', 'deprecated': False},
    'GET /taxii2/{workspace}/collections/': {'path': ('workspace',), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'List Collections', 'deprecated': False},
    'GET /taxii2/{workspace}/collections/{collection}/': {'path': ('collection', 'workspace'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Collection', 'deprecated': False},
    'GET /taxii2/{workspace}/collections/{collection}/manifest/': {'path': ('collection', 'workspace'), 'query': ('added_after', 'limit', 'next'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Manifest', 'deprecated': False},
    'GET /taxii2/{workspace}/collections/{collection}/objects/': {'path': ('collection', 'workspace'), 'query': ('added_after', 'limit', 'next'), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Objects', 'deprecated': False},
    'GET /taxii2/{workspace}/collections/{collection}/objects/{object_id}/': {'path': ('collection', 'object_id', 'workspace'), 'query': (), 'required_query': (), 'body': None, 'body_required': False, 'body_type': None, 'summary': 'Get Object', 'deprecated': False},
}
