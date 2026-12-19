{{- define "argus.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "argus.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "argus.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "argus.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: argus
{{- end -}}

{{- define "argus.selectorLabels" -}}
app.kubernetes.io/name: {{ include "argus.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "argus.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}

{{- define "argus.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "argus.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* The chart's own Secret (bootstrap key, API keys, bundled-database password). */}}
{{- define "argus.secretName" -}}
{{- default (include "argus.fullname" .) .Values.secrets.existingSecret -}}
{{- end -}}

{{- define "argus.bundledPostgres" -}}
{{- if and .Values.postgresql.enabled (not .Values.externalDatabase.existingSecret) -}}true{{- end -}}
{{- end -}}

{{- define "argus.postgresHost" -}}
{{- printf "%s-postgresql" (include "argus.fullname" .) -}}
{{- end -}}

{{/*
A generated value that survives upgrades: reuse the one already stored in the release's
Secret if it exists, otherwise create a random one. (`lookup` is empty under `helm template`.)
*/}}
{{- define "argus.persistentRandom" -}}
{{- $root := index . 0 -}}{{- $key := index . 1 -}}{{- $length := index . 2 -}}
{{- $existing := lookup "v1" "Secret" $root.Release.Namespace (include "argus.fullname" $root) -}}
{{- if and $existing (index $existing.data $key) -}}
{{- index $existing.data $key | b64dec -}}
{{- else -}}
{{- randAlphaNum $length -}}
{{- end -}}
{{- end -}}

{{/* Environment shared by the API container and the migration init container. */}}
{{- define "argus.databaseEnv" -}}
{{- if include "argus.bundledPostgres" . }}
- name: ARGUS_DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "argus.fullname" . }}
      key: postgres-password
- name: ARGUS_DATABASE_URL
  value: {{ printf "postgresql+asyncpg://%s:$(ARGUS_DB_PASSWORD)@%s:5432/%s" .Values.postgresql.username (include "argus.postgresHost" .) .Values.postgresql.database | quote }}
{{- else if .Values.externalDatabase.existingSecret }}
- name: ARGUS_DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.externalDatabase.existingSecret }}
      key: {{ .Values.externalDatabase.existingSecretKey }}
{{- else }}
{{- fail "Set externalDatabase.existingSecret, or postgresql.enabled=true for an evaluation database." }}
{{- end }}
{{- end -}}

{{- define "argus.publicUrl" -}}
{{- if .Values.publicUrl -}}
{{- .Values.publicUrl | trimSuffix "/" -}}
{{- else if .Values.ingress.enabled -}}
{{- printf "%s://%s" (ternary "https" "http" .Values.ingress.tls.enabled) .Values.ingress.host -}}
{{- end -}}
{{- end -}}

{{- define "argus.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "argus.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
capabilities:
  drop: ["ALL"]
{{- end -}}

{{/* The environment every Argus pod (API and worker) gets: its name, the database, and the secrets. */}}
{{- define "argus.appEnv" -}}
# Each pod is a named replica: it owns (and heart-beats) the scans it runs.
- name: ARGUS_INSTANCE_ID
  valueFrom:
    fieldRef: {fieldPath: metadata.name}
{{- include "argus.databaseEnv" . | nindent 0 }}
- name: ARGUS_BOOTSTRAP_ADMIN_KEY
  valueFrom:
    secretKeyRef: {name: {{ include "argus.secretName" . }}, key: bootstrap-admin-key, optional: true}
{{- range $env, $key := dict "ARGUS_GITHUB_TOKEN" "github-token" "ARGUS_VIRUSTOTAL_API_KEY" "virustotal-api-key" "ARGUS_HIBP_API_KEY" "hibp-api-key" "ARGUS_SHODAN_API_KEY" "shodan-api-key" "ARGUS_METRICS_TOKEN" "metrics-token" "ARGUS_OIDC_CLIENT_SECRET" "oidc-client-secret" "ARGUS_ENCRYPTION_KEY" "encryption-key" "ARGUS_SMTP_PASSWORD" "smtp-password" "ARGUS_EGRESS_ROUTES" "egress-routes" "ARGUS_LICENCE_SIGNING_KEY" "licence-signing-key" "ARGUS_STRIPE_SECRET_KEY" "stripe-secret-key" "ARGUS_STRIPE_WEBHOOK_SECRET" "stripe-webhook-secret" "ARGUS_COMPANIES_HOUSE_API_KEY" "companies-house-api-key" "ARGUS_ANTHROPIC_API_KEY" "anthropic-api-key" "ARGUS_WEB_SEARCH_API_KEY" "web-search-api-key" "ARGUS_SERPER_API_KEY" "serper-api-key" "ARGUS_SERPAPI_API_KEY" "serpapi-api-key" "ARGUS_WHOXY_API_KEY" "whoxy-api-key" "ARGUS_OPENCORPORATES_API_KEY" "opencorporates-api-key" "ARGUS_COURTLISTENER_API_KEY" "courtlistener-api-key" "ARGUS_TINEYE_API_KEY" "tineye-api-key" "ARGUS_S3_ACCESS_KEY_ID" "s3-access-key-id" "ARGUS_S3_SECRET_ACCESS_KEY" "s3-secret-access-key" "ARGUS_KMS_AWS_ACCESS_KEY_ID" "kms-aws-access-key-id" "ARGUS_KMS_AWS_SECRET_ACCESS_KEY" "kms-aws-secret-access-key" "ARGUS_KMS_AZURE_CLIENT_SECRET" "kms-azure-client-secret" "ARGUS_KMS_VAULT_TOKEN" "kms-vault-token" }}
- name: {{ $env }}
  valueFrom:
    secretKeyRef: {name: {{ include "argus.secretName" $ }}, key: {{ $key }}, optional: true}
{{- end }}
{{- end }}
