{{/*
Expand the name of the chart.
*/}}
{{- define "smtp-proxy.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Fully qualified app name.
*/}}
{{- define "smtp-proxy.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Chart name and version as used by the chart label.
*/}}
{{- define "smtp-proxy.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels
*/}}
{{- define "smtp-proxy.labels" -}}
helm.sh/chart: {{ include "smtp-proxy.chart" . }}
{{ include "smtp-proxy.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
smtp-proxy/customer: {{ .Values.customerId | quote }}
{{- end -}}

{{/*
Selector labels
*/}}
{{- define "smtp-proxy.selectorLabels" -}}
app.kubernetes.io/name: {{ include "smtp-proxy.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Name of the policy ConfigMap.
*/}}
{{- define "smtp-proxy.policyConfigMapName" -}}
{{- if .Values.smtp.policy.configMapName -}}
{{- .Values.smtp.policy.configMapName -}}
{{- else -}}
{{- printf "%s-policy" (include "smtp-proxy.fullname" .) -}}
{{- end -}}
{{- end -}}
