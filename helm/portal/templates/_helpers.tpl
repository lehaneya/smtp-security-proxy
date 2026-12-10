{{- define "portal.name" -}}portal{{- end -}}

{{- define "portal.fullname" -}}
{{- if contains "portal" .Release.Name -}}{{ .Release.Name | trunc 63 | trimSuffix "-" }}{{- else -}}{{ printf "%s-portal" .Release.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- end -}}

{{- define "portal.labels" -}}
app.kubernetes.io/name: {{ include "portal.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "portal.selector" -}}
app.kubernetes.io/name: {{ include "portal.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* scheme://host of a URL, or "" */}}
{{- define "portal.origin" -}}
{{- if . -}}{{- $u := urlParse . -}}{{ printf "%s://%s" $u.scheme $u.host }}{{- end -}}
{{- end -}}

{{- define "portal.csp" -}}
{{- if .Values.cspConnectSrc -}}
{{ .Values.cspConnectSrc }}
{{- else -}}
{{- $o := list (include "portal.origin" .Values.config.oidc.authority) (include "portal.origin" .Values.config.oidc.logoutUrl) (include "portal.origin" .Values.config.apiBaseUrl) | compact | uniq -}}
{{ join " " $o }}
{{- end -}}
{{- end -}}
