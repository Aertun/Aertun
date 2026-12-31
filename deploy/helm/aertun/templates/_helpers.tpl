{{/* SPDX-FileCopyrightText: 2026 Rashik Adhikari */}}
{{/* SPDX-License-Identifier: AGPL-3.0-only */}}
{{- define "aertun.labels" -}}
app.kubernetes.io/name: aertun
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end }}
{{- define "aertun.selector" -}}
app.kubernetes.io/name: aertun
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
