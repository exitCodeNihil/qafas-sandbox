{{- define "qafas.fullname" -}}
{{- if contains "qafas" .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-qafas" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "qafas.nameWith" -}}
{{- printf "%s-%s" (include "qafas.fullname" .root) .suffix | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "qafas.selectorLabels" -}}
app.kubernetes.io/name: qafas
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "qafas.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version | replace "+" "_" }}
{{ include "qafas.selectorLabels" . }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
{{- end -}}

{{- define "qafas.imageTag" -}}
{{- .Values.image.tag | default .Chart.AppVersion | toString -}}
{{- end -}}

{{- define "qafas.image" -}}
{{- printf "%s/%s:%s" .root.Values.image.registry .repository (include "qafas.imageTag" .root) -}}
{{- end -}}

{{- define "qafas.cpService" -}}
{{- include "qafas.nameWith" (dict "root" . "suffix" "controlplane") -}}
{{- end -}}

{{- define "qafas.cpData" -}}
{{- include "qafas.nameWith" (dict "root" . "suffix" "controlplane-data") -}}
{{- end -}}

{{- define "qafas.workerName" -}}
{{- include "qafas.nameWith" (dict "root" . "suffix" "worker") -}}
{{- end -}}

{{- define "qafas.existingSecret" -}}
{{- .Values.tokens.existingSecret | default "" | toString -}}
{{- end -}}

{{- define "qafas.tokensSecret" -}}
{{- include "qafas.existingSecret" . | default (include "qafas.nameWith" (dict "root" . "suffix" "tokens")) -}}
{{- end -}}

{{- define "qafas.joinSecret" -}}
{{- include "qafas.nameWith" (dict "root" . "suffix" "join") -}}
{{- end -}}

{{- define "qafas.egressConfigMap" -}}
{{- include "qafas.nameWith" (dict "root" . "suffix" "egress") -}}
{{- end -}}

{{- define "qafas.sandboxNamespace" -}}
{{- $ns := .Values.sandbox.namespace | default (printf "%s-sandboxes" .Release.Namespace) | toString -}}
{{- if eq $ns .Release.Namespace -}}
{{- fail "the sandbox namespace must be a dedicated namespace, not the release namespace" -}}
{{- end -}}
{{- $ns -}}
{{- end -}}

{{- define "qafas.templateImage" -}}
{{- .Values.worker.templateImage | default (printf "%s/sbx-base:%s" .Values.image.registry (include "qafas.imageTag" .)) -}}
{{- end -}}

{{- define "qafas.egressPolicy" -}}
{{- if kindIs "map" .Values.egress.policy -}}
{{- toJson .Values.egress.policy -}}
{{- else -}}
{{- .Values.egress.policy | default (.Files.Get "files/egress.json") -}}
{{- end -}}
{{- end -}}

{{- define "qafas.controlPlaneURL" -}}
{{- if .Values.worker.controlPlaneUrl -}}
{{- .Values.worker.controlPlaneUrl | toString | trimSuffix "/" -}}
{{- else if .Values.controlplane.enabled -}}
{{- printf "http://%s.%s.svc:7800" (include "qafas.cpService" .) .Release.Namespace -}}
{{- else -}}
{{- fail "worker.controlPlaneUrl must be set when controlplane.enabled is false" -}}
{{- end -}}
{{- end -}}

{{- define "qafas.validate" -}}
{{- if and (not .Values.controlplane.enabled) (not .Values.worker.enabled) -}}
{{- fail "enable at least one component: controlplane.enabled or worker.enabled" -}}
{{- end -}}
{{- if and .Values.worker.enabled (not .Values.controlplane.enabled) -}}
{{- $host := .Values.tokens.host | default "" | toString -}}
{{- $secret := .Values.tokens.secret | default "" | toString -}}
{{- if not (or .Values.worker.joinToken (include "qafas.existingSecret" .) (and $host $secret)) -}}
{{- fail "a worker without the control plane needs worker.joinToken, tokens.existingSecret, or both tokens.host and tokens.secret" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "qafas.tokenB64" -}}
{{- if .value -}}
{{- .value | b64enc -}}
{{- else if index .prev .key -}}
{{- index .prev .key -}}
{{- else -}}
{{- randAlphaNum 48 | b64enc -}}
{{- end -}}
{{- end -}}

{{- define "qafas.buildNamespace" -}}
{{- .Values.build.namespace | default (printf "%s-builds" .Release.Namespace) -}}
{{- end -}}

{{- define "qafas.buildPolicyName" -}}
{{- printf "qafas-build-%s" (include "qafas.buildNamespace" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
