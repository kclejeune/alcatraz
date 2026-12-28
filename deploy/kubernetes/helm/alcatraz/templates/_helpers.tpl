{{- define "alcatraz.wardenImage" -}}
{{- $repo := .Values.warden.image.repository -}}
{{- if .Values.warden.image.digest -}}
{{- printf "%s@%s" $repo .Values.warden.image.digest -}}
{{- else -}}
{{- $tag := .Values.warden.image.tag | default .Chart.AppVersion -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}
{{- end -}}

{{- define "alcatraz.cellImage" -}}
{{- if .Values.warden.cellImage -}}
{{- .Values.warden.cellImage -}}
{{- else -}}
{{- include "alcatraz.wardenImage" . -}}
{{- end -}}
{{- end -}}

{{- define "alcatraz.validateWarden" -}}
{{- if .Values.warden.enabled -}}
{{- if eq (len .Values.warden.namespaces) 0 -}}
{{- fail "warden.namespaces must contain at least one namespace when warden.enabled is true" -}}
{{- end -}}
{{- $seen := dict -}}
{{- range .Values.warden.namespaces -}}
{{- if not . -}}
{{- fail "warden.namespaces entries must be non-empty" -}}
{{- end -}}
{{- if hasKey $seen . -}}
{{- fail (printf "warden.namespaces contains duplicate entry %q" .) -}}
{{- end -}}
{{- $_ := set $seen . true -}}
{{- if eq . $.Values.warden.namespace -}}
{{- fail (printf "warden.namespace (%q) must not overlap warden.namespaces" .) -}}
{{- end -}}
{{- end -}}
{{- $cellImg := include "alcatraz.cellImage" . -}}
{{- if and .Values.warden.requireImageDigest (not (contains "@sha256:" $cellImg)) -}}
{{- fail (printf "warden.requireImageDigest is true, but resolved cell image %q is not pinned by @sha256: digest" $cellImg) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "alcatraz.labels" -}}
app.kubernetes.io/part-of: alcatraz
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}
