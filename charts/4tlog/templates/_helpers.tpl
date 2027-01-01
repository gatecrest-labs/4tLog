{{/* App name. Used for every object, the same names the Terraform in terraform-scripts uses. */}}
{{- define "app.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Service names must start with a letter; app names such as 4thealth do not. */}}
{{- define "app.serviceName" -}}
{{- $name := include "app.name" . -}}
{{- if regexMatch "^[a-z]" $name -}}{{ $name }}{{- else -}}app-{{ $name }}{{- end -}}
{{- end -}}

{{- define "app.selectorLabels" -}}
app.kubernetes.io/name: {{ include "app.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "app.labels" -}}
{{ include "app.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "app.image" -}}
{{- $repo := required "image.repository is required: the image scripts/build-push.sh pushed, without its tag" .Values.image.repository -}}
{{- if .Values.image.digest -}}
{{ $repo }}@{{ .Values.image.digest }}
{{- else -}}
{{ $repo }}:{{ required "image.tag (or image.digest) is required" .Values.image.tag }}
{{- end -}}
{{- end -}}

{{- define "app.secretName" -}}
{{- default (printf "%s-secrets" (include "app.name" .)) .Values.secret.name -}}
{{- end -}}

{{- define "app.fileSecretName" -}}
{{- default (printf "%s-files" (include "app.name" .)) .Values.secretFilesSecretName -}}
{{- end -}}

{{/* Environment variables with null or removed entries dropped. */}}
{{- define "app.env" -}}
{{- $env := dict -}}
{{- range $k, $v := .Values.env -}}
{{- if not (kindIs "invalid" $v) -}}{{- $_ := set $env $k (toString $v) -}}{{- end -}}
{{- end -}}
{{- range .Values.requiredEnv -}}
{{- if not (get $env .) -}}{{- fail (printf "env.%s must be set (see values.yaml)" .) -}}{{- end -}}
{{- end -}}
{{- toJson $env -}}
{{- end -}}

{{/* Content of a file entry: its content if set, otherwise the file shipped with the chart. */}}
{{- define "app.fileContent" -}}
{{- $root := index . 0 -}}{{- $f := index . 1 -}}
{{- if $f.content -}}{{ $f.content }}{{- else if $f.chartFile -}}{{ $root.Files.Get $f.chartFile }}{{- end -}}
{{- end -}}

{{/* Files the app writes, seeded once onto the data disk. Every entry is kept, even empty ones. */}}
{{- define "app.fileMounts" -}}
{{- $out := list -}}
{{- range $k, $f := .Values.fileMounts -}}
{{- if $f -}}{{- $out = append $out (dict "path" $f.path "key" (base $f.path) "content" (include "app.fileContent" (list $ $f))) -}}{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{/* Read-only settings files. An entry with no content and no chartFile is left out. */}}
{{- define "app.configFiles" -}}
{{- $out := list -}}
{{- range $k, $f := .Values.configFiles -}}
{{- if and $f (or $f.chartFile $f.content) -}}{{- $out = append $out (dict "path" $f.path "key" (base $f.path) "content" (include "app.fileContent" (list $ $f))) -}}{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- define "app.secretFiles" -}}
{{- $out := list -}}
{{- range $k, $f := .Values.secretFiles -}}
{{- if and $f $f.enabled -}}{{- $out = append $out (dict "path" $f.path "key" $f.key) -}}{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- define "app.checkUnique" -}}
{{- $seen := dict -}}
{{- range . -}}
{{- if hasKey $seen .key -}}{{- fail (printf "two files share the name %s; each needs a different file name" .key) -}}{{- end -}}
{{- $_ := set $seen .key true -}}
{{- end -}}
{{- end -}}

{{/* Start command, wrapped by link.sh when files or folders are linked onto the data disk. */}}
{{- define "app.command" -}}
{{- $root := index . 0 -}}{{- $cmd := index . 1 -}}
{{- $links := list -}}
{{- range $root.Values.linkedFiles }}{{ $links = append $links (printf "file:%s" .) }}{{ end -}}
{{- range $root.Values.linkedDirs }}{{ $links = append $links (printf "dir:%s" .) }}{{ end -}}
{{- if $links -}}
{{- if not $cmd -}}{{- fail "linkedFiles and linkedDirs need command, because the start command is wrapped" -}}{{- end -}}
{{- toJson (concat (list "sh" "-c" ($root.Files.Get "files/link.sh") "link" $root.Values.persistence.mountPath) $links (list "--") $cmd) -}}
{{- else -}}
{{- toJson $cmd -}}
{{- end -}}
{{- end -}}
