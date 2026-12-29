#!/bin/sh
# Downloads the public AWS service reference (no account needed) and boils it down to catalog/catalog.json.
set -eu
out=$(cd "$(dirname "$0")" && pwd)/catalog.json
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -sf https://servicereference.us-east-1.amazonaws.com/ -o "$tmp/index.json"
jq -r --arg d "$tmp" '.[]|"url=\"\(.url)\"\noutput=\"\($d)/s-\(.service).json\""' "$tmp/index.json" > "$tmp/curl.cfg"
curl -sf --parallel --parallel-max 20 --retry 3 -K "$tmp/curl.cfg"
# Action: [name, bits (1=data plane 2=write 4=permissions 8=list 16=data plane not stated), resource types, condition keys]
jq -cs --arg date "$(date +%F)" '
  {date:$date, services: (map({key:.Name, value:{
    actions: [.Actions[]? | (.Annotations.Properties // {}) as $p |
      [.Name,
       ((if $p.IsDataPlane then 1 else 0 end)+(if $p.IsWrite then 2 else 0 end)
        +(if $p.IsPermissionManagement then 4 else 0 end)+(if $p.IsList then 8 else 0 end)
        +(if $p.IsDataPlane == null then 16 else 0 end)),
       [.Resources[]?.Name], (.ActionConditionKeys // [])]],
    resources: ([.Resources[]? | {key:.Name, value:[(.ARNFormats // []), (.ConditionKeys // [])]}] | from_entries),
    keys: ([.ConditionKeys[]? | {key:.Name, value:(.Types[0] // "String")}] | from_entries)
  }}) | from_entries)}' "$tmp"/s-*.json > "$out"
echo "$(jq '.services|length' "$out") services, $(jq '[.services[].actions|length]|add' "$out") actions, $(wc -c < "$out") bytes"
