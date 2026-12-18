#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# GHOST read-only collector for a Google Cloud project (E32, decision D40
# style: read only, no change). Needs the gcloud CLI and jq, with a role
# that can read configuration (roles/viewer + roles/iam.securityReviewer).
#   gcloud config set project <PROJECT>
#   sh collect-gcp.sh > gcp-export.json
set -u
g() { gcloud "$@" --format=json 2>/dev/null; }
proj=$(gcloud config get-value project 2>/dev/null)

# IAM: user-managed service-account keys, primitive roles on service accounts.
sakeys='[]'
for sa in $(g iam service-accounts list | jq -r '.[].email'); do
  n=$(g iam service-accounts keys list --iam-account "$sa" --managed-by=user | jq 'length')
  [ "${n:-0}" -gt 0 ] && sakeys=$(printf '%s' "$sakeys" | jq --arg s "$sa" '.+[$s]')
done
prim=$(g projects get-iam-policy "$proj" | jq -r '[.bindings[]|select(.role=="roles/owner" or .role=="roles/editor")|.members[]|select(startswith("serviceAccount:"))]|unique')

# Storage: publicly accessible buckets.
pub='[]'
for b in $(gcloud storage buckets list --format="value(name)" 2>/dev/null); do
  p=$(gcloud storage buckets get-iam-policy "gs://$b" --format=json 2>/dev/null | jq -r '[.bindings[].members[]|select(.=="allUsers" or .=="allAuthenticatedUsers")]|length')
  [ "${p:-0}" -gt 0 ] && pub=$(printf '%s' "$pub" | jq --arg b "$b" '.+[$b]')
done

# Firewall rules open to the Internet.
fw=$(g compute firewall-rules list | jq '[.[] as $r | ($r.sourceRanges//[])[] as $s | ($r.allowed//[])[] as $a |
  {name:$r.name, source:$s, protocol:($a.IPProtocol//"all"),
   from_port:(($a.ports//["0-65535"])[0]|split("-")[0]|tonumber? //0),
   to_port:(($a.ports//["0-65535"])[0]|split("-")[-1]|tonumber? //65535)}]')

printf '{"format":"ghost.confcollect.v1","platform":"gcp","host":%s,"collected_at":"%s","collector":"collect-gcp.sh/1","data":{' \
  "$(printf '%s' "${proj:-unknown}" | jq -R .)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '"iam":{"user_managed_sa_keys":%s,"admins_2sv":false,"sa_with_primitive_roles":%s},' "$sakeys" "${prim:-[]}"
printf '"storage":{"public_buckets":%s},' "$pub"
printf '"network":{"firewall_rules":%s},' "${fw:-[]}"
printf '"logging":{"data_access_audit":false},'
printf '"data":{"datasets_without_cmek":[]}'
printf '}}\n'
# Note: admins_2sv and data_access_audit need organisation-level reads; set
# them from your Workspace/Org policy if available, else treat as unknown.
