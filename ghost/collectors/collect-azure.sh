#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# GHOST read-only collector for an Azure subscription (docs/ghost/AUDIT-CONFIGURATION.md).
# Needs az (logged in with the Reader + Security Reader roles) and jq.
#   sh collect-azure.sh > azure-export.json
set -u
a() { az "$@" -o json 2>/dev/null; }
sub=$(a account show | jq -r .id)
owners=$(a role assignment list --role Owner --all | jq '[.[].principalName]')
storage=$(a storage account list)
pubblob=$(printf '%s' "$storage" | jq '[.[]|select(.allowBlobPublicAccess==true)|.name]')
weak=$(printf '%s' "$storage" | jq '[.[]|select(.enableHttpsTrafficOnly!=true or (.minimumTlsVersion//"TLS1_0")!="TLS1_2")|.name]')
nsg=$(a network nsg list | jq '[.[] as $n | $n.securityRules[] | select(.access=="Allow" and .direction=="Inbound") |
  {name:($n.name+"/"+.name), source:.sourceAddressPrefix, port:.destinationPortRange, protocol:.protocol}
  | . + (if .port=="*" then {from_port:0,to_port:65535} elif (.port|test("-")) then {from_port:(.port|split("-")[0]|tonumber),to_port:(.port|split("-")[1]|tonumber)} else {from_port:(.port|tonumber),to_port:(.port|tonumber)} end)
  | .source |= (if .=="*" or .=="Internet" or .=="Any" then "0.0.0.0/0" else . end)]')
def=$(a security pricing list | jq '[(.value // .)[]|select(.name=="VirtualMachines")|.pricingTier=="Standard"]|any')
diag=$(a monitor diagnostic-settings subscription list | jq '((.value // .)|length)>0')
kv=$(a keyvault list | jq '[.[]|select(.properties.enablePurgeProtection!=true)|.name]')
jq -n --arg host "$sub" --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson owners "${owners:-null}" \
  --argjson pub "${pubblob:-null}" --argjson weak "${weak:-null}" --argjson nsg "${nsg:-null}" \
  --argjson def "${def:-null}" --argjson diag "${diag:-null}" --argjson kv "${kv:-null}" '
{format:"ghost.confcollect.v1", platform:"azure", host:$host, collected_at:$at, collector:"collect-azure.sh/1",
 data:{identity:{subscription_owners:$owners}, storage:{public_blob_allowed:$pub, weak_transport:$weak},
  network:{nsg_rules:$nsg}, defender:{servers_enabled:$def}, logging:{activity_log_exported:$diag},
  keyvault:{without_purge_protection:$kv}}} | del(..|nulls)'
# identity.admins_without_mfa needs Microsoft Graph (Entra ID reports): export it
# from the Entra admin centre and add it by hand, or leave it unknown.
