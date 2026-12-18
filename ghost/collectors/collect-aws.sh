#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# GHOST read-only collector for an AWS account (docs/ghost/AUDIT-CONFIGURATION.md).
# Needs the aws CLI and jq, with a read-only role (SecurityAudit managed policy).
#   sh collect-aws.sh > aws-export.json
set -u
a() { aws "$@" --output json 2>/dev/null; }
acct=$(a sts get-caller-identity | jq -r .Account)
sum=$(a iam get-account-summary | jq .SummaryMap)
a iam generate-credential-report >/dev/null; sleep 5
report=$(a iam get-credential-report | jq -r .Content | base64 -d 2>/dev/null)
nomfa=$(printf '%s\n' "$report" | awk -F, 'NR>1 && $1!="<root_account>" && $4=="true" && $8=="false"{print $1}' | jq -R . | jq -s .)
cutoff=$(date -u -d '-90 days' +%Y-%m-%dT%H:%M:%S 2>/dev/null || date -u -v-90d +%Y-%m-%dT%H:%M:%S)
oldkeys=$(printf '%s\n' "$report" | awk -F, -v c="$cutoff" 'NR>1 && (($9=="true" && $10<c) || ($14=="true" && $15<c)){print $1}' | jq -R . | jq -s .)
pwlen=$(a iam get-account-password-policy | jq '.PasswordPolicy.MinimumPasswordLength // 0')
trail=$(a cloudtrail describe-trails | jq '[.trailList[]|select(.IsMultiRegionTrail)]|length>0')
pab=$(a s3control get-public-access-block --account-id "$acct" | jq '.PublicAccessBlockConfiguration|[.[]]|all')
pub='[]'
for b in $(a s3api list-buckets | jq -r '.Buckets[].Name'); do
  st=$(a s3api get-bucket-policy-status --bucket "$b" | jq -r '.PolicyStatus.IsPublic // false')
  [ "$st" = true ] && pub=$(printf '%s' "$pub" | jq --arg b "$b" '.+[$b]')
done
sg=$(a ec2 describe-security-groups | jq '[.SecurityGroups[] as $g | $g.IpPermissions[] as $p | $p.IpRanges[] |
  {name:$g.GroupId, source:.CidrIp, from_port:($p.FromPort//0), to_port:($p.ToPort//65535), protocol:$p.IpProtocol}]')
ebs=$(a ec2 get-ebs-encryption-by-default | jq .EbsEncryptionByDefault)
gd=$(a guardduty list-detectors | jq '.DetectorIds|length>0')
jq -n --arg host "$acct" --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson sum "${sum:-null}" \
  --argjson nomfa "$nomfa" --argjson old "$oldkeys" --argjson pwlen "${pwlen:-0}" --argjson trail "${trail:-null}" \
  --argjson pab "${pab:-null}" --argjson pub "$pub" --argjson sg "${sg:-null}" --argjson ebs "${ebs:-null}" --argjson gd "${gd:-null}" '
{format:"ghost.confcollect.v1", platform:"aws", host:$host, collected_at:$at, collector:"collect-aws.sh/1",
 data:{iam:{root_mfa:($sum.AccountMFAEnabled==1), root_access_keys:$sum.AccountAccessKeysPresent,
   console_users_without_mfa:$nomfa, access_keys_older_than_90d:$old, password_min_length:$pwlen},
  logging:{cloudtrail_multiregion_logging:$trail}, s3:{account_public_access_block:$pab, public_buckets:$pub},
  network:{security_group_rules:$sg}, ec2:{ebs_encryption_by_default:$ebs}, monitoring:{guardduty_enabled:$gd}}}
 | del(..|nulls)'
