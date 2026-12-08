#!/usr/bin/env bash
# Shinhan AWS - Privileged Identity Management (PIM) evidence collector.
# READ-ONLY: uses only get/list/describe calls. Run with a read-only role
# (e.g. AWS managed policies SecurityAudit + ViewOnlyAccess) on the Shinhan account.
#
# Usage:  REGIONS="ap-south-1" ./collect.sh            # default region ap-south-1
# Output: ./pim-evidence-<account>-<date>/  (zip it and share for analysis)
# Note: the IAM credential report lists IAM user names and access-key ages; review before sharing.

set -u
REGIONS="${REGIONS:-ap-south-1}"
ACCT=$(aws sts get-caller-identity --query Account --output text) || { echo "AWS credentials not working"; exit 1; }
OUT="pim-evidence-${ACCT}-$(date +%Y%m%d)"
mkdir -p "$OUT"
run() { local f="$1"; shift; echo "-> $f"; aws "$@" --output json > "$OUT/$f.json" 2> "$OUT/$f.err" || true; [ -s "$OUT/$f.err" ] || rm -f "$OUT/$f.err"; }

# ---------- 1. CONTROLLED: who holds privileged access, and how it is granted ----------
run sts-identity                 sts get-caller-identity
run iam-account-summary          iam get-account-summary            # root MFA / root keys
run iam-password-policy          iam get-account-password-policy
aws iam generate-credential-report >/dev/null 2>&1; sleep 5
aws iam get-credential-report --query Content --output text 2>/dev/null | base64 -d > "$OUT/iam-credential-report.csv"
run iam-users                    iam list-users
run iam-roles                    iam list-roles
run iam-admin-policy-entities    iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
run iam-poweruser-entities       iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/PowerUserAccess
run iam-iamfull-entities         iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/IAMFullAccess
run iam-account-auth-details     iam get-account-authorization-details --filter User Role Group
run org-account                  organizations describe-organization
run org-scps                     organizations list-policies --filter SERVICE_CONTROL_POLICY
# IAM Identity Center (SSO) = AWS-native PIM: permission sets, session duration
for R in $REGIONS; do
  run "sso-instances-$R"         sso-admin list-instances --region "$R"
  INST=$(aws sso-admin list-instances --region "$R" --query 'Instances[0].InstanceArn' --output text 2>/dev/null)
  if [ -n "$INST" ] && [ "$INST" != "None" ]; then
    for PS in $(aws sso-admin list-permission-sets --instance-arn "$INST" --region "$R" --query 'PermissionSets[]' --output text); do
      id=${PS##*/}
      run "sso-ps-$id"           sso-admin describe-permission-set --instance-arn "$INST" --permission-set-arn "$PS" --region "$R"
      run "sso-ps-$id-managed"   sso-admin list-managed-policies-in-permission-set --instance-arn "$INST" --permission-set-arn "$PS" --region "$R"
      run "sso-ps-$id-assign"    sso-admin list-account-assignments --instance-arn "$INST" --permission-set-arn "$PS" --account-id "$ACCT" --region "$R"
    done
  fi
done

# ---------- 2. LOGGED: privileged actions and sessions are recorded ----------
run cloudtrail-trails            cloudtrail describe-trails --include-shadow-trails
for T in $(aws cloudtrail describe-trails --query 'trailList[].TrailARN' --output text 2>/dev/null); do
  n=$(echo "$T" | sed 's#.*/##')
  run "cloudtrail-status-$n"     cloudtrail get-trail-status --name "$T"
  run "cloudtrail-selectors-$n"  cloudtrail get-event-selectors --trail-name "$T"
done
for R in $REGIONS; do
  run "ssm-session-prefs-$R"     ssm get-document --name SSM-SessionManagerRunShell --region "$R"
  run "ssm-managed-instances-$R" ssm describe-instance-information --region "$R"
  run "ec2-instances-$R"         ec2 describe-instances --region "$R" --query 'Reservations[].Instances[].{id:InstanceId,key:KeyName,state:State.Name,profile:IamInstanceProfile.Arn,sgs:SecurityGroups,tags:Tags}'
  run "ec2-sg-admin-ports-$R"    ec2 describe-security-groups --region "$R" --filters Name=ip-permission.cidr,Values=0.0.0.0/0
  run "rds-instances-$R"         rds describe-db-instances --region "$R" --query 'DBInstances[].{id:DBInstanceIdentifier,iamAuth:IAMDatabaseAuthenticationEnabled,logs:EnabledCloudwatchLogsExports,public:PubliclyAccessible}'
  run "eks-clusters-$R"          eks list-clusters --region "$R"
  run "secretsmanager-$R"        secretsmanager list-secrets --region "$R" --query 'SecretList[].{n:Name,rot:RotationEnabled,last:LastRotatedDate}'
done

# ---------- 3. MONITORED: alerts on privileged activity ----------
for R in $REGIONS; do
  run "guardduty-$R"             guardduty list-detectors --region "$R"
  run "securityhub-$R"           securityhub describe-hub --region "$R"
  run "securityhub-stds-$R"      securityhub get-enabled-standards --region "$R"
  run "config-recorders-$R"      configservice describe-configuration-recorder-status --region "$R"
  run "cw-metric-filters-$R"     logs describe-metric-filters --region "$R"
  run "cw-alarms-$R"             cloudwatch describe-alarms --region "$R" --query 'MetricAlarms[].{n:AlarmName,metric:MetricName,actions:AlarmActions}'
  run "eventbridge-rules-$R"     events list-rules --region "$R"
done

# ---------- 4. GOVERNED: reviews and least privilege ----------
for R in $REGIONS; do
  run "access-analyzers-$R"      accessanalyzer list-analyzers --region "$R"
done

echo; echo "Done. Evidence in ./$OUT  (zip it and share for analysis)"
