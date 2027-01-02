#!/bin/sh
# Use the client shipped with this RustFS image. Its configuration lives in tmpfs.
set -eu
umask 077
export HOME=/tmp
stage='connect'
trap 'if [ $? -ne 0 ]; then echo "RustFS initialization failed at $stage." >&2; fi' EXIT
jq -n --rawfile access /run/owner/access --rawfile secret /run/owner/secret '
  {schema_version:1,aliases:[{name:"owner",endpoint:"http://rustfs:9000",anonymous:false,
    region:"us-east-1",signature:"v4",bucket_lookup:"path",insecure:false,
    credentials:{access_key:($access|rtrimstr("\n")),secret_key:($secret|rtrimstr("\n"))}}]}' > /tmp/alias.json
rc alias import /tmp/alias.json --replace >/dev/null 2>&1
stage='private bucket'
rc bucket create owner/reign-private --ignore-existing >/dev/null
rc bucket anonymous get owner/reign-private --json | jq -e '.permission=="private"' >/dev/null
printf '%s\n' '{"block_public_acls":true,"ignore_public_acls":true,"block_public_policy":true,"restrict_public_buckets":true}' \
    | rc bucket public-access-block set owner/reign-private - >/dev/null
stage='application policy'
cat >/tmp/policy.json <<'POLICY'
{
  "Version":"2012-10-17",
  "Statement":[
    {"Effect":"Allow","Action":["s3:GetBucketLocation","s3:ListBucket","s3:ListBucketMultipartUploads"],"Resource":["arn:aws:s3:::reign-private"]},
    {"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject","s3:AbortMultipartUpload","s3:ListMultipartUploadParts"],"Resource":["arn:aws:s3:::reign-private/reign/*"]}
  ]
}
POLICY
user=$(cat /run/client/access)
if ! rc admin policy info owner reign-storage >/dev/null 2>&1; then
    rc admin policy create owner reign-storage /tmp/policy.json >/dev/null 2>&1
fi
stage='application identity'
if ! rc admin user info owner "$user" >/dev/null 2>&1; then
    rc admin user add owner "$user" "$(cat /run/client/secret)" >/dev/null 2>&1
fi
rc admin policy attach owner reign-storage --user "$user" >/dev/null 2>&1
stage='application readback'
jq --rawfile access /run/client/access --rawfile secret /run/client/secret '
  .aliases[0].name="application" |
  .aliases[0].credentials={access_key:($access|rtrimstr("\n")),secret_key:($secret|rtrimstr("\n"))}' \
    /tmp/alias.json > /tmp/application.json
rc alias import /tmp/application.json --replace >/dev/null 2>&1
id=$(head -c 16 /dev/urandom | od -An -v -tx1 | tr -d ' \n')
test "${#id}" -eq 32
probe="application/reign-private/reign/probes/$id"
printf '%s' "$id" | rc pipe "$probe" >/dev/null 2>&1
match=no
if rc object show "$probe" >/tmp/result 2>/dev/null && [ "$(cat /tmp/result)" = "$id" ]; then match=yes; fi
rc object remove "$probe" >/dev/null 2>&1
test "$match" = yes
echo 'Private bucket reign-private and dedicated application account are ready.'
