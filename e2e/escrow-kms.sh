#!/usr/bin/env bash
# escrow-kms.sh: escrow on AWS KMS end to end, using the Floci emulator (floci/floci), PostgreSQL, the real
# `snapd-cli serve` daemon and the `snapd-cli escrow` CLI. Proves the escrow layer runs on its own CMK, separate from
# the runtime CMK, that bundle manifests are signed by a KMS Ed25519 key, and that misconfiguration stops the daemon. Needs docker, go, jq, openssl and curl.
# Run on a remote VM (modalbox), never on a laptop:  bash e2e/escrow-kms.sh [evidence-dir]
set -uo pipefail
cd "$(dirname "$0")/.."
EV=${1:-/tmp/escrow-kms-evidence}; rm -rf $EV; mkdir -p $EV
pass=0; fail=0
check() { if [ "$2" = "0" ]; then echo "PASS $1" | tee -a $EV/checks.txt; pass=$((pass+1)); else echo "FAIL $1 ${3:-}" | tee -a $EV/checks.txt; fail=$((fail+1)); fi; }
docker rm -f kms-e2e-floci kms-e2e-pg >/dev/null 2>&1
docker run -d --name kms-e2e-floci -p 4566:4566 floci/floci:2.7.0 >/dev/null
docker run -d --name kms-e2e-pg -p 55432:5432 -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=snapd postgres:17-alpine >/dev/null
for i in $(seq 1 60); do docker logs kms-e2e-floci 2>&1 | grep -q "Listening on" && break; sleep 1; done
until docker exec kms-e2e-pg pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2
kms() { curl -fsS http://localhost:4566/ -H "X-Amz-Target: TrentService.$1" -H 'Content-Type: application/x-amz-json-1.1' \
  -H 'Authorization: AWS4-HMAC-SHA256 Credential=test/20261222/us-east-1/kms/aws4_request, SignedHeaders=host, Signature=x' -d "$2"; }
RUNTIME=$(kms CreateKey '{"Description":"snapd runtime"}' | jq -r .KeyMetadata.KeyId)
ESCROW=$(kms CreateKey '{"Description":"snapd escrow"}' | jq -r .KeyMetadata.KeyId)
kms CreateAlias "{\"AliasName\":\"alias/snapd-escrow\",\"TargetKeyId\":\"$ESCROW\"}" >/dev/null
SIGNING=$(kms CreateKey '{"Description":"snapd bundle signing","KeySpec":"ECC_NIST_EDWARDS25519","KeyUsage":"SIGN_VERIFY"}' | jq -r .KeyMetadata.KeyId)
KMS_PUB=$(kms GetPublicKey "{\"KeyId\":\"$SIGNING\"}" | jq -r .PublicKey | base64 -d | tail -c 32 | base64)
echo "runtime=$RUNTIME escrow=$ESCROW signing=$SIGNING" > $EV/keys.txt
go build -o /tmp/snapd-cli ./cmd/snapd-cli || exit 1
export SNAP_DATABASE_URL="postgres://postgres:pw@localhost:55432/snapd?sslmode=disable" SNAP_KMS_PROVIDER=aws-kms SNAP_KMS_KEY_ID=$RUNTIME \
  SNAP_AWS_KMS_ENDPOINT=http://localhost:4566 AWS_REGION=us-east-1 AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test \
  SNAP_ADMIN_TOKEN=adm-e2e SNAP_HTTP_ADDR=127.0.0.1:18080 SNAP_PRESETS_DIR=presets/banks \
  SNAP_BUNDLE_SIGNING_KMS_KEY_ID=$SIGNING

SNAP_ESCROW_KMS_KEY_ID=$RUNTIME timeout 20 /tmp/snapd-cli serve > $EV/same-key.log 2>&1; grep -q "different KMS key" $EV/same-key.log; check "daemon refuses an escrow key equal to the runtime key" $?
SNAP_ESCROW_KMS_KEY_ID=alias/snapd-escrow SNAP_BUNDLE_SIGNING_KMS_KEY_ID=$RUNTIME timeout 20 /tmp/snapd-cli serve > $EV/same-signing-key.log 2>&1; grep -q "different KMS keys" $EV/same-signing-key.log; check "daemon refuses a signing key equal to the runtime key" $?
SNAP_ESCROW_KMS_KEY_ID=alias/snapd-escrow SNAP_BUNDLE_SIGNING_KMS_KEY_ID=$ESCROW timeout 30 /tmp/snapd-cli serve > $EV/wrong-signing-key.log 2>&1; grep -q "escrow: probe" $EV/wrong-signing-key.log; check "daemon refuses a signing key that cannot sign Ed25519" $?
SNAP_ESCROW_KMS_KEY_ID=alias/does-not-exist timeout 30 /tmp/snapd-cli serve > $EV/missing-key.log 2>&1; grep -q "escrow: probe" $EV/missing-key.log; check "daemon refuses to start when the escrow KMS key cannot wrap" $?

SNAP_ESCROW_KMS_KEY_ID=alias/snapd-escrow /tmp/snapd-cli serve > $EV/serve.log 2>&1 &
SERVE=$!
for i in $(seq 1 60); do curl -fs http://127.0.0.1:18080/healthz >/dev/null && break; sleep 1; done
export SNAP_BASE_URL=http://127.0.0.1:18080
A=(-H "Authorization: Bearer adm-e2e" -H "Content-Type: application/json")
cd $EV
/tmp/snapd-cli escrow keygen --out recovery.key > recipient.txt; check "Recovery Key created offline" $?
/tmp/snapd-cli escrow set-recipient --recipient "$(cat recipient.txt)" > /dev/null; check "recipient registered" $?
curl -fsS "${A[@]}" -X POST $SNAP_BASE_URL/v1/credentials -d '{"name":"nobu-kms","bankSlug":"nobu"}' >/dev/null; check "credential created" $?
BANKPUB=$(openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null | openssl pkey -pubout | jq -Rs .)
curl -fsS "${A[@]}" -X PUT $SNAP_BASE_URL/v1/credentials/nobu-kms/env/production -d "{\"outboundBaseUrl\":\"https://api.nobu.test\",\"outboundClientKey\":\"ck\",\"outboundClientSecret\":\"9ef0539f-b84a-4dad-98ef-bb5686006fe9\",\"inboundCallbackSecret\":\"11111111-2222-3333-4444-555555555555\",\"bankPublicKeyPem\":$BANKPUB,\"generateOutboundRsa\":true,\"escrowOutboundRsa\":true}" > configure.json; check "production configured with an Escrow-mode RSA key" $?
/tmp/snapd-cli escrow status > status.json
[ "$(jq -r .bundleSigningKey status.json)" = "$KMS_PUB" ]; check "bundle signing key is the KMS Ed25519 public key" $?
[ "$(jq '.coverage[0].sealed' status.json)" = "3" ]; check "3/3 secrets sealed through KMS" $? "$(jq -c .coverage status.json)"
KEKS=$(docker exec kms-e2e-pg psql -U postgres -d snapd -At -c "SELECT DISTINCT convert_from(wrapped_ciphertext,'UTF8')::json->>'kekId' FROM escrow_items")
echo "$KEKS" > escrow-kek-ids.txt
[ "$KEKS" = "alias/snapd-escrow" ]; check "every escrow item is wrapped by the escrow CMK, not the runtime CMK" $? "$KEKS"
RTK=$(docker exec kms-e2e-pg psql -U postgres -d snapd -At -c "SELECT DISTINCT convert_from(encrypted_envelope,'UTF8')::json->>'kekId' FROM key_versions WHERE encrypted_envelope IS NOT NULL AND length(encrypted_envelope)>0")
[ "$RTK" = "$RUNTIME" ]; check "runtime keys stay on the runtime CMK" $? "$RTK"
/tmp/snapd-cli escrow export --credential nobu-kms --env production --bundle-id EXP-KMS-1 --out bundle.snapd.tar > export.txt; check "bundle exported" $?
/tmp/snapd-cli escrow open --bundle bundle.snapd.tar --identity recovery.key --signing-key "$(jq -r .bundleSigningKey status.json)" --out opened > open.txt; check "bundle opened offline" $?
[ "$(cat opened/bank/client_secret.txt)" = "9ef0539f-b84a-4dad-98ef-bb5686006fe9" ]; check "client secret recovered byte for byte" $?
A1=$(openssl pkey -in opened/ours/private_key.pk8.pem -pubout -outform DER | sha256sum | cut -d' ' -f1)
A2=$(curl -fsS "${A[@]}" $SNAP_BASE_URL/v1/credentials/nobu-kms/env/production/public-key | jq -r .publicKeyPem | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
[ -n "$A1" ] && [ "$A1" = "$A2" ]; check "escrowed private key matches the published public key" $? "$A1 vs $A2"
SIGNED=$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer adm-e2e' $SNAP_BASE_URL/v1/credentials/nobu-kms)
[ "$SIGNED" = "200" ]; check "daemon still serves with both CMKs" $?
grep -q "9ef0539f" $EV/serve.log; [ $? -ne 0 ]; check "secret never in the daemon log" $?
cnt=$(docker logs kms-e2e-floci 2>&1 | grep -c "kms action: Decrypt"); [ "$cnt" -gt 0 ]; check "export unwrapped escrow DEKs through Floci KMS Decrypt" $? "$cnt Decrypt calls"
scnt=$(docker logs kms-e2e-floci 2>&1 | grep -c "kms action: Sign"); [ "$scnt" -gt 0 ]; check "manifest signed inside KMS" $? "$scnt Sign calls"
rm -rf opened recovery.key
kill $SERVE; docker logs kms-e2e-floci > $EV/floci.log 2>&1; docker rm -f kms-e2e-floci kms-e2e-pg >/dev/null
echo "RESULT: $([ $fail = 0 ] && echo PASS || echo FAIL) ($pass passed, $fail failed)" | tee -a $EV/checks.txt
