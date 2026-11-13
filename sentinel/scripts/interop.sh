#!/usr/bin/env bash
# Interoperability check between the Go backend (signing) and the Rust core
# (offline verification), with throwaway development keys generated at
# runtime in .sentinel-dev/ (git-ignored). Usage: sentinel/scripts/interop.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEV="$ROOT/.sentinel-dev/interop"
rm -rf "$DEV" && mkdir -p "$DEV/pack/maps"
cd "$ROOT/sentinel"
NOW=1800000000
cargo run -q -p sentinel-tools --bin sentinel-keytool -- dev-ceremony "$DEV" FR 41,-5.5,51.5,10 "$NOW"

cat > "$DEV/alert.xml" <<'XML'
<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2"><identifier>INTEROP-1</identifier><sender>interop@example.invalid</sender>
<sent>2027-01-15T08:00:00Z</sent><status>Actual</status><msgType>Alert</msgType><scope>Public</scope>
<info><language>fr-FR</language><category>Met</category><event>Crue</event><urgency>Immediate</urgency><severity>Severe</severity>
<certainty>Observed</certainty><expires>2027-01-15T20:00:00Z</expires><headline>Crue de la Seine</headline>
<instruction>Rejoignez les étages.</instruction>
<area><areaDesc>Paris</areaDesc><polygon>48.80,2.25 48.80,2.42 48.90,2.42 48.90,2.25 48.80,2.25</polygon>
<circle>48.8566,2.3522 10</circle><geocode><valueName>ISO3166-2</valueName><value>FR-75</value></geocode></area></info></alert>
XML
# The dev certificate starts one hour before NOW; use a CAP "sent" inside it.
sed -i "s/2027-01-15T08:00:00Z/$(date -u -d @$((NOW+60)) +%Y-%m-%dT%H:%M:%SZ)/; s/2027-01-15T20:00:00Z/$(date -u -d @$((NOW+7200)) +%Y-%m-%dT%H:%M:%SZ)/" "$DEV/alert.xml"
(cd backend && go run ./cmd/sentinel-sign-cap -cap "$DEV/alert.xml" -cert "$DEV/issuer.cert" -key "$DEV/issuer.key" -country FR -lang fr -now $((NOW+120)) -out "$DEV/alert.sal")
cargo run -q -p sentinel-tools --bin sentinel-keytool -- verify-alert "$DEV/root.pub" "$DEV/alert.sal" $((NOW+180))

# Tampered envelope must be rejected by the phone side.
python3 - "$DEV/alert.sal" <<'PY'
import sys; p=sys.argv[1]; b=bytearray(open(p,'rb').read()); b[-80]^=1; open(p+'.bad','wb').write(b)
PY
if cargo run -q -p sentinel-tools --bin sentinel-keytool -- verify-alert "$DEV/root.pub" "$DEV/alert.sal.bad" $((NOW+180)); then
  echo "FAIL: tampered alert accepted"; exit 1
fi

printf '{"country":"FR","languages":["fr"],"emergency_numbers":[{"service":"Urgence","number":"112"}]}' > "$DEV/pack/core.json"
head -c 200000 /dev/urandom > "$DEV/pack/maps/region.pmtiles"
(cd backend && go run ./cmd/sentinel-pack -dir "$DEV/pack" -country FR -version 1 -cert "$DEV/pack-signer.cert" -key "$DEV/pack-signer.key" -out "$DEV/pack.spk")
cargo run -q -p sentinel-tools --bin sentinel-keytool -- verify-pack "$DEV/root.pub" "$DEV/pack.spk" $((NOW+180))
echo "INTEROP OK"
