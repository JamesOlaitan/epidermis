# Zoom pilot

Two iOS testers review the same action during a call. One starts the request in the panel and sends the second invitation to the other tester. The panel shows a receipt after both enrolled approvers sign.

## Start the service and panel

Use a temporary pilot directory and a trusted HTTPS origin that both iPhones can reach. Route that origin to the pilot on loopback port 18083 through your HTTPS reverse proxy. Leave the Trust API on loopback port 8080. Keep request paths, authorization headers, and bodies out of proxy access logs.

From the repository root, build the local services and test fixture.

```sh
make -C sdk install
npm --prefix sdk/server run build
make -C services build
make -C wallet build
make -C wallet ios-framework  # first build of the wallet framework
```

In a terminal at the repository root, substitute your actual public origin. Use a fresh directory when resetting the trust registry and pilot data.

```sh
umask 077
pilot_dir="$(mktemp -d)"
export EPIDERMIS_PILOT_ORIGIN="https://YOUR_PILOT_HOST"
export EPIDERMIS_API_TOKEN="$(openssl rand -hex 32)"
export EPIDERMIS_ADMIN_TOKEN="$(openssl rand -hex 32)"
export EPIDERMIS_ORGANIZER_TOKEN="$(openssl rand -hex 32)"

jq '.registry.valid_until = ((now | floor) + 3600)' \
  sdk/examples/zoom/config.example.json > "$pilot_dir/config.json"

./target/trust-api -config "$pilot_dir/config.json" -state "$pilot_dir/state.json" \
  -bridge ./target/release/epidermis-service-bridge -listen 127.0.0.1:8080 &
trust_pid=$!
node sdk/examples/zoom/server.mjs &
panel_pid=$!
jq -n --arg origin "$EPIDERMIS_PILOT_ORIGIN" '{origin:$origin}' > "$pilot_dir/pairing.json"
```

Open the panel at your HTTPS origin. The organizer uses `EPIDERMIS_ORGANIZER_TOKEN` from that terminal. Keep both service tokens in the terminal.

## Prepare two test wallets

1. Run `xcodegen generate` in `sdk/examples/zoom/ios`. Open `EpidermisZoomPilot.xcodeproj`, select your development team for **ZoomPilot**, and install the signed app on each iPhone.
2. Send `pairing.json` to both testers over a trusted channel. In the app, each tester imports it, taps **Create enrollment key**, and shares only their public key with the organizer.
3. Use the development fixture to issue one credential per key. Replace the placeholders with the keys from the two iPhones. Run this in the same terminal so it can access the pilot environment.

```sh
first_public_key="FIRST_PUBLIC_KEY"
second_public_key="SECOND_PUBLIC_KEY"
jq -n --arg first "$first_public_key" --arg second "$second_public_key" \
  '{public_keys:[$first,$second],now:(now|floor),expires_at:((now|floor)+3600),approval_role:"meeting_approver"}' \
  | ./target/release/examples/enroll_fixture > "$pilot_dir/enrollment.json"

jq '{revision:0,valid_until:((now|floor)+3600),issuers:[.issuer],revoked:[]}' \
  "$pilot_dir/enrollment.json" > "$pilot_dir/registry.json"
curl --fail-with-body -sS -X PUT http://127.0.0.1:8080/v1/admin/registry \
  -H "Authorization: Bearer $EPIDERMIS_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  --data-binary @"$pilot_dir/registry.json"

jq '{issuer, credential:.credentials[0]}' "$pilot_dir/enrollment.json" > "$pilot_dir/first.json"
jq '{issuer, credential:.credentials[1]}' "$pilot_dir/enrollment.json" > "$pilot_dir/second.json"
```

Send each person only their enrollment file through the same trusted channel. They select **Import enrollment credential**. The wallet checks that the issuer credential matches the key on that phone. If you refresh the fixture issuer, import the corresponding fresh credentials on both phones before the next run.

## Run it during a Zoom call

1. Open the pilot in a browser and enter a shared meeting reference. To run it inside Zoom, use your Zoom App's Development **Local Test** setup. Set the HTTPS Home URL to the same pilot origin, enable `zoomapp:inmeeting` and the `getMeetingUUID` capability, then launch it from the meeting. The panel fills in the meeting instance UUID. [Create a Zoom App](https://developers.zoom.us/docs/zoom-apps/create/) · [Local Test](https://developers.zoom.us/docs/build-flow/local-test/) · [Meeting UUID](https://appssdk.zoom.us/types/ZoomSdkTypes.GetMeetingUUIDResponse.html)
2. Enter the organizer token and a test action for both people to review. Click **Request two approvals**. Privately send a different link to each tester. The request lasts five minutes.
3. Each tester opens their link in Safari on their iPhone, taps **Open in Epidermis Wallet**, checks the action and meeting reference, and approves with biometrics. Have one tester send first and confirm the panel shows one submission. The second completes the request and the panel shows the action digest and approval count.
4. Stop the processes after the call with `kill "$panel_pid" "$trust_pid"`. The fixture credentials expire after an hour.

During this pilot, the organizer provisions the two wallets and hands out the links. Automated enrollment and mapping an authenticated Zoom account to an issuer subject are the next integration step. The meeting UUID is part of the action both wallets sign.
