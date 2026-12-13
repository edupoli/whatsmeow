# Mobile API registration (SMS/OTP)

Port of the `whalibmob` Mobile API registration flow. It registers a number as
the account's **primary** device over the ordinary registration endpoints
(`/exist`, `/code`, `/register`, `/challenge`, `/security`).

```go
device := store.NewDevice() // keys, signed pre-key and registration id

// 1. Ask for a code.
res, err := whatsmeow.RequestSmsCode(ctx, device, "5511999999999",
    whatsmeow.CodeMethodSMS, &whatsmeow.RegistrationOptions{
        Name: "My account",
    })

// 2. Submit the code (same device; Method is needed for flash codes).
res, err = whatsmeow.VerifyCode(ctx, device, "5511999999999", code,
    &whatsmeow.RegistrationOptions{
        Name:   "My account",
        Method: whatsmeow.CodeMethodSMS,
        SolveCaptcha: func(ctx context.Context, c whatsmeow.RegistrationChallenge) (string, error) {
            return solve(c.ImageBlob), nil
        },
        TwoFactorPin: func(ctx context.Context) (string, error) { return "123456", nil },
    })
if err != nil { return err }

// WhatsApp may file the account under a different form (e.g. Brazil's 9th
// digit). VerifyCode already set device.ID to the canonical JID.
client := whatsmeow.NewClient(device, log)
// The primary device (ID.Device == 0) automatically uses the raw TCP transport
// to g.whatsapp.net and the mobile ClientPayload. Companion sessions keep the
// WebSocket to web.whatsapp.com. Set client.Mobile = true to force it.
return client.Connect()
```

`VerifyCode` sets `device.ID` on success. Persist the device with its container
(`device.Save(ctx)` or `PutDevice`) before connecting/restarting.

## Methods

- `RequestSmsCode(ctx, device, phone, method, opts)`
- `VerifyCode(ctx, device, phone, code, opts)`
- `CheckIfRegistered(ctx, device, phone, opts)`

`CodeMethod`: `CodeMethodSMS`, `CodeMethodVoice`, `CodeMethodWAOld`,
`CodeMethodFlash`.

`RegistrationResult` carries `Status`, `Reason`, `Login`, `Pending`,
`CanonicalPhoneNumber`/`TypedPhoneNumber` and the raw server reply.

## What is implemented

- iOS registration payload: form fields, X25519 + AES-256-GCM `ENC=` envelope,
  version token, `/exist`, `/code`, `/register`, captcha `/challenge` and 2FA
  `/security`.
- Current WhatsApp iOS version from the App Store (6h cache), with
  `RegistrationOptions.Version` override.
- Primary transport: raw TCP to `g.whatsapp.net:443`, mobile prologue
  `WA\x05\x03`, and the mobile `ClientPayload` (UserAgent, passive/pull off,
  no WebInfo). `Client.Mobile` is set automatically for `ID.Device == 0`.
- `no_routes` fallback (sms ↔ wa_old) and one retry on unknown errors, with the
  same human pauses as the reference implementation (`WA_REG_PACING=0` or
  `DisablePacing` turns them off).

## Not implemented yet

- **Android** registration: the Android flow needs the APK-derived token and
  attestation material; `RegistrationOptions.OS` accepts only `ios` today.
- APNs/FCM push token and Frida body attestation (`H=` header).
- Flash-call extraction (the method is accepted but returns an error on iOS,
  matching the reference).
- SOCKS proxy selection (the standard `HTTP_PROXY`/`HTTPS_PROXY` environment
  variables are honored by `net/http`).
- `CheckNumberStatus` (the reference helper sends SMS to probe the number).
