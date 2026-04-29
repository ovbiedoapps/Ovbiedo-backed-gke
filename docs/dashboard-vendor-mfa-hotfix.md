# Dashboard Vendor MFA Hotfix

Date: 2026-04-29

Production dashboard already calls the vendor MFA flow:

- `POST /auth/unified/login`
- `POST /auth/login/verify-email-2fa`

Production SSO did not expose those routes, so vendor dashboard login could not complete the intended email-code MFA flow.

This hotfix adds compatibility routes to the SSO service while reusing the existing email OTP sender and verifier:

- Password is validated first.
- Dashboard/vendor access is checked before sending an OTP.
- A valid password returns `401` with `requiresTwoFactor: true`, `challengeId`, and `delivery: email`.
- The verifier checks the email OTP and only then issues dashboard SSO tokens.
- Returned session data includes `sso.dashboard`, `sso.vendor`, and dashboard `appAccess` flags expected by the dashboard UI.

Built and deployed image:

`northamerica-northeast2-docker.pkg.dev/my-newsproject-28064/ovbiedo-new/sso-api:vendor-mfa-hotfix-20260429`

Validation performed:

- `sso-prod` rolled out successfully in `production`.
- `POST https://sso.ovbiedoapp.ca/auth/unified/login` now returns `401 Invalid credentials` for fake credentials instead of `404`.
- `POST https://sso.ovbiedoapp.ca/auth/login/verify-email-2fa` now returns a validation error for a fake challenge instead of `404`.

The dashboard event approval route is still present at `/dashboard/approvals` and remains guarded by admin access. It calls the existing admin approval APIs for pending vendor events, vendor KYC, feature promos, and event review actions.
