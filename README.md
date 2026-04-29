# Ovbiedo GKE Fixes Mirror

This repository is currently a writable mirror for production GKE operational
fixes. It does not contain the full application source yet.

## Production Dashboard Runtime Config Fix

The production dashboard image contains a valid `runtime-config.js`, but the
served `index.html` did not load it before the compiled React bundle. Because of
that, the dashboard fell back to baked localhost defaults such as
`http://localhost:8080`, causing browser-side `Failed to fetch` errors.

The patch in `k8s/production/dashboard-ui-new/runtime-config-poststart-patch.yaml`
adds a container `postStart` hook that:

- injects `/runtime-config.js` into `index.html` before the main JS bundle
- replaces baked API fallbacks `http://localhost:8080` and
  `http://127.0.0.1:9080` with `https://edge-api.ovbiedoapp.ca`

Apply it with:

```bash
kubectl --context gke_my-newsproject-28064_northamerica-northeast2_ovbiedo-new-autopilot \
  -n production apply -f k8s/production/dashboard-ui-new/runtime-config-poststart-patch.yaml
```

The best long-term fix is to update the dashboard app source/image so
`runtime-config.js` is referenced directly by `public/index.html` and the
compiled production build does not include localhost API defaults.

## Production Dashboard Vendor MFA Hotfix

The production dashboard expects vendor login to use email-code MFA through
`/auth/unified/login` and `/auth/login/verify-email-2fa`. Production SSO was
missing those routes.

The hotfix in `hotfixes/sso-vendor-mfa/` builds from the current production SSO
image and adds those routes using the existing email OTP sender and verifier.
The deployed production image is:

```text
northamerica-northeast2-docker.pkg.dev/my-newsproject-28064/ovbiedo-new/sso-api:vendor-mfa-hotfix-20260429
```

The deployment image patch is in
`k8s/production/sso-prod/vendor-mfa-image-patch.yaml`. Details and validation
notes are in `docs/dashboard-vendor-mfa-hotfix.md`.
