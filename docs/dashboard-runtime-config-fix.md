# Dashboard Runtime Config Fix

## Problem

Production dashboard users saw browser `Failed to fetch` errors because the
compiled dashboard bundle contained localhost API defaults:

- `http://localhost:8080`
- `http://127.0.0.1:9080`

The pod already had `/usr/share/nginx/html/runtime-config.js` with:

```js
REACT_APP_OVBIEDO_API_BASE_URL: "https://edge-api.ovbiedoapp.ca"
```

But `/usr/share/nginx/html/index.html` did not load `/runtime-config.js`, so the
runtime value was never available before the bundle executed.

## Live Fix Applied

The production `dashboard-ui-new` deployment was patched with a `postStart` hook
that injects `/runtime-config.js` and rewrites localhost API defaults.

Final verification:

```text
https://dashboard.ovbiedoapp.ca/index.html loads /runtime-config.js
https://dashboard.ovbiedoapp.ca/runtime-config.js points to https://edge-api.ovbiedoapp.ca
No http://localhost:8080 or http://127.0.0.1:9080 API defaults remain in the pod bundle
```

## Permanent Source Fix

When the real dashboard source repository is available:

1. Add this script tag before the compiled app bundle in `public/index.html`:

   ```html
   <script src="/runtime-config.js"></script>
   ```

2. Ensure production build defaults use the production API, not localhost:

   ```text
   REACT_APP_OVBIEDO_API_BASE_URL=https://edge-api.ovbiedoapp.ca
   ```

3. Rebuild and redeploy the dashboard image.
