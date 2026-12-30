# Old dashboard (8090) — optional layer

The current old-dashboard dist/source (`~/Frontend_Glimpse`, `/opt/xdr/dist`)
was NOT in the 2026-12-30 harvest, so it is not shipped here. If you supply
`BUNDLE_PATH=<Frontend_Glimpse copy>` in config.env, step `app` builds it
into `/opt/xdr/dist` (8090). Without it, 8090 serves a placeholder page
(API/bridge proxying still works) and 9090 is the full current console.
Rollback of 9090 = remove its nginx conf + reload; 8090 is untouched.
