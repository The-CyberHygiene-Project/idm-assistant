# Proof record: package update 0.7.0-update2 (candidate repo 0.15.1)

**Date:** 2026-11-28 · **Lab:** the 0.7.0 VMs after update 1 (iso5-srv; requests sent from cli2), upgraded with
`rpm -U` from the UNSIGNED package. **VMs only.**

## Package

Stage `aero:/data/chp-release/0.15.1/stage`: 72 RPMs + `modules.yaml`; 72 of 73 files byte-identical to the 0.15.0
stage. `sha256sum *` list digest `799c4b8a52da999744fe36ba33c6bb0239f62ea9cef251b27ee5a0f79beb6fd6`.
`chp-documents-0.1.0-15.chp.el9.noarch`, sha256 `23675e9316bff1c9620fce04c0c93c7919be2229e608b381909c0b7ff94841be`.
Test suite: 2622 passed.

## Requests to `files.<site>:8443` (HTTP/1.1, no credentials)

"app" = NextCloud answered, so PHP was handed the request; "httpd" = the web server answered.

| Case | before (0.1.0-13) | after (0.1.0-15) |
|---|---|---|
| ledger route, 100663297 bytes sent, v2 and v1 | 401 app | **413 httpd** |
| the same as `//ocs//v2.php//…` and `%63hp_ledger` | 401 app | **413 httpd** |
| headers only, declared 200000000 to 10^18 (incl. 2^31 - 1, 2^31, 3·10^9, 2^32 + 5) | 408 (passed to PHP, which waited for the body) | **413 httpd** |
| chunked POST | 401 app | **411 httpd** |
| POST without Content-Length | 401 app | **411 httpd** |
| POST of exactly 100663296 bytes; a 2-byte POST; GET a result | 401 app | 401 app |
| PUT 97 MiB to `/remote.php/dav/…` | 401 app | 401 app |

The first candidate (0.1.0-14, not released) answered **408** for declared lengths of 2^31 and more: `-gt` compares in
32 bits. Fixed by refusing any 10-digit length.

## Upgrade

`rpm -U --test` rc 0. The upgrade restarted httpd itself (it is bound to the egress unit), so the rules applied with no
manual step; `apachectl -t` OK; no `.rpmnew`. `chp-documents-check.service` afterwards: OK (DEGRADED MD5 is the known
T-08); no failed units. The AIDE check's entries are listed in the update note.

**Not run:** a signed-in publish through the guard (`chp-site doc` sends Content-Length; the route was exercised
without credentials), a fresh install, the regression gate, `dnf upgrade` from the signed repo (after signing).
