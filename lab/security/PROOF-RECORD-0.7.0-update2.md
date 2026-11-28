# Proof record: package update 0.7.0-update2 (candidate repo 0.15.1)

**Date:** 2026-11-28 · **Lab:** the 0.7.0 VMs after update 1 (iso5-srv; requests sent from cli2), upgraded with
`rpm -U` from the UNSIGNED package. **VMs only.**

## Package

Stage `aero:/data/chp-release/0.15.1/stage`: 72 RPMs + `modules.yaml`; 72 of 73 files byte-identical to the 0.15.0
stage. `sha256sum *` list digest `accb6ea83e09f744e947671e2e4d7b2bab1539fe0f795639768c02ddbd14240a`.
`chp-documents-0.1.0-16.chp.el9.noarch`, sha256 `76947bd03f0349994a93187e75aa658e273d5bb029f8aadac0e11c13681bff68`.
Test suite: 2623 passed.

## Requests to `files.<site>:8443` (HTTP/1.1, no credentials)

"app" = NextCloud answered, so PHP was handed the request; "httpd" = the web server answered.

| Case | before (0.1.0-13) | after (0.1.0-16) |
|---|---|---|
| ledger route, 100663297 bytes sent, v2 and v1 | 401 app | **413 httpd** |
| the same as `//ocs//v2.php//…` and `%63hp_ledger` | 401 app | **413 httpd** |
| headers only, declared 200000000 to 10^18 (incl. 2^31 - 1, 2^31, 3·10^9, 2^32 + 5) | 408 (passed to PHP, which waited for the body) | **413 httpd** |
| chunked POST | 401 app | **411 httpd** |
| POST without Content-Length | 401 app | **411 httpd** |
| POST of exactly 100663296 bytes; a 2-byte POST; GET a result | 401 app | 401 app |
| PUT 97 MiB to `/remote.php/dav/…`, also a path containing `apps/chp_ledger/` | 401 app | 401 app |
| `/index.php/ocsapp/…`, `/index.php//ocsapp/…`, `/index.php/%6Fcsapp/…`: oversize / chunked / no length | 401 app (also on 0.1.0-15) | **413 / 411 / 411 httpd** |
| the same three, 2-byte POST | 401 app | 401 app |

Two candidates were not released:
- **0.1.0-14** let declared lengths of 2^31 and more through (408): `-gt` compares in 32 bits. Fixed by refusing any
  10-digit length.
- **0.1.0-15** missed `/index.php/ocsapp/`, a second address NextCloud serves the app on (found by the final review,
  confirmed here). Probed and not reaching the app's route: `/ocsapp`, `/index/ocsapp`, `/ocs/v1`, `/ocs/v2`,
  `/index.php/index.php/ocsapp`, `/ocs/v2.php/ocsapp`, `/INDEX.PHP/ocsapp`, `/remote.php/ocsapp`, `/public.php/ocsapp`.
  `mod_http2` is not loaded.

## A signed-in publish through the guard (0.1.0-16)

Lab users lab01 and lab04 signed in with `chp-site doc login`; `lab/docs-proof/cycle.sh Guard163 docx --cui CUI_`:
new (ledger 17), check, approve (18), publish (19, CR-2026-0005), publish rc 0. `chp-site doc-ledger verify`: chain
and head match. No 411 or 413 for any `chp-site doc` request. (Two earlier runs failed on the test's own mistakes: a
missing filename prefix, then lab04's working folder mode; they left the drafts Guard161 and Guard162 on the lab.)

## Upgrade

`rpm -U --test` rc 0. `rpm -U` from 0.1.0-13 to -15 and from -15 to -16. The upgrade restarted httpd itself (it is bound to the egress unit), so the rules applied with no
manual step; `apachectl -t` OK; no `.rpmnew`. `chp-documents-check.service` afterwards: OK (DEGRADED MD5 is the known
T-08); no failed units. The AIDE check's entries are listed in the update note.

**Not run:** a fresh install, the regression gate, `dnf upgrade` from the signed repo (after signing).
