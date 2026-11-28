# Release record: 0.7.0-update2 with signed repo 0.15.1, and chp-templates 1.4.1

**Date:** 2026-11-28 · **Published to:** `For Jeff/cyberhygiene-lab-installer/0.7.0-update2/`,
`…/site-stick-kit-0.7.0-update2/` and `For Jeff/chp-templates/1.4.1/` (earlier folders untouched; both share `README.md`
files updated; the templates one had never listed 1.4.0) · **Audience:** CyberHygiene Project development team. Not an
official Rocky Linux product.

## What changed

- `chp-documents` 0.1.0-16: the web server refuses an oversize request to the document workflow (P3-D6): 413 over
  96 MiB, 411 without a declared length, on every address NextCloud serves the app on. Server only. No reinstall.
- `chp-templates` 1.4.1 (tag `templates-1.4.1` = `4d859a0`): the Rev 3 POA&M rows T-08 to T-16 (Rev 3 content 0.1.1).
  The appliance ships Rev 2 only, so the repo's templates package is unchanged (1.4.0-4).

Repo 0.15.1: 72 packages, all signed by pinned keys. 71 are the signed packages of repo 0.15.0; only `chp-documents`
was signed new. (Two signing runs of a full re-sign failed with all PIN tries intact: "Bad PIN", then "Timeout". The
stage was then filled with 0.15.0's signed packages, each with the same header and payload digest as the proved stage.
Neither failed run left a repo.)

## Bytes

| File | sha256 |
|---|---|
| `chp-templates/1.4.1/chp-templates-1.4.1.tar.gz` | `0caba28346e85eb6ba5e6dfc69f2211f8986ce5535d5f8ac68a1d8da0112ac45` |
| `0.7.0-update2/chp-repo-0.15.1.tar.gz` | `2705424d241abdd140dddeed83bcc21ec377e64fb5a70371f42cf49d3a55ab5b` |
| `0.7.0-update2/RPM-GPG-KEY-cyberhygiene` | `f2c24c9b248a5aae3bad4f257128087212e05a7a23ddcf5f0406521b98dd3d3f` |
| `0.7.0-update2/NOTICE.txt` | `87081ccd47855109ec284bd0ddadf4efc3804cd994d9981de01818df069625c1` |
| `0.7.0-update2/UPDATE.md` | `d1819c63580e756e8cc7973eacb567270f6acd7db0e6e076a2495f31c0d22090` |
| `site-stick-kit-0.7.0-update2/SITE-STICK.md` | `17a6d90f43ab4b2819b24dd79dc8834fc00664e197cec16755211bb89d79feb9` |
| `site-stick-kit-0.7.0-update2/site.conf.template` | `2b809d459d7b2abf78560d537778645a6430610636515d079752cbdd7513c964` |
| `site-stick-kit-0.7.0-update2/hosts.template` | `c20a3d8702ca417e306ab9651c1694f86921893342d3ef56e08348c2e7bf98f9` |
| `site-stick-kit-0.7.0-update2/profile.ini.template` | `3a00f51ea489cf78f9be2f108e710cdb7e62ef6fa85058792c05ac5c4c9281a1` |
| `site-stick-kit-0.7.0-update2/poam-seeds-0.7.0.md` | `e7fe9490687479d59a5d811d83e729705ace7542712b992f830dedf4ec3b83b8` |
| `site-stick-kit-0.7.0-update2/chp-site.pyz` | `8087839f41e8ab5e1fc3248ac196b19cc7907b2c2c285494fd704ea4ec0b9f23` |
| `site-stick-kit-0.7.0-update2/runbooks/grow-a-volume.md` | `a00d895f68f8b9b65ba764c4a2a15f4e67a5bf506b77476a308080c84db4c833` |
| `site-stick-kit-0.7.0-update2/runbooks/move-backup-to-a-second-drive.md` | `a3f77b96ffef8470e3f53d6661c1d6ce86293da91acabbb592b91d0052fa8208` |

All three `SHA256SUMS.asc`: Good signature, release key `2DE0D71BF37D8F5E4201A590521276F43C908F8E`, re-verified after
publishing with every file checksum; `verify-repo.sh` on repo 0.15.1: REPO OK. Card signature counter 1011 → 1047
(including the two failed runs).

## Evidence

- `lab/security/PROOF-RECORD-0.7.0-update2.md` (before signing, on VMs, with a signed-in publish).
- After publishing: srv rolled back to `chp-documents` 0.1.0-13, upgraded from the published tarball by the update
  note's step 2 with `dnf upgrade`; the note's check line went from 401 to 411; the 32 request cases matched the proof;
  `chp-documents-check.service` OK; no `.rpmnew`.
- Not run: a fresh install, the regression gate.

## Deferred

The server's OpenSCAP tailoring in the kickstart (next ISO). Review minors: the kit's README row does not say its guide
is unchanged; the plan text predates 0.1.0-16.
