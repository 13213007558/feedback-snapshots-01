# CA trust chain: stage-by-stage evidence

- pyOpenSSL: `26.4.0`
- library OpenSSL: `OpenSSL 4.0.3 29 Sep 2026`
- certificates: generated per run, valid for ten minutes

| scenario | intent | stage 1 load | stage 2 store after load | stage 3 handshake | public verify code | store after handshake |
|---|---|---|---|---|---|---|
| `cafile_control` | explicit file entry | ok (load_verify_locations) | 1 | pass | `X509_V_OK` | 1 |
| `capath_hashed_control` | rehashed directory entry | ok (load_verify_locations) | 0 | pass | `X509_V_OK` | 1 |
| `capath_flat_unhashed` | PEM present but no hash link | ok (load_verify_locations) | 0 | trust failure | `ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | 0 |
| `capath_empty` | directory exists, no certs | ok (load_verify_locations) | 0 | trust failure | `ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | 0 |
| `capath_missing` | path does not exist | ok (load_verify_locations) | 0 | trust failure | `ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | 0 |
| `capath_legacy_hash_only` | rehashed with legacy hash algorithm | ok (load_verify_locations) | 0 | trust failure | `ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | 0 |
| `capath_hash_name_wrong_cert` | hash name, wrong issuer | ok (load_verify_locations) | 0 | trust failure | `ERR_CERT_SIGNATURE_FAILURE` | 1 |
| `capath_is_regular_file` | capath points at a file | ok (load_verify_locations) | 0 | trust failure | `ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | 0 |
| `cafile_is_directory` | cafile points at a directory | error (Error) | - | not attempted | `-` | - |
| `store_add_cert_control` | get_cert_store().add_cert, no path | ok (get_cert_store().add_cert) | 1 | pass | `X509_V_OK` | 1 |
| `detached_store_directory` | standalone X509Store, not attached | ok (detached X509Store.load_locations) | 0 | trust failure | `ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | 0 |

## Certificates actually selected during verification

| scenario | depth | CN | serial | sha256 |
|---|---|---|---|---|
| `cafile_control` | 1 | ShortLived Root | 281752822321040867411841037032221762278967799905 | `1b34463218c80ec8bd0e9c0f84f5537c7eac4424a110b713b11860dbbe9d48d4` |
| `cafile_control` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |
| `capath_hashed_control` | 1 | ShortLived Root | 281752822321040867411841037032221762278967799905 | `1b34463218c80ec8bd0e9c0f84f5537c7eac4424a110b713b11860dbbe9d48d4` |
| `capath_hashed_control` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |
| `capath_flat_unhashed` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |
| `capath_empty` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |
| `capath_missing` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |
| `capath_legacy_hash_only` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |
| `capath_hash_name_wrong_cert` | 1 | ShortLived Root | 499250165792981093749466873482064740727110286656 | `64d943be1fde7b21de9bc8209ce9f3d109ad0c58419d9c350912e638992f564c` |
| `capath_hash_name_wrong_cert` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |
| `capath_is_regular_file` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |
| `store_add_cert_control` | 1 | ShortLived Root | 281752822321040867411841037032221762278967799905 | `1b34463218c80ec8bd0e9c0f84f5537c7eac4424a110b713b11860dbbe9d48d4` |
| `store_add_cert_control` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |
| `detached_store_directory` | 0 | srv.local | 141816545217857783924594175577614466446424453585 | `ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e` |

## Generated material

- `ca`: CN=CN=ShortLived Root, serial=281752822321040867411841037032221762278967799905, sha256=`1b34463218c80ec8bd0e9c0f84f5537c7eac4424a110b713b11860dbbe9d48d4`
- `rogue`: CN=CN=ShortLived Root, serial=499250165792981093749466873482064740727110286656, sha256=`64d943be1fde7b21de9bc8209ce9f3d109ad0c58419d9c350912e638992f564c`
- `server`: CN=CN=srv.local, serial=141816545217857783924594175577614466446424453585, sha256=`ee8ae04810acf606f56bb83b81e557ce14b1f73e386c8e6db52827e1bcdd812e`

## Reading the stages

- Stage 1 success only means libssl accepted the path arguments. For a directory it does not mean any certificate was read.
- Stage 2 is populated immediately for `cafile`, but stays at 0 for `capath` until a handshake performs a hash-name lookup.
- Stage 3 is the only proof of trust: the depth-1 callback must present the expected issuer certificate.
- Full OpenSSL error queues and exception text are kept locally in `local-openssl-errors.log`; this shared report carries only stage names and public verification codes.
