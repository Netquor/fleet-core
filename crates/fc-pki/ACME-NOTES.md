# ACME with Apple's device attestation: what this was built from

Read on 2026-12-04. Nothing here has run against a real Apple device. "Confirmed" below means a document says it; the last
section lists what no document pins down and no device confirmed, with where each assumption lives in the code.

## Sources

| What | Where |
| --- | --- |
| ACME | RFC 8555, <https://www.rfc-editor.org/rfc/rfc8555> (JWS: section 6.2; nonces: 6.5; accounts: 7.3; orders: 7.4; POST-as-GET: 6.3; problems: 6.7; `orderNotReady` is 403: 7.4) |
| JWK thumbprint | RFC 7638, <https://www.rfc-editor.org/rfc/rfc7638> (the example key and thumbprint of section 3.1 are a unit test) |
| The `device-attest-01` challenge | draft-ietf-acme-device-attest, <https://datatracker.ietf.org/doc/html/draft-ietf-acme-device-attest-00>: the challenge has a `token`; the response is `{"attObj": <base64url>}`; the attestation object is a WebAuthn attestation object whose `authData` is omitted; identifier type `permanent-identifier` |
| Apple's attestation, what it is and the OIDs | Apple Platform Security, "Managed Device Attestation", <https://support.apple.com/guide/security/sec8a37b4cb2> (leaf OIDs `1.2.840.113635.100.8.9.1` serial number, `.9.2` UDID, `.10.1` OS version, `.10.2` sepOS version, `.10.3` LLB version, `.11.1` freshness code, `.13.1` to `.13.3` macOS security posture, `.9.4` software update device ID; the chain is `[leaf, intermediate]` under the Apple Enterprise Attestation Root CA; with ACME the freshness code is the SHA-256 of the challenge token; keys are `ECSECPrimeRandom` of 256 or 384 bits, hardware bound) |
| How to validate it | Apple Developer Documentation, "Validating a Managed Device Attestation", <https://developer.apple.com/documentation/devicemanagement/validating-a-managed-device-attestation-attestation.md> (the six ACME steps, in the order `attest.rs` and `acme.rs` do them; and "the public key of the CSR and the public key in the leaf certificate must have the same type, size, and raw bytes", `badCSR` otherwise) |
| The root | `https://www.apple.com/certificateauthority/Apple_Enterprise_Attestation_Root_CA.pem`, from Apple's Private PKI Repository (<https://www.apple.com/certificateauthority/private/>). P-384, `ecdsa-with-SHA384`, valid 2022-02-16 to 2047-02-20, SHA-256 `CCF59EF8FCB3017D97F8B5FA6FA90E7A3F9283F76B55AC6CF6EDA8B8B949F05B`. Embedded in `src/apple_enterprise_attestation_root.pem`; a unit test pins the fingerprint |
| How others read the attestation object | smallstep/certificates, `acme/challenge.go` (`doAppleAttestationFormat`, `deviceAttest01Validate`): `fmt: "apple"`, `attStmt.x5c`, the Apple extension values read as raw bytes, the nonce compared with the SHA-256 of the token. A reference for the format, not a dependency |
| The ACME payload | Apple, `ACMECertificate` (<https://developer.apple.com/documentation/devicemanagement/acmecertificate>): the page is script-rendered and could not be read here; the keys `DirectoryURL`, `ClientIdentifier`, `KeyType`, `KeySize`, `HardwareBound`, `Attest`, `UsageFlags`, `Subject` are as the earlier milestone's profile writes them (`fc-apple/src/profile.rs`) |
| Account-driven enrollment | Apple Developer Documentation, "Onboarding users with account-driven enrollment" and "Implementing the simple authentication account-driven enrollment flow" (<https://developer.apple.com/documentation/devicemanagement/implementing-the-simple-authentication-account-driven-enrollment-flow.md>): discovery URL and query (`user-identifier`, `model-family`), the discovery JSON (`Servers`, `Version` `mdm-byod` or `mdm-adde`, `BaseURL`), the first POST (signed plist with `LANGUAGE`, `PRODUCT`, `VERSION`), the 401 with `WWW-Authenticate: Bearer method="apple-as-web", url="..."`, the web sign-in with callback scheme `apple-remotemanagement-user-login`, the 308 to `apple-remotemanagement-user-login://authentication-results?access-token=...`, the second POST with `Authorization: Bearer`, the profile's `EnrollmentMode` (`BYOD` or `ADDE`) and `AssignedManagedAppleID`, and no `AccessRights` for `BYOD` |
| Which commands a User Enrollment may be sent | apple/device-management on GitHub, `mdm/commands/*.yaml` (each command's `userenrollment.mode` and, for `DeviceInformation`, each query's), <https://github.com/apple/device-management>, branch `release`. Apple's deployment pages that list them are script-rendered |

## Decisions that are fleetcore's

* **Nonces are sealed, not stored.** A million enrollments make several million nonces (every response carries one). A table
  of issued nonces would be a write per response. A nonce here is `seal(expiry || random 16 bytes)` under the master key (the
  existing `Sealer`, AES-GCM), so any instance can issue and check one with no database. Replay protection (RFC 8555 6.5:
  "MUST reject a reused nonce") needs memory of what was used, and that is one `INSERT` of the 16-byte id into
  `acme_nonces`, whose primary key refuses the second use on any instance: a write per *request*, which is the least the
  rule allows, in a statement that costs a round trip and no more. Used ids are pruned once their expiry has passed
  (`acme.nonce_seconds`, 10 minutes by default). The nonce is spent as soon as the request is verified and before it is acted
  on, on its own, so a request that fails later cannot be sent again.
* **An order is bound to a one-use grant, as a SCEP challenge is.** The profile's `ClientIdentifier` is a random secret; the
  device names it as the one identifier of its order (type `permanent-identifier`). The grant is kept as a hash and spent by
  `DELETE ... RETURNING` in the transaction that creates the order; a revoked link takes its unspent grants with it. A device
  that repeats `new-order` (its answer was lost) gets its order back, not a second grant spent.
* **Accounts are free, orders are not.** An account is a row named by the key's thumbprint. Anyone can make one; it holds
  nothing and is pruned when it has no order and is `acme.retention_seconds` old.
* **The attestation is checked against what the order is for, and then against the Authenticate.** An Apple Business order
  carries the serial number (and UDID) Setup Assistant sent; the attested serial must equal it, and the device must still be
  listed for its token. Whatever the order, the certificate is recorded with what was attested, and the Authenticate that
  follows must name the same serial number and UDID (`acme.match`).
* **No ACME revocation and no key change.** `revokeCert` and `keyChange` are not in the directory: certificates are revoked
  through `AuthorityService/RevokeCertificates`, like every certificate the authority issues.

## Not confirmed by anything but the sources above (each is an assumption)

1. **The attestation object's shape** is `{"fmt": "apple", "attStmt": {"x5c": [leaf, intermediate]}}`, `authData` ignored.
   Apple does not document the object; this is the draft's WebAuthn shape and smallstep's reading of Apple's client.
   `fc-pki/src/attest.rs`, `decode_object`.
2. **The freshness code** is the SHA-256 of the challenge `token` as ASCII text (Apple's words), in extension
   `1.2.840.113635.100.8.11.1`, as the raw 32 bytes of the extension value (smallstep reads it raw). A value wrapped in one DER
   octet string or string is accepted too (`unwrap_value`). The key authorization is not part of the binding, because Apple's
   freshness code is not made from it. `attest.rs`, `verify_attestation`.
3. **The device properties** (serial number, UDID, versions) are raw UTF-8 text in their extensions. A value that is not
   printable text is reported as `hex:...`. `attest.rs`, `show`. Apple says a missing OID or blank value means its servers
   could not determine the property; a missing serial number is therefore handled as "not vouched for" (refused under
   `require` when a serial number is expected).
4. **The identifier.** Apple's client is assumed to send the payload's `ClientIdentifier` verbatim as the `value` of an
   identifier of type `permanent-identifier` in `new-order` (the draft names the type; smallstep matches `ClientIdentifier`
   against the attested serial number or UDID, which implies it is the identifier). That it accepts a 32-character hex secret
   there, instead of a serial number, is not confirmed. `fc-app/src/acme.rs`, `acme_new_order`; `fc-app/src/identity.rs`,
   `profile_for`.
5. **The challenge response** is `{"attObj": <base64url>}` POSTed to the challenge URL with the account's `kid`, answered with
   a challenge object that is already `valid` or `invalid` (no `processing`); the client is assumed to cope, since it must
   poll anyway. `acme.rs`, `acme_respond`.
6. **What the client uses of RFC 8555**: `HEAD new-nonce`, `new-account` (with `jwk`), then `kid`; `new-order`; POST-as-GET of
   the authorization, order and certificate; `finalize` with `{"csr": ...}`; `Content-Type: application/pem-certificate-chain`
   for the certificate (leaf, then the authority's). Account keys ES256, ES384 and RS256 are accepted; which Apple's client
   uses is not confirmed. An `orders` URL is served; `termsOfService`, `contact` and external account binding are not.
7. **Key type and size**: the profile asks for `ECSECPrimeRandom` 384 hardware-bound keys (as the Go profile and the earlier
   milestone). Apple lists 256 and 384; whether a Secure Enclave on every supported device makes a P-384 key is not
   confirmed. The authority certifies both curves. `fc-domain/src/enroll.rs`, `AcmeSettings::new`.
8. **User Enrollment and ACME**: Apple omits the serial number and UDID from the attestation of a User Enrollment, which
   implies attestation works there; that a `HardwareBound` key and `Attest` are accepted in a BYOD profile, and that the profile's
   literal common name (`ue-<grant id>`, since there is no `%HardwareUUID%`) is used as given, is not confirmed.
   `fc-app/src/account.rs`, `account_handout`. `acme.user_enrollment_attestation` therefore defaults to `prefer`.
9. **The account-driven POST body** is accepted as a CMS SignedData (signature checked with the certificate inside it, the
   signer not chained to Apple's root: the body decides nothing, the access token does) or as the bare property list of Apple's
   example. `fc-apple/src/ade.rs`, `decode_account_request`.
10. **The access token on later requests.** Apple says the device sends the token on every request to the server (on macOS
    only in the user channel) and the server "can opt to invalidate" it. fleetcore checks the token when it hands out the
    profile and does not look at it on `/mdm` and `/checkin`. A device is held by its certificate. Invalidating the token to
    force a new sign-in is not built.
11. **The 401 header** is written exactly as Apple's example: `Bearer method="apple-as-web", url="<address>"`; the 308 as
    `apple-remotemanagement-user-login://authentication-results?access-token=<token>`. `fc-http/src/account.rs`.
12. **Discovery** answers one `Servers` entry (Apple: "the array needs to contain a single item"). The `?type=byod|adde` query
    on it is fleetcore's, for a product that serves the discovery URL itself and redirects (the client does not carry its
    query across a redirect). `user-identifier` and `model-family` are read by nobody.
13. **The commands a User Enrollment may be sent** are the union over iOS, macOS and visionOS of what Apple allows, since an
    enrollment does not say its platform; the device still answers what its platform forbids with an error. A command Apple
    lists nowhere is refused. `fc-domain/src/restrict.rs`.

## Not built

An OpenID Connect adapter for the sign-in step (the port and where one fits are in `ARCHITECTURE.md`); invalidating account
access tokens on `/mdm`; ACME `revokeCert`, `keyChange`, external account binding, `newAuthz`; attestation of the
`DevicePropertiesAttestation` that a `DeviceInformation` command returns (a separate use of the same chain check).
