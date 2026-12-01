# Security

## Trust model

A service provider (SP) is trusted only through its record in
*Settings → SAML Provider → Service Providers*:

- **Where responses go.** A response is delivered only to an assertion consumer
  service registered for the SP, matched as an exact string (or by registered
  index). A request naming any other location is refused with an error page;
  nothing is ever sent to a URL taken from a request.
- **Who signed a message.** Signatures are verified against the certificates
  registered for the SP. `ds:KeyInfo` inside a message is ignored. Certificate
  validity dates are not evaluated — in SAML the certificate only transports
  the key, and trust comes from the administrator registering it.
- **Logout messages must be signed.** Unsigned logout requests and responses
  are refused, so a third-party page cannot log users out.
- **Authentication requests** may be unsigned unless *Require Signed
  Authentication Requests* is set for the SP or globally. If a request is
  signed and the SP has certificates, the signature must verify.

## XML handling

- Documents with a `DOCTYPE` are refused; entities are never expanded and the
  parser never touches the network. Comments and processing instructions are
  dropped at parse time.
- Decoded messages are limited to 256 KiB; the DEFLATE stream of the redirect
  binding is inflated with a hard output limit.
- Signature verification accepts exactly one enveloped signature that is a
  direct child of the message and references that same message, with
  enveloped-signature plus one canonicalisation as the only transforms. Data
  is read from the very element that was verified, which rules out
  signature-wrapping.
- SHA-1 signatures and digests are refused unless *Accept SHA-1 Signatures* is
  enabled for a legacy SP. The IdP itself never signs with SHA-1.

## Keys

- Signing keys are RSA (3072 bit when generated here). Private keys are stored
  unencrypted in the database and are readable by `base.group_system` only;
  protect database dumps accordingly. They are never logged or shown again
  after creation.
- **Rollover without downtime:**
  1. Create a new key. It is published in the metadata but does not sign yet.
  2. Wait until every application has refreshed the metadata (or update them
     by hand).
  3. Open the new key and press *Use for Signing*.
  4. Archive the old key once no application depends on it.

## Assertions

- Bearer subject confirmation with `Recipient`, `InResponseTo` and a short
  `NotOnOrAfter` (default 5 minutes), audience-restricted to the SP.
- Optional encryption to the SP's certificate. Prefer AES-GCM; the CBC modes
  exist for applications that cannot do better and are open to padding-oracle
  attacks on the SP side.
- The key transport `rsa-oaep-mgf1p` uses SHA-1 inside OAEP as the XML
  Encryption standard defines it; this is not a collision-resistance use.

## Sessions and logout

- The module keeps one record per application session (SessionIndex, NameID)
  so that a logout can reach every application of the same browser session.
  Records are removed on logout and vacuumed after they expire.
- The Odoo session id is never stored or sent to an application; applications
  are grouped by a separate random key kept in the Odoo session.
- `ForceAuthn` ends the current Odoo session and sends the user through the
  login form again; only a login made after the request was received counts.
- A logout started in Odoo is bound to the browser session that started it,
  so its continuation link cannot be used to log somebody else out.
- An application takes part in single logout only if it has a Single Logout
  URL *and* a registered signing certificate (its signed answer could not be
  verified otherwise). Applications that cannot be reached make the result a
  `PartialLogout`.

## Transport

- All endpoints refuse plain http unless *Allow Plain HTTP* is enabled. Behind
  a TLS-terminating proxy this requires `proxy_mode = True`.
- Published URLs and the entity ID come from the *Public Base URL* setting
  (fallback `web.base.url`), never from the request's `Host` header.
- Requests from applications are usually cross-site POSTs that arrive without
  the Odoo session cookie. The entry endpoints therefore do not read or save
  the session; they validate the message, park it server-side under a random
  single-use token (15 minutes, only its hash is stored) and continue on a
  same-site URL.

## Not covered

- Rate limiting: put the endpoints behind a reverse proxy or WAF if needed.
- Unsigned authentication requests can be replayed or forged by anyone; they
  only ever lead to a response for the user's own session at a registered ACS.
