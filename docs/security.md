# Security

## Trust model

A service provider (SP) is trusted only through its record in
*Settings → SAML Provider → Service Providers*:

- **Where responses go.** A response is delivered only to an assertion consumer
  service registered for the SP, matched as an exact string (or by registered
  index). A request naming any other location is refused with an error page;
  nothing is ever sent to a URL taken from a request.
- **Endpoints are https.** An assertion consumer service or single logout URL
  with plain http can be saved only while *Allow Plain HTTP* is on (local
  development): the browser carries assertions and logout messages there. An
  endpoint saved while it was on stays as it is when the setting is switched
  off; check the registered URLs then.
- **RelayState of an IdP-initiated sign-in** is the *Default RelayState* of
  the application and nothing else. A `RelayState` parameter in the link is
  ignored: many applications open the RelayState as a URL after sign-in, so a
  prepared link could send a freshly signed-in user to any address.
- **Who signed a message.** Signatures are verified against the certificates
  registered for the SP. `ds:KeyInfo` inside a message is ignored. Certificate
  validity dates are not evaluated — in SAML the certificate only transports
  the key, and trust comes from the administrator registering it.
- **Logout messages must be signed.** Unsigned logout requests and responses
  are refused, so a third-party page cannot log users out.
- **A logout request is acted on once.** A second request with the same ID
  from the same application is refused with an error page. A copy of a signed
  request, from a browser history or a proxy log, would otherwise be good for
  as long as it counts as fresh (five minutes plus clock skew), in any
  browser, and would make the IdP forget the user's application sessions. The
  IdP recognises the repetition by its record of the logout, which it keeps
  for 75 minutes.
- **Authentication requests** may be unsigned unless *Require Signed
  Authentication Requests* is set for the SP or globally. If a request is
  signed and the SP has certificates, the signature must verify.

## Who a user is

- **E-mail address.** The `emailAddress` NameID, the *E-mail* value of an
  unspecified NameID and the *E-mail* attribute are the user's **login**, never
  the e-mail of the contact. Users can edit the contact's e-mail themselves
  (preferences, portal), so an application that identifies accounts by e-mail
  would let one user sign in as another. A user whose login is not an e-mail
  address has no e-mail attribute and is refused (`InvalidNameIDPolicy`) where
  the NameID has to be one.
- **Groups.** The groups attribute lists external IDs (`module.name`, e.g.
  `base.group_system`) of the user's groups, implied groups included, sorted.
  Display names are not offered: they are translated, so they depend on the
  language a response is built in, and anybody who may edit groups can rename
  them. A group without an external ID — typically one created in the user
  interface — is left out; give it one under *Settings → Technical → External
  Identifiers* (model `res.groups`).
- **Who may sign in** is decided per application (internal users by default)
  and checked for every response.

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
  The session is ended only after the user confirms on a page that names the
  application (a POST with Odoo's CSRF token): an unsigned AuthnRequest is
  accepted from anybody unless the application or the IdP requires signed
  requests, so a link alone must not log users out of Odoo. *Cancel* sends
  the application an `AuthnFailed` response and keeps the session.
- A logout started in Odoo is bound to the browser session that started it,
  so its continuation link cannot be used to log somebody else out.
- An application takes part in single logout only if it has a Single Logout
  URL *and* a registered signing certificate (its signed answer could not be
  verified otherwise). Applications that cannot be reached make the result a
  `PartialLogout`.
- **Locked accounts and changed passwords.** Odoo ends the user's Odoo
  sessions when the account is deactivated or the password changes, so no new
  response is issued. A session an application already holds is *not* ended:
  there is no back channel (SOAP logout is not implemented), and the browser of
  that user is not here to carry a logout. Set a *Session Lifetime* per
  application — it is sent as `SessionNotOnOrAfter` — to bound how long such a
  session can live, and end sessions in the application itself where it matters.

## Audit events

Events record the IP address and user agent of every sign-in, refusal and
logout. The daily cleanup deletes events older than
`saml_idp.event_retention_days` (*Settings → Keep Events*, default 180 days;
0 keeps them for good).

## Copies of the database

A copy of the production database (Odoo.sh staging, a restored backup) holds
the production signing key and, through the *Public Base URL* setting, the
production entity ID. Responses signed on the copy are valid at the
applications connected to production. Create a new key on the copy, switch
signing to it and archive the copied one before giving anybody access; the
copy's sign-ins then fail at the production applications, as they should.

## Pages of the identity provider

The error page, the sign-in-again page and the logout result are sent with
`X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`,
and are never cached. A page that embedded the sign-in-again page invisibly
could otherwise make a user press the button that ends the Odoo session. The
self-submitting form of the HTTP-POST binding carries no such header.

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
  Without it, anybody can make a registered application's unsigned requests
  pile up as pending sign-ins (kept for 15 minutes, deleted by the daily
  cleanup) and as audit events; requiring signed requests closes that.
  The metadata document is signed once per state of settings and keys and
  then served from a cache (per worker process). An error that is reported to
  an application, however, is signed for every request, also for an unsigned
  one: that costs a signature with the private key each time.
- Second factors: the authentication context is always password-based, also
  for users who signed in with Odoo's two-factor authentication.
- Unsigned authentication requests can be replayed or forged by anyone; they
  only ever lead to a response for the user's own session at a registered ACS.
