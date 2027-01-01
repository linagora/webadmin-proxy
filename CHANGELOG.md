# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)

## [Unreleased]

### Added

- Rules in `allowed.urls` gain an optional `accept` field: the backend then receives that `Accept` header in place of the caller's, so a route can be pinned to a single representation (#80, #81)
- `oidc.jwks.url` and `oidc.issuer` make the proxy verify the back-channel logout tokens (signature, issuer, audience, date, logout event). Without them they are still accepted unverified, and the proxy warns at startup: set both
- `request.body.max.total.size` bounds the memory all request bodies hold together (default: half of the heap), and `oidc.max.concurrent.resolutions` the tokens validated at once (default: 64). Above either, the proxy answers `503` with `Retry-After`

### Changed

- Backend answers are streamed instead of being held whole in memory, and request bodies are no longer copied
- A rule whose `denied` is not a JSON boolean, whose `endpoint` is not a string starting with `/`, or which lists an unknown verb is now a startup error. A `"denied": "true"` was read as an allow rule: check your configuration before upgrading

### Fixed

- `/.proxy/myDomain` ignores a blank `domain` userinfo claim and falls back to the email domain, as it does for a non-string claim: it answered `200 {"domain":""}` (#99)
- A back-channel logout also drops a token whose validation was in flight, and a token reloaded after its cache entry expired: such a token was left cached, unknown to its session, until `oidc.token.cache.expiration`. A token of a logged-out session is now refused with 401 for `oidc.token.cache.expiration` after the logout, even if the OIDC provider still reports it as active (#75)

### Security

- The mail baseline no longer lets a tenant domain administrator run platform-wide tasks through `/messages` and `/quota/users`: these rules are now bound to the verb for which James honours the `user` and `domain` parameters (`DELETE /messages`, `GET /quota/users`), so other verbs, such as POST triage, SolveInconsistencies or RecomputeCurrentQuotas, no longer apply to every tenant (#53)
- A domain administrator can no longer copy templates of a user of another tenant: template provisioning (`action=provision&from=...`) is now only allowed from a user of the administrator's own domain, including in the `linagora-mail-functional-admin.json` and `linagora-mail-functional-baseline.json` profiles (#54, #55, #56, #57)
- Path variables in URL rules are now matched segment by segment, so an encoded slash (`%2F`) stays inside its segment as it does for James: a deny rule such as `/address/forwards/%@{domain}/targets/{destination}` is no longer bypassed by a target like `me%2F@attacker.example` that a broader `*` allow rule would have granted (#60, #61)
- The mail baseline now withholds, from every profile including it, the domain-wide data wipe (`POST /domains/{domain}?action=deleteData`), the creation and removal of the domain (`PUT`/`DELETE /domains/{domain}`), the creation, overwrite and deletion of an account (`PUT`/`DELETE /users/{user}`, whose `?force` resets the password of an existing user), and the quota routes setting both limits at once. A tenant support agent or a tenant administrator could erase every mailbox of their domain, remove the domain, or take over any of its accounts, and `linagora-mail-support-profile.json` let a platform support agent do the same on every tenant
- The `linagora-mail-functional-support.json` profile (and its `-ldap-rest` variant) now refuses every user and domain quota write (`PUT`/`DELETE` on `…/count` and `…/size`), not only the user size limit and the domain route, and refuses the domain-wide template provisioning (`POST /domains/{domain}/templates`), which copied any folder of any user of the domain into every mailbox of the domain and, with `prune=true`, deleted messages from all of them
- The `linagora-mail-functional-support.json` profile (and its `-ldap-rest` variant) now also refuses every team-mailbox quota write (`PUT …/quota/limit`, which sets both limits at once, and `PUT`/`DELETE` on `…/quota/limit/count` and `…/quota/limit/size`), not only the size limit: a tenant support agent could lift the limits of every team mailbox of their tenant (#73, #74)
- The support profiles now refuse the whole-folder mailbox purge (`DELETE /messages?user=…`, which James runs as an ExpireMailboxTask on any mailbox), which they inherited from the mail baseline although their questionnaires answer that users cannot clean up a mailbox. The `linagora-mail-functional-support.json` profile also refuses clearing all of a user's delegations (`DELETE /users/{user}/authorizedUsers`), which the baseline's `/users/%@{domain}/*` grant let through
- The domain-support profile no longer lets its users read the content of mails in repositories, which it withholds: on `GET /mailRepositories/{encodedPath}/mails/{mailKey}`, the raw RFC 822 representation requested through the `Accept` header and the headers and bodies requested through `?additionalFields` are now refused. The exact `?additionalFields=messageSize`, which the admin console asks for to list repository mails with their size, remains allowed as JSON only (#80, #81, #82)
- The support profiles now refuse the per-user mailbox triage (`POST /users/{user}/mailboxes/{mailbox}/messages?action=triage`), which fell through to the baseline's `/users/%@{domain}/*` grant: it runs a caller-supplied rule as the target user and moves the matching messages into any folder that user may write, so a support agent could move a user's mail into a folder of their own shared with that user (#84, #87)
- The `linagora-mail-functional-support.json` profile now refuses writes (`POST`/`PUT`/`PATCH`/`DELETE`) on the domain signature templates (`/domains/{domain}/signature-templates`, including `?action=apply`, which overwrites each user's main signature) and on the domain contacts (`/domains/{domain}/contacts`), which the baseline's `/domains/{domain}/*` grant let a tenant support agent perform (#85, #86)
- The calendar baseline (`functional-admin-calendar-baseline.json`) now withholds, from every profile including it, the domain-wide data wipe (`POST /domains/{domain}?action=deleteData`) and the creation and removal of the domain (`PUT`/`DELETE /domains/{domain}`), which its verb-less `/domains/{domain}` grant let through: a Twake Calendar tenant administrator could erase the data of every user of their domain or remove the domain, and `linagora-calendar-support-profile.json` let a support agent remove any domain (#90)
- The support and admin profiles now refuse the mailboxes restore, which they no longer let through to the backend
- The mail baseline and `ldap-rest-managed-denials.json`, hence every shipped mail profile but `linagora-mail-admin-profile.json`, now refuse binding a team mailbox to a Twake Space (`PUT /domains/{domain}/team-mailboxes/{name}/space`): with a `deletedAt`, it removes the members of the team mailbox and lets the next purge delete it. Grant it before the baseline where it is needed
- The calendar baseline only lets name administrators of a domain among its own users. Removing one of another domain stays allowed
- The calendar baseline now refuses writing domain aliases (`PUT`/`DELETE /domains/{domain}/aliases/{source}`), as the mail baseline does: the answer told a tenant administrator whether another domain is hosted on the platform. Twake Calendar does not use these aliases
- A cached token no longer outlives its `exp`
- A bearer token that cannot be one (RFC 6750) is refused without calling the OIDC provider

### Kept from before

- The `linagora-mail-functional-support.json` profile (and its `-ldap-rest` variant) now also refuses every team-mailbox quota write (`PUT …/quota/limit`, which sets both limits at once, and `PUT`/`DELETE` on `…/quota/limit/count` and `…/quota/limit/size`), not only the size limit: a tenant support agent could lift the limits of every team mailbox of their tenant (#73)

## [1.2.1] - 2026-11-18

### Changed

- The published Docker images are now always built on a freshly pulled base image, so they no longer risk shipping a stale `eclipse-temurin` (#59)

### Security

- The mail baseline no longer lets a tenant domain administrator run platform-wide tasks through `/messages` and `/quota/users`: these rules are now bound to the verb for which James honours the `user` and `domain` parameters (`DELETE /messages`, `GET /quota/users`), so other verbs, such as POST triage, SolveInconsistencies or RecomputeCurrentQuotas, no longer apply to every tenant (#53)
- A domain administrator can no longer copy templates of a user of another tenant: template provisioning (`action=provision&from=...`) is now only allowed from a user of the administrator's own domain, including in the `linagora-mail-functional-admin.json` and `linagora-mail-functional-baseline.json` profiles (#54, #55, #56, #57)

## [1.2.0] - 2026-11-12

### Upgrade instructions

- Request bodies are now read after authorization and are limited: `request.body.max.size` (100M by default; larger bodies get a 413), plus the new `request.read.timeout` and `request.timeout` settings (408 when a body does not arrive in time). Adjust them if your clients send large bodies or are slow.
- An `allowed.urls` that is only an include of a file holding no rule is now refused at startup. To grant nothing, write the explicit deny-all rule `{"denied": true, "endpoint": "/*"}`. Omitting `allowed.urls` still leaves a client unrestricted.
- An endpoint pattern listing the same query parameter twice (e.g. `?user=%@{domain}&user={domain}`) is now a startup error: fix such patterns.
- Alias writes in the mail baseline are stricter: writing a domain alias now belongs to platform operators, and a user alias needs its target and source in the same domain.
- In the mail baseline, a domain administrator may only rename a user into their own domain. Any other rename is denied.
- In the calendar baseline, the address book copy rule now denies the presence of `sourceDomain` whatever the spelling of the action.

### Added

- One instance can now serve several backends and OIDC providers: a client entry may set `path.prefix` and `oidc.provider`, and `oidc.providers` holds named providers. The top-level `oidc.*` keys define the provider named `default`, so existing configurations keep working unchanged.

### Changed

- A query parameter named by a rule must now appear only once for an allow rule to match, and a deny rule treats a repeated parameter as matching. Parameters no rule names may still repeat.
- A rule listing `GET` now also covers `HEAD` (#42).
- `*` and valueless flags in URL rules now match line terminators too.
- A blank value of the authenticated user claim (`oidc.claim.authenticated.user`) is refused with 401, like a missing claim (#36).
- `/.proxy/myDomain` and `HAS_DOMAIN` only accept a user or claim that is an address with a single `@` and a non-blank domain part; otherwise they answer 403 (#38).
- Form bodies are refused with a 415, as no proxied route takes a form.
- Only JSON strings are accepted as OIDC claim values, audiences and `client_id`; a `null`, number or boolean is no longer read as text (#46).

### Fixed

- Request paths are decoded per RFC 3986: a `+` in a path is kept literally, so plus-addressed users are no longer refused under `EQUALS` restrictions (#41).
- A request whose query carries a malformed percent escape (`?x=%`) is refused with 400 instead of answering 500 (#45).
- Backchannel logout only accepts a `sid` that is a non-empty JSON string, and a non-string `sid` from introspection or userinfo is ignored; `{"sid":1}` no longer evicts the session `"1"` (#39).

### Security

- A domain administrator can no longer rename a user into another tenant's account, which could take over its delegations and forwards.
- Requests are refused when their target is not in origin-form, carries a raw `#` fragment, or has a non-canonical path (empty or dot segments, including those hidden behind `%2F`), so that rules and backends see the same path.
- `X-HTTP-Method-Override` is no longer forwarded to the backend.
- A deny rule can no longer be skipped by a target containing a line terminator (e.g. `%0A`).

## [1.1.8] - 2026-10-22

### Upgrade instructions

- The Docker image is now built from a Dockerfile and runs as a non-root user instead of root. If you mount volumes or files into the container, make sure they are readable (and writable where needed) by that user.

### Changed

- The Docker image is no longer built with jib: it is built from a Dockerfile and the process runs as a non-root user.

## [1.1.7] - 2026-10-13

### Added

- The CORS configuration now exposes the `X-Group` and `X-Insertion-Id` response headers (`Access-Control-Expose-Headers`), so the admin console can read dead-letter event locations from cross-origin requests (#19, #20)

### Changed

- The Docker image is now based on `eclipse-temurin` 27 (`resolute`) (#21, #22)
- The LDAP REST profiles have been refined (#23)

## [1.1.6] - 2026-10-09

### Changed

- The calendar baseline now forbids copying an address book across domains: `POST /domains/{domain}/addressbooks/{id}?action=copyFrom` is allowed only when `sourceDomain` equals the target domain, and any other `copyFrom` is denied (#16)
- Added LDAP-rest compatible variants of the functional baseline and admin mail profiles. They deny user quotas, user aliases, user renames and mailing list writes, which ldap-rest's Twake James plugin now owns, while forwards and identities remain manageable. The denials live in a shared `ldap-rest-managed-denials.json` fragment included first (#15)

## [1.1.5] - 2026-09-23

### Changed

- The OIDC token cache no longer logs a message for each token: a missing `sid` claim is now warned about once, then logged at DEBUG level, and no token material ends up in the logs (#14, #13)

## [1.1.4] - 2026-09-17

### Added

- More profiles are available.

### Changed

- A 401 from the James backend is now logged as an error and answered with a 500 and an explicit message that `webadmin.token` is misconfigured. Before, it was forwarded as is, and frontends believed their own OIDC session had expired. The backend headers, notably `WWW-Authenticate`, are no longer passed on (#11, #10)
- Rule matching has been adapted.
- A rule whose verbs are an empty array is now rejected.

## [1.1.3] - 2026-08-24

### Added

- Calendar support profiles now cover mailing lists, team calendars, address books and booking links (#8)
- The profile editor is now linked from the interface

### Changed

- Improved rule matching

## [1.1.2] - 2026-07-09

### Fixed

- Browsers can now send the `I-KNOW-WHAT-I-M-DOING` header through the proxy: it is advertised in the CORS preflight response (`Access-Control-Allow-Headers`), so destructive WebAdmin endpoints such as `POST /mailboxes?task=SolveInconsistencies` no longer fail from a web client (#6, closes #5)

## [1.1.1] - 2026-06-25

### Fixed

- The `linagora-mail-support-profile.json` profile now grants the support team access to root-level listing endpoints (such as `GET /domains`), so the frontend sidebar shows all its sections instead of only healthcheck, metrics, tasks and common-tasks (#4)

## [1.1.0] - 2026-06-25

### Added

- Blind proxy for the WebAdmin API: requests are forwarded to the backend WebAdmin server.
- OIDC authentication: the proxy validates the access tokens of incoming requests against the OpenID Connect provider.
- Extra claim validation: additional claims of the token can be required, and an optional scope validation is available.
- Restricted URLs: each client is limited to the URLs it is allowed to call, and denied URLs can be declared.
- Domain validation: users and domains a client may act on are checked, hardened against bypasses, with wildcards supported on the local part of email addresses in user endpoints.
- Authorized users: access can be restricted to a given list of users.
- Backchannel logout: sessions are ended when the OIDC provider sends a logout notification.
- Minimal observability: the proxy exposes basic health and metrics information.
- The configuration is advertised to clients, and self-service info endpoints let a user query their own access through the proxy.
- Multi-valued audiences are accepted in tokens, and `sid` is also supported in the userinfo response.
- Audit logging: the user and the client id are recorded with every log entry, and Logback JSON logging is bundled.
- Several access profiles (`allowed.urls`) can be set on a single client id (ISSUE-1231).
- Access profiles can include other profiles, including recursively, and a convenience builder for client configuration is available.
- Linagora access profiles (admin and support) are provided in the classpath, and the default templates are polished.
- Project documentation.

### Changed

- The project is built with JDK 25.
- Existing access profiles are updated.

### Fixed

- CORS handling is corrected.
- Users given in query parameters are now supported.
- Support profiles now allow the `/tasks` endpoint, so the task list is reachable (#2).
