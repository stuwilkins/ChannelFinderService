Configuration
=============

Configuration is performed primarily through the application.properties file.
Default configuration is `built in <https://github.com/ChannelFinder/ChannelFinder-SpringBoot/tree/master/src/main/resources>`_,
which may be suitable for initial testing and evaluation.
This may be overridden when starting the service.  eg. ::

    java -jar ChannelFinder-4.7.0.jar -Dspring.config.location=file:./application.properties

application.properties
----------------------

The following describe valid keys in an application.properties.


Server
^^^^^^

HTTP Config
"""""""""""
    server.port - HTTPS port for Channel Finder API

    server.http.enable - true/false to toggle HTTP access

    server.http.port - HTTP port for Channel Finder API

SSL Config
""""""""""

    server.ssl.key-store - Path to SSL keystore file


LDAP Client
^^^^^^^^^^^

.. _conf-embedded_ldap.enabled:

embedded_ldap.enabled
"""""""""""""""""""""

When **true** use :ref:`ldap-embedded`.

.. _conf-embedded_ldap.urls:

embedded_ldap.urls
""""""""""""""""""

TODO

.. _conf-admin-groups:

.. _conf-channel-groups:

.. _conf-property-groups:

.. _conf-tag-groups:

Role Mapping
^^^^^^^^^^^^

Comma ',' separated lists of LDAP group names. ::

    admin-groups=cf-admins,sys-admins,ADMIN
    channel-groups=cf-channels,USER
    property-groups=cf-properties,USER
    tag-groups=cf-tags,USER

.. _ldap-embedded:

Embedded LDAP Server
^^^^^^^^^^^^^^^^^^^^

When :ref:`conf-embedded_ldap.enabled` is **true**,
An LDAP server is run by the channelfinder service process and is initially populated
with entries read from the file referenced by :ref:`conf-embedded_ldap.urls`.

Elastic Search
^^^^^^^^^^^^^^

HTTP Config
"""""""""""
    elasticsearch.host_urls - Comma-separated list of URLs for the Elasticsearch hosts. All hosts listed here must belong to the same Elasticsearch cluster.

    elasticsearch.query.size - Maximum size of elasticsearch queries. WARNING this property is used to update elastic maxResultWindow size. UPDATE  with care.

    elasticsearch.create.indices - true/false to enable Channel Finder to automatically create elastic search indicies

SSL Config
""""""""""

    server.ssl.key-store - Path to SSL keystore file

Archiver Appliance Processor Configuration
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

See :ref:`_aa_processor_config`.

Metrics
^^^^^^^

See :ref:`_metrics`.

.. _oauth2-oidc:

OAuth2 / OIDC
^^^^^^^^^^^^^

ChannelFinder can authenticate API clients with OAuth2 bearer JWTs and the
bundled static admin UI with the OIDC authorization-code flow. Both features
are off by default and are independent of each other; either, both, or
neither may be enabled alongside the legacy LDAP / embedded-LDAP / demo
providers. Authorities resolved from JWT/OIDC claims are upper-cased and
prefixed (``ROLE_CF-ADMINS`` etc.), matching the strings consumed by
:ref:`conf-admin-groups`, :ref:`conf-channel-groups`,
:ref:`conf-property-groups` and :ref:`conf-tag-groups` — no service-layer
configuration changes are required.

Resource Server (Bearer JWT)
""""""""""""""""""""""""""""

Set ``oauth2.resourceserver.enabled=true`` and supply *either*
``spring.security.oauth2.resourceserver.jwt.issuer-uri`` *or*
``spring.security.oauth2.resourceserver.jwt.jwk-set-uri``. Declaring an empty
value for one of these keys triggers a Spring Boot auto-config failure, so
leave them commented out when the feature is disabled.

::

    oauth2.resourceserver.enabled=true
    spring.security.oauth2.resourceserver.jwt.issuer-uri=https://login.microsoftonline.com/<tenant-id>/v2.0
    spring.security.oauth2.resourceserver.jwt.authorities-claim-name=roles
    spring.security.oauth2.resourceserver.jwt.authority-prefix=ROLE_
    oauth2.resourceserver.required-audience=api://<api-client-id>

``authorities-claim-name`` selects the JWT claim used to derive Spring
authorities. Each value is upper-cased (``Locale.ROOT``) and prefixed with
``authority-prefix`` — so a token carrying ``"roles": ["cf-admins"]`` yields
the authority ``ROLE_CF-ADMINS``.

``oauth2.resourceserver.required-audience`` is **optional but strongly
recommended**: when blank, any token signed by the configured issuer is
accepted. Setting it constrains acceptance to tokens whose ``aud`` claim
contains the supplied value.

OIDC Login (Browser UI)
"""""""""""""""""""""""

Set ``oauth2.login.enabled=true`` to wrap requests to ``/`` in an OIDC
authorization-code flow. The browser session cookie then authenticates the
UI's same-origin REST calls; there is no token-bridge endpoint.

::

    oauth2.login.enabled=true
    spring.security.oauth2.client.registration.cf-oidc.client-id=<client-id>
    spring.security.oauth2.client.registration.cf-oidc.client-secret=<client-secret>
    spring.security.oauth2.client.registration.cf-oidc.scope=openid,profile,email
    spring.security.oauth2.client.registration.cf-oidc.redirect-uri={baseUrl}/login/oauth2/code/{registrationId}
    spring.security.oauth2.client.provider.cf-oidc.issuer-uri=https://login.microsoftonline.com/<tenant-id>/v2.0
    oauth2.oidc.roles-claim=roles

The registration id is fixed as ``cf-oidc``; configure the IdP's redirect URI
accordingly: ``{baseUrl}/login/oauth2/code/cf-oidc``.
``oauth2.oidc.roles-claim`` selects the claim consulted by the OIDC
authorities mapper — use ``roles`` for Azure AD App Roles, or ``groups`` for
raw group membership (Azure AD emits group object IDs there, not display
names). The UI calls ``GET /ui/me`` after load to render a "Signed in as
<name>" / sign-in link in the header; this endpoint is only registered when
``oauth2.login.enabled=true`` and returns 401 to unauthenticated callers.

Logout is local-only: ``POST /logout`` clears the Spring session but does
not perform RP-initiated logout against the IdP.

Anonymous GET Access
""""""""""""""""""""

``security.permit-anonymous-get=true`` (default) preserves legacy behavior:
GET endpoints bypass the security filter chain entirely, so search and read
APIs remain anonymous. Setting it to ``false`` routes every request —
including read GETs — through the chain so they require authentication
under whichever provider is enabled. The toggle is independent of OAuth2;
it applies equally to LDAP/demo-only deployments.

Azure AD Walkthrough
""""""""""""""""""""

1. **App registration** — In *Microsoft Entra ID > App registrations >
   New registration*, create one registration per surface (one for the API,
   one for the UI is recommended; a single registration also works).
2. **Expose an API** — On the API registration, *Expose an API > Set
   Application ID URI* (e.g. ``api://<api-client-id>``). Add at least one
   scope (e.g. ``user_impersonation``). The Application ID URI is the value
   for ``oauth2.resourceserver.required-audience``.
3. **App Roles** — On the API registration, *App roles > Create app role*,
   one per group name listed in ``admin-groups`` / ``channel-groups`` /
   ``property-groups`` / ``tag-groups`` (display name is free-form; the
   *Value* field is what lands in the ``roles`` claim, and must match the
   ChannelFinder group name — typically lower-cased, e.g. ``cf-admins``).
4. **Assign users / groups** — In *Enterprise applications > <your API> >
   Users and groups*, assign the App Roles to the desired principals.
5. **UI client** — On the UI registration, *Authentication > Add platform >
   Web*, set redirect URI to ``{baseUrl}/login/oauth2/code/cf-oidc``. Under
   *Certificates & secrets*, create a client secret. Under *API permissions*,
   grant the API scope from step 2 (and ``openid``, ``profile``, ``email``)
   and admin-consent.
6. **Properties** — Copy *Directory (tenant) ID* into the ``issuer-uri``
   values, the UI client id into
   ``spring.security.oauth2.client.registration.cf-oidc.client-id``, and the
   secret into ``...client-secret``.

Troubleshooting
"""""""""""""""

- *401 from API with valid token* — confirm the token's ``aud`` matches
  ``oauth2.resourceserver.required-audience`` exactly. Decode the JWT at
  https://jwt.ms; the ``aud`` should be the API Application ID URI, not the
  UI client id.
- *Authenticated but no permissions* — the ``roles`` claim is missing or
  empty. App Roles only appear in tokens after a user/group has been
  assigned the role under *Enterprise applications*.
- *Login loop in the UI* — usually a redirect-URI mismatch. The
  registration id ``cf-oidc`` is hard-coded, so the IdP redirect URI must
  end in ``/login/oauth2/code/cf-oidc``.
- *Spring Boot fails to start with auto-config error* — an
  ``oauth2.*.enabled`` flag is ``true`` but the corresponding
  ``spring.security.oauth2.*`` keys are missing or empty. Comment them out
  or supply real values.


EPICS PV Access Server
----------------------

ChannelFinder provides an EPICS PV Access Server to access the api through pvAccess.
There are a number of options that can be set such EPICS_PVA_ADDR_LIST. To see the
full list go to `PVASettings javadoc <https://javadoc.io/doc/org.phoebus/core-pva/latest/org/epics/pva/PVASettings.html>`_.

Since it is common to run ChannelFinder inside a docker container which by default does not support IPv6 you may have
error messages in the logs about launching the EPICS PV Access service. If you only wish to have the EPICS Service available on
IPv4 you can set the environment variable

    EPICS_PVAS_INTF_ADDR_LIST="0.0.0.0"

Or to not have the EPICS PV Access Server listen, then:

    EPICS_PVAS_INTF_ADDR_LIST="0.0.0.0"
