.. SPDX-FileCopyrightText: 2009- European Centre for Medium-Range Weather Forecasts (ECMWF)
.. SPDX-License-Identifier: Apache-2.0

.. index::
   single: OpenID Connect (cookbook)
   single: OIDC (cookbook)
   single: Bearer token (cookbook)

.. _how_to_delegate_suite_execution_with_oidc_roles:

How to delegate suite execution with OIDC roles?
************************************************

This recipe shows how to let users of an OpenID Connect (OIDC) provider, such as Keycloak, run suites on an ecFlow
server that speaks HTTP, and how to delegate the execution of a suite to a group of those users.

The ecFlow server **verifies the OIDC bearer token itself**, in-server, and takes the user name from the token's
*verified* claims. Nothing needs to sit in front of the server to authenticate: there is no trusted edge and no
``X-Auth-*`` request header to forge. The verified user name is what the server's authorisation then uses, through the
:ref:`whitelist file <ecflow_white_list_file>` or a :ref:`Permissions attribute <permissions_attribute>`.

Roles carried by the token are extracted by the verification code, but are **not** used to authorise anything: at
present, authorisation is keyed on the user name alone.

Enabling in-server OIDC verification
====================================

The server verifies bearer tokens only when an **issuer** and a **JWKS URI** are both set. They can be given either as
environment variables, when the server starts:

.. code-block:: shell

   export ECF_OIDC_ISSUER='http://keycloak:8080/realms/ecmwf'
   export ECF_OIDC_JWKS_URI='http://keycloak:8080/realms/ecmwf/protocol/openid-connect/certs'
   export ECF_OIDC_AUDIENCE='ecflow-server'        # optional; empty means the audience is not checked
   export ECF_OIDC_USERNAME_CLAIM='preferred_username'   # the default
   export ECF_OIDC_ROLES_CLAIM='realm_access.roles'      # the default

   ecflow_server --http --port 3141

or as settings of the :ref:`server configuration file <server_configuration_file>` ``<host>.<port>.ecf.cfg``:

.. code-block:: json

   {
     "version": 1,
     "ecflow": {
       "server": {
         "http": true,
         "oidc": {
           "issuer": "http://keycloak:8080/realms/ecmwf",
           "jwks_uri": "http://keycloak:8080/realms/ecmwf/protocol/openid-connect/certs",
           "audience": "ecflow-server",
           "username_claim": "preferred_username",
           "roles_claim": "realm_access.roles"
         }
       }
     }
   }

The settings, their environment variables and their ``/ecflow/server/oidc/*`` configuration paths are:

.. list-table::
   :header-rows: 1
   :widths: 30 30 40

   * - Setting
     - Environment variable
     - Configuration path
   * - issuer
     - ``ECF_OIDC_ISSUER``
     - ``/ecflow/server/oidc/issuer``
   * - jwks_uri
     - ``ECF_OIDC_JWKS_URI``
     - ``/ecflow/server/oidc/jwks_uri``
   * - audience
     - ``ECF_OIDC_AUDIENCE``
     - ``/ecflow/server/oidc/audience``
   * - username_claim
     - ``ECF_OIDC_USERNAME_CLAIM``
     - ``/ecflow/server/oidc/username_claim``
   * - roles_claim
     - ``ECF_OIDC_ROLES_CLAIM``
     - ``/ecflow/server/oidc/roles_claim``

- The **issuer** and the **JWKS URI** together enable verification; with either one unset, bearer tokens are refused.
  The JWKS URI is where the server fetches the realm's public keys, e.g. Keycloak's
  ``.../realms/<realm>/protocol/openid-connect/certs``.
- The **audience**, when set, is enforced: a token whose audience does not include it is refused. Leave it unset to
  skip the audience check.
- The **username claim** names the JWT claim that carries the user name; it defaults to Keycloak's
  ``preferred_username``.
- The **roles claim** is a dotted path to the array of roles in the JWT payload; it defaults to Keycloak's
  ``realm_access.roles``. The roles are read but, as noted above, not used for authorisation.

.. note::

   ``ecflow_server --http`` serves plain HTTP only and does not terminate TLS itself, so ``--ssl`` has no effect on
   the HTTP path. If HTTPS is required, put a TLS-terminating reverse proxy in front of the server; the server still
   verifies the bearer token itself, whether the request reaches it over HTTP or HTTPS.

How authentication works
========================

When in-server OIDC verification is enabled, a client authenticates by sending an OIDC access token as a bearer
credential:

.. code-block:: text

   Authorization: Bearer <access-token>

For every such request the server:

1. reads the token from the ``Authorization`` header, whose name and scheme are matched case-insensitively;
2. verifies the token's signature against the realm's JWKS, and its issuer, expiry and (when configured) audience;
3. takes the user name from the configured username claim, and treats the request as that **verified** user.

A token that cannot be verified is refused with ``401 Unauthorized``: an expired or wrongly-signed token, a token from
another issuer, a token for the wrong audience, or a bearer token presented when OIDC verification is not configured
at all. The server never falls back to any request header when a bearer token is presented.

When a request carries no usable ``Authorization`` header, the identity may instead come from the ``X-Auth-Username``
and ``X-Auth-Password`` request headers, or from the identity of the inbound command. Those paths exist for
compatibility with an external authenticating proxy and for child commands; they are **not** protected by OIDC
verification and should not be relied upon on their own.

Authorising the verified user
=============================

Once the user is verified, ecFlow authorises the request by the user name, exactly as for any other authenticated
client:

- With a :ref:`Permissions attribute <permissions_attribute>` in force, the verified user name is matched against the
  ``user`` entries of the attribute; the whitelist file is not used.
- Otherwise the verified user name is matched against the :ref:`whitelist file <ecflow_white_list_file>`
  (``ECF_LISTS``, or ``<host>.<port>.ecf.lists``), which grants read or write access.

The roles in the token take no part in this decision. To let a group run suites, list the group's members by their
**verified user name** in the whitelist file or in the Permissions attribute, as described below.

Configuring the clients
=======================

No client needs code changes. Each simply presents an OIDC access token over the connection.

- **Native** ``ecflow_client``: connect with ``--http`` (or ``--https`` when a TLS-terminating proxy sits in front of
  the server) and provide the bearer token through the token file (``.ecflowapirc``) or ``ECF_AUTHTOKENS``.
- **ecflow_ui**: add the server using the HTTPS connection method and supply the token, as for the
  :ref:`HTTPS setup <how_to_setup_ecflow_with_https_authentication>`.
- **Standalone REST** (``ecflow_http``): presents its own bearer token to the server, which verifies it like any
  other.

Example: delegating a suite to a group
======================================

Suppose the realm's ``ops`` group holds the operators ``ops1`` and ``ops2``, and its ``analysts`` group holds
``carol``. Each of them receives a token whose ``preferred_username`` claim is their user name.

To let the operators run the suite ``forecast`` while the analysts only read it, and keep ``admin`` as the
administrator, grant the group members their roles by user name in the server Permissions attribute
(``<host>.<port>.ecf.cfg``):

.. code-block:: json

   {"version": 1, "ecflow": {"server": {
     "permissions": [{"user": "admin",  "permissions": "rwxlops"},
                     {"user": "ops1",   "permissions": "rwx"},
                     {"user": "ops2",   "permissions": "rwx"},
                     {"user": "carol",  "permissions": "r"}]}}}

Because the operators hold ``x`` (execute), they can ``--begin``, ``--suspend``, ``--requeue`` and ``--force`` the
suites they are allowed to see, which is what running a suite amounts to. The analysts hold ``r`` only and can watch,
not drive, the suite.

Equivalently, without the Permissions attribute, name the users in the whitelist file to grant them read/write access,
and start the server with OIDC verification enabled as shown above:

.. code-block:: shell

   ecflow_server --http --port 3141

Then each user can act on the server with their token, for example:

.. code-block:: shell

   export ECF_PORT=3141
   export ECF_AUTHTOKENS=/etc/ecflow/tokens.json

   ecflow_client --http --ping
   ecflow_client --http --begin forecast

.. note::

   Delegating to a **group** is done by listing its members, not the group: the server authorises by the verified
   user name, and the token's roles — including the realm roles that name the group — are not consulted. When a
   group's membership changes, update the whitelist file or the Permissions attribute accordingly; the server
   re-reads neither automatically (the whitelist file can be reloaded with ``--reloadwsfile``).
