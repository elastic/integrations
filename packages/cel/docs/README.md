# CEL Custom API input integration

The Common Expression Language (CEL) custom API input integration is used to ingest data from custom HTTP and local file-system APIs that do not currently have an existing integration.

The input itself supports making both HTTP requests and file-system read operations, and keeping running and persistent state on information from the last collected events. The input performs [Common Expression Language](https://opensource.google.com/projects/cel) expression evaluation with a [set of standard extensions](https://www.elastic.co/guide/en/beats/filebeat/current/filebeat-input-cel.html#_cel_extension_libraries) to both obtain input data from the API and then process the data into events that are published to Elasticsearch.

## Configuration

The full documentation for the input are currently available [here](https://www.elastic.co/guide/en/beats/filebeat/current/filebeat-input-cel.html).

The most commonly used configuration options are available on the main integration page, while more advanced and customizable options currently resides under the "Advanced options" part of the integration settings page.

Configuration is split into two main parts: Program and State, with an associated named Resource.

The program is a CEL program that will obtain data from the API either by an HTTP request or a local file-system read operation, and then transform the data into a set of events and cursor states. The CEL environment that the program is run in is provided with an HTTP client that has been set-up with the user-specified authentication, proxy, rate limit and other options, and with a set of user-defined regular expressions that are available to use during execution.

The state is passed into the program on start of execution and may contain configuration details not included in the standard set of options. The CEL program return value will be the state used during the next cycle of CEL execution, and will include the events to be published to Elasticsearch and then removed from the state. State values in general will not persist over restarts, but it may contain a cursor that is persisted. The cursor part of state is used when there is a need to keep long-lived state that will persist over restarts.

The named resource is a string value that the CEL program can use to identify the location of the API and will usually either be a URL or a file path. It is included in the state as the `state.url`. CEL programs are not required to make use of this configuration, but its presence is required in the configuration.

## JWT authentication

The input can sign a JWT with a private key and use it to authenticate to an API. The JWT settings are under "Advanced options" and need Elastic Agent 9.5.8 or later in the 9.5 series, or 9.6.1 or later. Elastic Agent 9.6.0 does not have this feature. Set **JWT Auth Mode** to turn the feature on. JWT authentication is used only if Basic, Digest and Token authentication are not set, and it takes precedence over OAuth2.

There are three modes:

- **Direct**: the signed JWT is the bearer token, and no token request is made. Snowflake key-pair authentication works this way.
- **Grant**: the signed JWT is exchanged for an access token at **JWT Token URL** with the OAuth2 JWT bearer grant. DocuSign works this way.
- **Client assertion**: the signed JWT authenticates the client to **JWT Token URL**, and a token is requested with the client credentials grant. Okta service apps work this way.

In all modes **JWT Private Key** and **JWT Claims** are required, and `iss` must be in the claims. The input sets the `iat` and `exp` claims itself, so do not include them. The first token is requested when the input starts, so a bad key or an unreachable token URL stops the input from starting. Tokens are renewed when they expire. The private key can be unencrypted PKCS#8, PKCS#1 RSA or SEC 1 EC, or an encrypted PKCS#8 key with its passphrase in **JWT Private Key Passphrase**. Keys that use the older PEM encryption (a `DEK-Info` header) must be converted to PKCS#8 first.

In top-level string claim values, `%{public_key_sha256}` is replaced by the fingerprint of the public key. Snowflake needs this in the `iss` claim.

### Snowflake

Use direct mode. Set the claims, replacing `MYORG-MYACCOUNT` and `MYUSER`:

```yaml
iss: MYORG-MYACCOUNT.MYUSER.%{public_key_sha256}
sub: MYORG-MYACCOUNT.MYUSER
```

The account and user names must be in upper case. In the account identifier, replace `.` with `-`, and do not include the region of an account locator. The user is the `LOGIN_NAME` of the Snowflake user, not its `NAME`. Snowflake can reject other values with the general error `390144`, "JWT token is invalid". The public key must be set on the Snowflake user with `ALTER USER ... SET RSA_PUBLIC_KEY`, and its fingerprint in `RSA_PUBLIC_KEY_FP`, shown by `DESCRIBE USER`, must match.

Snowflake's REST API rejects a request that has no `Accept` header, with error `391902`, and the input does not add one. Set **Request Headers**:

```yaml
"Accept": ["application/json"]
```

The `X-Snowflake-Authorization-Token-Type` header with the value `KEYPAIR_JWT` is optional, because Snowflake infers the token type. To send it, add `"X-Snowflake-Authorization-Token-Type": ["KEYPAIR_JWT"]` to **Request Headers**.

The default JWT lifetime in direct mode is 59 minutes, because Snowflake accepts at most one hour. Direct mode has no correction for a local clock that is wrong.

### DocuSign

Use grant mode. Set **JWT Token URL** to `https://account.docusign.com/oauth/token` and the claims to:

```yaml
iss: <integration key>
sub: <user ID>
aud: account.docusign.com
scope: signature impersonation
```

For the DocuSign developer environment, use `https://account-d.docusign.com/oauth/token` as the token URL and `account-d.docusign.com` as `aud`. The user must have given consent for the `signature impersonation` scope. In grant mode the scope is set with the `scope` claim, not with **JWT Scopes**.

### Notes

- In grant and client assertion modes, the client secret, the signed assertion and the returned access token are written to the request trace log when **Enable request tracing** is on.
- If the token URL rejects an assertion with `invalid_grant` and the server's clock differs from the local clock by no more than a day, grant and client assertion modes sign again with the server's time and retry once.
