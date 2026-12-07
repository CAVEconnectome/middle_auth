# Neuroglancer Auth

Authentication/authorization service to be used with Neuroglancer clients to connect to services such as a graph server that operate on the data being viewed. Uses OAuth2 to perform authentication on Google accounts. Constructs a key for the client which is also stored in redis. This key should be sent along with every request to a connected service requiring authentication using the Authorization header.

curl "https://neuroglancer-auth.seunglab.org/test" -H "Authorization: INSERT_TOKEN"

The services requiring auth should respond with a 401 error when the provided token is missing from the request or missing from redis. This will inform the client that it needs to re-authenticate.

If the token is valid but the user is not authorized, the service should respond with a 403.

# Authorization model

### user

Users are assigned a unique user_id and associated with their google account when they login for the first time or when an super-admin creates there account using the admin panel. Super admin's have the right to create new groups, new datasets, and give groups permissions to datasets.

### Anonymizing a user without deleting their ID

After applying the database migration and deploying the updated service, a
different superadmin can call `POST /auth/api/v1/user/<id>/deactivate` over
HTTPS with their bearer token. Before calling it, verify the exact email and
profile using `GET /auth/api/v1/user/<id>` (email search is a substring search).
Do not use `DELETE /auth/api/v1/user/<id>`: that still hard-deletes the row.

The endpoint returns `200 OK` with the JSON string `"success"`. The old ID
remains, but its name, email, PI, creation time,
affiliations, custom name, grants, terms acceptances and credentials have been
cleared or replaced. Verify `deactivated: true` on the old ID. There is no
restore operation. Logging in with the former email creates a new ID with the
normal new-account defaults. Review deployment `DEFAULT_ADMINS` separately if
the address is configured there. Self-deactivation returns `403`, a missing or
service-account ID returns `404`, and owned service accounts return `409` with
no changes by default. To permanently delete all directly owned service accounts
and revoke their credentials in the same operation, send a JSON body of
`{"delete_service_accounts": true}` with `Content-Type: application/json`.
This can interrupt workflows that use those accounts. Omitting the option or
sending `false` never deletes service accounts.
If a directly owned service account itself owns another service account,
deactivation returns `409` before revoking any credentials. Resolve the
nested accounts before retrying.

This operation covers live middle-auth records, not data in other services,
logs, database history or backups. The retained ID can still be linked to
records held elsewhere; handle those copies under the applicable retention policy.

### group

Groups can be created ad hoc, and users can be assigned to be administrators of those groups. Group administrators can add or remove users from that group. Groups can be assigned arbitary string permissions to Datasets. "view" and "edit" are the most used permissions by CAVE services.

### dataset

Datasets are the top level data object that groups have permissions on. These strings are the unifying permissions model

### servicetable

Service tables are the mapping between the strings used by individual CAVE services to indicate different data objects and datasets.
Each servicetable entry has a "Service Name", a "Table Name", and a "dataset". In this way different services can have different namespaces for strings that segregate data that they control into different buckets. This servicetable then unifies those different namespaces into one "dataset".

For example, the PychunkedGraph has a set of BigTable 'tables' whose names are different than the materialization service, which used the "datastack" name to segregrate data. Entries for each Pychunkedgraph table string need to be entered with the "pychunkedgraph" service namespace and the 'dataset' they should be associated with.

### permission

These are the unique strings that users are allowed to have. "view", "edit" and "admin_view" are the default permissions, but it is extensible if services require more fine grain permisisons.

### tos

These are optional terms of service that are associated with each dataset. Users who have not signed the Terms of Service, will be required to do so before being granted permissions on that dataset.

### User Affiliation

This is an optional mapping of users to institutions with start and end dates, meant to allow credit for user actions to be associated with institutions.

### app

This is list of the neuroglancer deployments that this auth service "trusts", this is a security feature of neuroglancer meant to prevent users from being tricked into providing their data to an untrusted application. New deployments need to list the webpages that are allowed to forward requests to middle_auth.
# admininstrative interfaces

## https://{SERVER_ADDRESS}/auth/admin/index.html
This is the original admin interface which has customized views and forms for editing permissions on datasets, groups, users and TOS. 

## https://{SERVER_ADDRESS}/sticky_auth/flask_admin/

This is an out of the box flask_admin site for editing all the data in the database auth model, it has no customizations to make searching or editing models easy, but it is complete. Currently TableMapping is only editable in this interface.

## Moving staging off `vSCIM20`

This staging-only branch expects `flask db current` (run from the `vSCIM20`
deployment with `FLASK_APP=run.py`) to report `a1b2c3d4e5f6`. Stop if it
reports anything else and inspect the database before proceeding. Back up the
database and test the upgrade on a clone with separate Redis first.

The normal startup upgrade advances to `b8f3c04d927a`, removing the SCIM ID
and external ID columns and indexes from user, group, and dataset, then
to `c5e7a194d2bf`, adding `user.deactivated`. Verify the latter revision with
`flask db current` before testing deactivation on a disposable account.
The SCIM identity values are not recoverable through Alembic downgrade; restore
the pre-upgrade database backup if staging needs to return to `vSCIM20`.
Do not merge this branch into master or point a master image at this database:
the resulting schema matches the deactivation branch, but the migration
histories differ.

# deploying a new version

To trigger a new release of this package and increment the version number, please use bumpversion. If not installed use `pip install bumpversion`.
To create a new release bumping the patch version, commit all your changes and then run

```
bumpversion patch && git push && git push --tags
```

which will increment the version and push those changes and the created tags to github.
