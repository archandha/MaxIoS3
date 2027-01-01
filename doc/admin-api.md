# Admin API — User Management

MaxIOs3 exposes a minimal REST API for managing user accounts without requiring
direct database access. All endpoints live under `/minio/v1/admin/`.

---

## Authentication

Every request must be signed with **AWS Signature Version 4** using the
credentials of a user whose `userId` is `"admin"`. Any other valid user receives
a `403 AccessDenied` response, unless a policy makes them a
[partial administrator](#partial-administrators). Users can always manage
[their own access keys](#own-access-keys).

The first administrator comes from the configuration, or is generated on the
first start, see [Administrator](configuration.md#administrator).

---

## Endpoints

### List users

```
GET /minio/v1/admin/listusers
```

Returns all user accounts as a JSON object keyed by `accessKey`.

**Response `200 OK`:**

```json
{
  "alice": {
    "status": "enabled",
    "readOnly": false,
    "userId": "alice",
    "createdAt": "2026-04-09T10:00:00Z",
    "expiresAt": null,
    "lastUsedAt": "2026-12-31T08:15:00Z"
  },
  "bob": {
    "status": "disabled",
    "readOnly": true,
    "userId": "bob",
    "createdAt": "2026-04-01T08:00:00Z",
    "expiresAt": "2027-01-31T00:00:00Z",
    "lastUsedAt": null
  }
}
```

The `status` is `enabled`, `disabled` or `expired`. `lastUsedAt` is the last
request with a valid signature, accurate to five minutes, and `null` for a key
that was not used since the server records it.

`createdBy` is the access key that created this one, `secretChangedAt` and
`secretChangedBy` tell when and with which key its secret was last replaced. They
are `null` for what happened before the server recorded it or comes from the
configuration. Users and partial administrators only see the names of keys that
are in their list.

Secret keys are **not** returned. There is no endpoint that reads a secret back
out of the server; a secret that has been lost is replaced by calling `adduser`
again for the same `accessKey`.

---

### Add or replace a user

```
PUT /minio/v1/admin/adduser?accessKey=<access-key>
Content-Type: application/json
```

Creates a new user or replaces an existing one. If the `accessKey` already
exists its `secretKey` and `userId` are overwritten; whether it is enabled and
its creation date stay as they are.

**Query parameters:**

| Parameter   | Required | Description                      |
| ----------- | -------- | -------------------------------- |
| `accessKey` | yes      | The access key for the new user: up to 128 letters, digits and `+ = . @ _ -` |

**Request body:**

```json
{
  "secretKey": "the-secret-key",
  "userId": "alice",
  "readOnly": false
}
```

The `secretKey` needs at least 8 characters. For the `userId`, the same
characters are allowed as for the `accessKey`.

`readOnly` is optional. A read-only key can do everything its user may do with
`GET` and `HEAD` requests, and use S3 Select, but change nothing. This includes
the admin API: with the `userId` `admin` it can list the users. It only takes
rights away; what the user may read is still up to ownership and bucket
policies. So a user can have a normal key and another one for a backup:

```json
{"secretKey": "another-secret", "userId": "alice", "readOnly": true}
```

`expiresAt` is optional, a time such as `"2027-01-31T00:00:00Z"`. From then on
the key is refused, and so are URLs that were presigned with it. It is not
removed, so that the buckets of the user stay where they are. Without
`expiresAt`, an existing key keeps its date; `null` removes it.

Without `readOnly`, a new key is a normal one, and an existing key keeps its
restriction, so that changing the secret does not lift it. Unknown fields are
refused.

**Response `200 OK`** (empty body on success)

**Error responses:**

| Status | Code              | Cause                              |
| ------ | ----------------- | ---------------------------------- |
| 400    | `InvalidArgument` | Missing `accessKey` parameter      |
| 400    | `InvalidArgument` | Malformed or missing JSON body     |
| 400    | `InvalidArgument` | Invalid name, or the secret is too short |
| 403    | `AccessDenied`    | Caller is not an admin             |
| 409    | `InvalidRequest`  | No administrator would be left, see [Security notes](#security-notes) |

---

### Remove a user

```
DELETE /minio/v1/admin/removeuser?accessKey=<access-key>
```

Permanently deletes the access key. What the user owns stays: if this was the
last key with its `userId`, the buckets fall to the administrators, who can
[hand them over](#change-the-owner-of-a-bucket). A new user with the same
`userId` would get them back.

**Query parameters:**

| Parameter   | Required | Description                   |
| ----------- | -------- | ----------------------------- |
| `accessKey` | yes      | Access key of the user to remove |

**Response `204 No Content`** (empty body on success)

**Error responses:**

| Status | Code              | Cause                              |
| ------ | ----------------- | ---------------------------------- |
| 400    | `InvalidArgument` | Missing `accessKey` parameter      |
| 403    | `AccessDenied`    | Caller is not an admin             |
| 404    | `NoSuchUser`      | There is no such access key        |
| 409    | `InvalidRequest`  | No administrator would be left     |

---

### Enable or disable a user

```
PUT /minio/v1/admin/setuserinfo?accessKey=<access-key>&status=enabled|disabled
PUT /minio/v1/admin/setuserinfo?userId=<user-id>&status=disabled
```

With a `userId`, all access keys of the user are disabled at once and returned as
`{"disabled": ["…"]}`. There is no way to enable them together, because some may
not be theirs, see [A leaked access key](#a-leaked-access-key).

Toggles the `is_active` flag on a user account. A disabled user's credentials
are rejected at the authentication layer — all S3 requests return `403
AccessDenied`.

**Query parameters:**

| Parameter   | Required | Description                            |
| ----------- | -------- | -------------------------------------- |
| `accessKey` | either   | Access key to update                   |
| `userId`    | or       | User whose keys are all disabled       |
| `status`    | yes      | `enabled` or `disabled`                |

**Response `200 OK`** (empty body on success)

**Error responses:**

| Status | Code              | Cause                                      |
| ------ | ----------------- | ------------------------------------------ |
| 400    | `InvalidArgument` | Missing `accessKey` or `status` parameter  |
| 400    | `InvalidArgument` | `status` is not `enabled` or `disabled`    |
| 403    | `AccessDenied`    | Caller is not an admin                     |
| 404    | `NoSuchUser`      | There is no such access key                |
| 409    | `InvalidRequest`  | No administrator would be left             |

---

### List all buckets

```
GET /minio/v1/admin/listbuckets
```

Returns all buckets with their owners, while the S3 operation `ListBuckets` only
returns those of the caller.

**Response `200 OK`:**

```json
{
  "photos": {
    "owner": "alice",
    "orphaned": false,
    "createdAt": "2026-04-09T10:00:00Z"
  }
}
```

`orphaned` buckets belong to the administrators, because their owner has no
access key left or was never recorded (`"owner": null`).

---

### Change the owner of a bucket

```
PUT /minio/v1/admin/setbucketowner?bucket=<bucket>&userId=<user-id>
```

Hands a bucket and everything in it over to another user. The former owner loses
access at once, unless the bucket policy allows it.

The policy stays as it is, and what it allowed to others is still allowed. A
`Deny` for the new owner applies as well, but they can always change the policy.

**Query parameters:**

| Parameter | Required | Description                                     |
| --------- | -------- | ----------------------------------------------- |
| `bucket`  | yes      | The name of the bucket                          |
| `userId`  | yes      | The new owner, who needs at least one access key |

**Response `200 OK`** (empty body on success)

**Error responses:**

| Status | Code              | Cause                                      |
| ------ | ----------------- | ------------------------------------------ |
| 400    | `InvalidArgument` | Missing `bucket` or `userId` parameter     |
| 403    | `AccessDenied`    | Caller is not an admin                     |
| 404    | `NoSuchUser`      | No access key has this `userId`            |
| 404    | `NoSuchBucket`    | There is no such bucket                    |

---

## Policies of users and groups

By default, users can create buckets, do everything in their own ones and nothing
in those of others, unless a bucket policy allows it. Policies of users and groups
change that. They look like bucket policies, but without a `Principal`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::reports", "arn:aws:s3:::reports/*"]
    },
    { "Effect": "Deny", "Action": "s3:CreateBucket", "Resource": "*" }
  ]
}
```

| Request | Effect |
| ------- | ------ |
| `GET /minio/v1/admin/userpolicy?userId=U` | Returns `{"policy": …, "groups": […]}` |
| `PUT /minio/v1/admin/userpolicy?userId=U` | Sets the policy in the body |
| `DELETE /minio/v1/admin/userpolicy?userId=U` | Removes the policy |
| `GET /minio/v1/admin/listgroups` | Returns `{"<name>": {"members": […], "policy": …}}` |
| `PUT /minio/v1/admin/setgroup?name=G` | Creates or replaces a group: `{"members": ["alice"], "policy": …}` |
| `DELETE /minio/v1/admin/removegroup?name=G` | Removes a group |

- The policy of the user, those of all their groups and the bucket policy count
  together. A `Deny` in any of them wins, also for the owner of a bucket. An
  `Allow` in any of them is enough. If none says anything, the owner has access.
- An action has to start with `s3:` or `admin:`, or be `user:ManageKeys`. To deny an action that this server
  does not check is refused, because it would have no effect.
- Requests without a signature have no user, so only the bucket policy counts.
- `ListBuckets` still only returns the buckets a user owns. To deny
  `s3:ListAllMyBuckets` forbids it.
- Policies do not apply to administrators (`userId` `admin`).
- A policy stays when the last key of the user is removed, like the buckets. It
  applies again if the user gets a new key.

### Partial administrators

These actions allow a user a part of the administration:

| Action | Resource | Request |
| ------ | -------- | ------- |
| `admin:ListUsers` | `arn:aws:iam:::user/<userId>` | `listusers`, which leaves out the others |
| `admin:CreateUser` | `arn:aws:iam:::user/<userId>` | `adduser` |
| `admin:DeleteUser` | `arn:aws:iam:::user/<userId>` | `removeuser` |
| `admin:EnableUser`, `admin:DisableUser` | `arn:aws:iam:::user/<userId>` | `setuserinfo` |
| `admin:ListBuckets` | `arn:aws:s3:::<bucket>` | `listbuckets`, which leaves out the others |
| `admin:SetBucketOwner` | `arn:aws:s3:::<bucket>` | `setbucketowner` |

Only full administrators can change policies and groups, or the keys of anybody
who has one of these permissions. Still, choose the resources with care: with
`admin:CreateUser` somebody can create a key for each of these users and use their
data, and with `admin:SetBucketOwner` they can take over the buckets.

---

## Usage and limits

| Request | Effect |
| ------- | ------ |
| `GET /minio/v1/admin/usage` | What each user stores, and their limits |
| `PUT /minio/v1/admin/setlimits?userId=U` | Sets the limits: `{"maxBytes": 10737418240, "maxBuckets": 5}` |
| `GET /minio/v1/user/usage` | The same for the user who asks |

```json
{
  "alice": { "buckets": 2, "objects": 1500, "bytes": 734003200, "maxBytes": 10737418240, "maxBuckets": 5 }
}
```

- The limits are replaced as a whole. A limit that is `null` or left out does not
  apply, so `{}` removes both.
- What is in a bucket counts for its owner, whoever has written it. That includes
  the parts of unfinished uploads, until these are completed or aborted.
- An upload that does not fit is refused with `403 QuotaExceeded`, another bucket
  with `400 TooManyBuckets`. Nothing is removed if a limit is set below what is
  there already, but the user can only delete or replace objects then, not add
  any.
- An object that replaces another one only needs room for the difference. A part
  of an upload and an archive that is unpacked always need their whole size.
- A part needs a `Content-Length` if the owner of the bucket has a limit.
- Handing a bucket over with `setbucketowner` does not check the limits.
- Limits do not apply to administrators, and only full ones can set them.
- With several servers on one database, uploads at the same time can exceed the
  limit slightly, because each server only knows of its own ones.

---

## Own access keys

Every user can manage their own access keys at `/minio/v1/user/keys`, signed with
one of them:

| Request | Body | Effect |
| ------- | ---- | ------ |
| `GET /minio/v1/user/keys` | | Lists the keys like `listusers` |
| `POST /minio/v1/user/keys` | `{"readOnly": true, "expiresAt": "2027-01-31T00:00:00Z"}`, both optional | Creates a key |
| `PUT /minio/v1/user/keys?accessKey=X` | `{"secretKey": "the-new-secret"}` or nothing | Changes the secret of a key |
| `DELETE /minio/v1/user/keys?accessKey=X` | | Removes a key |

Creating a key returns it with its secret, which is not shown again. The same
goes for a changed secret, unless the request contains it:

```json
{
  "accessKey": "MX0F3A5C7E9B1D2F4A6C",
  "secretKey": "4f0c…",
  "readOnly": true,
  "expiresAt": "2027-01-31T00:00:00Z"
}
```

- With a read-only or temporary key, only listing is possible. Otherwise it could
  be used to make one without the restriction.
- To keep a user or a group from managing their own keys, for example the account
  of an application, deny the action `user:ManageKeys` in
  [their policy](#policies-of-users-and-groups). A `Condition` can also limit it
  to an internal network.
- A key cannot remove itself, so that one is always left.
- A user can have 20 keys. An administrator can add more.
- The keys of other users are answered with `404`, as if they did not exist.

---

## A leaked access key

To disable only the leaked key is not enough. With a normal key, somebody can
create further keys of the same user and change the secrets of the others.

1. Disable all keys of the user:
   `PUT /minio/v1/admin/setuserinfo?userId=<user-id>&status=disabled`
2. Look at `listusers`: `createdBy` and `secretChangedBy` show what was done with
   the leaked key, `lastUsedAt` when each key was in use.
3. Check the policies of the user's buckets. Whoever had the key could also have
   allowed access to others, or to everybody.
4. Give the user a new key with `adduser` and the same `userId`, and remove the
   old ones. Buckets, policies and limits belong to the user and stay.

If it was the key of an administrator, every user may be affected. The keys of
administrators cannot be disabled all at once, because nobody would be left:

1. Create a new administrator key with `adduser` and go on with that one only.
2. Remove all other keys with the `userId` `admin`, including the one from the
   configuration, and change that in the configuration as well.
3. Check `listusers`, `listgroups`, the policies of the users and the owners in
   `listbuckets`. The server log has all changes with the key that made them.

To limit the damage beforehand, give applications read-only keys, keys with an
expiry date, or deny them `user:ManageKeys`. None of these can create others.

---

## Example: curl with SigV4 signing

The easiest way to call the admin API from the command line is via the `aws`
CLI's `--endpoint-url` flag and `s3api` (which handles signing automatically)
or via a tool such as [`awscurl`](https://github.com/okigan/awscurl).

```bash
export AWS_ACCESS_KEY_ID=<access key of an administrator>
export AWS_SECRET_ACCESS_KEY=<its secret key>
export AWS_DEFAULT_REGION=us-east-1
BASE=http://localhost:3000

# Add a user
awscurl --service s3 -X PUT \
  "$BASE/minio/v1/admin/adduser?accessKey=alice" \
  -H "Content-Type: application/json" \
  -d '{"secretKey":"s3cr3t-of-alice","userId":"alice"}'

# List all users
awscurl --service s3 "$BASE/minio/v1/admin/listusers"

# Disable a user
awscurl --service s3 -X PUT \
  "$BASE/minio/v1/admin/setuserinfo?accessKey=alice&status=disabled"

# Remove a user
awscurl --service s3 -X DELETE \
  "$BASE/minio/v1/admin/removeuser?accessKey=alice"
```

---

## Integration with external tools

Because the endpoints use standard SigV4 authentication and plain JSON bodies
they work with any HTTP client that supports AWS request signing:

| Tool | How to use |
| ---- | ---------- |
| **HashiCorp Vault** AWS secrets engine | Point the engine at the MaxIOs3 endpoint; Vault calls `adduser` / `removeuser` to vend and revoke short-lived credentials |
| **Kubernetes External Secrets** | Use the AWS provider with a custom endpoint URL pointing at MaxIOs3 |
| **`awscurl`** | See example above |
| **boto3 / aws-sdk-go** | Use a custom endpoint URL and call `PUT`/`DELETE`/`GET` directly with the standard signing middleware |

---

## Security notes

- Only users with `userId == "admin"` can call these endpoints. There is
  currently no fine-grained role model — admin is all-or-nothing.
- The `userId` is what buckets belong to and what bucket policies name as the
  principal, for example `arn:aws:iam:::user/alice`. Access keys with the same
  `userId` are the same user, which allows changing keys. Give different people
  different ids.
- A change that would leave no administrator with an enabled, normal key without
  an expiry is refused. To replace the last one, add another first.
- Every change is logged with the access key of the administrator who made it, at
  the level `info`.
- Secret keys are never returned by the API. In the database they are encrypted
  if a [master key](configuration.md#master-key) is configured, and in plain
  text otherwise.
- `adduser` carries the new secret in the request body, readable for anybody on
  the way, so run the admin API over TLS. The body is compared with the signed
  `x-amz-content-sha256`, unless that is `UNSIGNED-PAYLOAD`.
