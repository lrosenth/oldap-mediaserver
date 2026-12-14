# OLDAP Media Server Deployment (Ansible)

By default this deploys the OLDAP media stack to:
- Host: `dhlab-iii.dhlab.unibas.ch`
- Domain: `media.oldap.org`
- Data root on VM: `/data/media`
- Compose root on VM: `/opt/oldap-mediaserver/compose`

The inventory also contains a separate test target:
- Host/domain: `media.home.org`
- Caddy listens on both `http://media.home.org` and `https://media.home.org`
- HTTPS uses Caddy's internal CA because the host has no public ACME/Let's Encrypt name

See the [SIPI migration and fallback guide](../docs/sipi-deployment.md) for the
current image selection and operational sequence.

## Home image-only updates

For an existing Home installation use `update-jena-home.yml` from this directory.
Set `IMAGE` to the published `lrosenth/oldap-mediahelper:vX.Y.Z@sha256:…` index
from the accepted release bundle. The playbook also accepts the original
digest-pinned Jena migration candidate for rollback.

```sh
ansible-playbook -i inventory.ini update-jena-home.yml -l media.home.org -K \
  -e "jena_mediahelper_image=$IMAGE"
```

Keep the API available during mobile worker drain. The playbook updates the
helper and its three workers, leaving SIPI, Caddy and installed credentials in
place. It restores the previous Compose file on activation failure.

## What gets deployed
- `lrosenth/oldap-mediahelper:<explicit tag from mediaserver/VERSION>`
- `lrosenth/sipi-2:<explicit version>` (or an explicit digest via `SIPI_IMAGE`)
- Cantaloupe only when `IIIF_BACKEND=cantaloupe` is explicitly selected
- `caddy:2.8`

Caddy exposes ports `80` and `443`.
For the default production target it requests Let's Encrypt certs for `media.oldap.org`.
For `media.home.org` it uses Caddy's internal CA instead.

## Files
- `inventory.ini`: target host and SSH user
- `group_vars/all.yml`: default deployment values
- `host_vars/media.home.org.yml`: test-server overrides for `media.home.org`
- `deploy-media.yml`: full deploy playbook
- `templates/`: rendered compose/env/Caddy files

## Prerequisites
On the control machine, install Ansible. On macOS this can be done with Homebrew:

```bash
brew update
brew install ansible
```

Install the Ansible collections used by the playbook:

```bash
ansible-galaxy collection install community.docker community.general
```

Check the local installation:

```bash
ansible --version
ansible-playbook --version
ansible-galaxy --version
```

Notes:
- Jinja2 is normally installed as part of the Ansible installation.
- Docker does not need to be installed locally for deployment. The playbook installs Docker on the remote host.
- For production, VPN access to the university network must be active.
- For `media.home.org`, the name must resolve from the control machine. If DNS does not provide it, add it to `/etc/hosts`.

Example `/etc/hosts` entry:

```text
192.168.x.y media.home.org
```

Replace `192.168.x.y` with the actual IP address of the test server.

## Preflight Checks

Check that Ansible parses the inventory:

```bash
cd ansible
ansible-inventory -i inventory.ini --graph
```

Check that the playbook syntax is valid:

```bash
ansible-playbook -i inventory.ini deploy-media.yml --syntax-check
```

Check SSH access to the test server:

```bash
ssh rosenth@media.home.org
```

Check sudo directly on the test server:

```bash
ssh media.home.org "sudo -v"
```

Check Ansible access to the test server. Because the inventory enables `become`, use `-K` so Ansible can ask for the remote sudo password:

```bash
ansible media.home.org -i inventory.ini -m ping -K -T 60
```

To test SSH only, without sudo/become:

```bash
ansible media.home.org -i inventory.ini -m ping -e ansible_become=false
```

If SSH works but Ansible fails while waiting for privilege escalation, rerun with verbose output:

```bash
ansible media.home.org -i inventory.ini -m ping -K -T 60 -vvvv
```

The test host pins `ansible_python_interpreter: /usr/bin/python3.14` in `host_vars/media.home.org.yml`. This avoids interpreter-discovery warnings.
The `-T 60` option gives the SSH/become prompt more time to answer; this is useful if sudo or PAM responds slowly.
For `media.home.org`, `host_vars/media.home.org.yml` also sets:

```yaml
ansible_become_exe: /usr/bin/sudo.ws
ansible_become_method: sudo
ansible_become_user: root
ansible_become_flags: "-H -S"
```

This uses Ubuntu's classic sudo implementation for Ansible privilege escalation and keeps sudo password input on stdin. This is needed on Ubuntu releases where `sudo` points to `sudo-rs`, whose prompt can confuse prompt-based automation.

Check that `sudo.ws` exists on the test server:

```bash
ssh media.home.org "command -v sudo.ws && sudo.ws -V | head -1"
```

## Deploy Production

```bash
make show-versions
make deploy-production
```

Run these commands from the repository root. `make deploy-production` derives
the mediahelper and legacy imageserver tags from their component `VERSION` files,
passes them as `oldap_mediahelper_tag` / `oldap_imageserver_tag`, selects SIPI
through the explicit `SIPI_IMAGE` value (`sipi_image`), and targets only the production group `mediaserver`,
currently `dhlab-iii.dhlab.unibas.ch`. Both the play host expression and an
Ansible inventory limit protect this production target explicitly.
`-K` prompts for the remote sudo password.

The production media CORS allowlist includes `app.oldap.org`,
`fasnacht.oldap.org`, and the public `fasnacht.digital` frontend. This is
separate from the API refresh-cookie origin policy: browser PDF rendering and
other direct media reads require CORS even though media authorization does not
use the API refresh cookie.

Both known deployment targets enable the additive `/media/v1` transport for
their next explicit deployment. No deployment is performed by the Step-11E
code change itself. Before that later rollout, the shared encrypted Vault must
contain a distinct `oldap_mobile_media_service_jwt_secret`, and the same value
must be supplied to the oldap-api runtime as
`OLDAP_MOBILE_MEDIA_SERVICE_JWT_SECRET`. The playbook fails before changing the
host when the media feature is enabled and that value is absent, too short, or
reused for another token purpose. An explicit rollback does not require a
not-yet-provisioned mobile-media secret because it starts neither the route nor
the worker. The API runtime also requires its configured
`OLDAP_MOBILE_MEDIA_SERVICE_USER` and `OLDAP_MOBILE_MEDIA_SERVICE_PASSWORD`;
those credentials remain API-owned and are never passed to the media worker.

`host_vars/dhlab-iii.dhlab.unibas.ch.yml` enables the ZIP export worker for
production. The shared encrypted Vault must therefore contain the distinct
export-service/source-resolver and download-capability JWT secrets plus the
credentials of an active OLDAP export-service user before deployment.

## Deploy Test Server

```bash
make show-versions
make deploy-test
```

Run these commands from the repository root. This targets only the test group
`test_mediaserver`, currently `media.home.org`, and passes both derived
component tags explicitly. Both the play host expression and an Ansible
inventory limit protect this test target explicitly.

The test server gets these host-specific overrides from `host_vars/media.home.org.yml`:
- `media_domain: media.home.org`
- `oldap_api_url: http://api.home.org`
- exact CORS origins for `app.home.org` and `fasnacht.home.org`, over both
  local HTTP and HTTPS
- Caddy site addresses: `http://media.home.org` and `https://media.home.org`
- `caddy_tls_internal: true`
- `caddy_auto_https: disable_redirects`

The `oldap-mediahelper` and `oldap-imageserver` containers receive this as
`OLDAP_API_URL=http://api.home.org` in `mediaserver.env`. The containers use
the home network's DNS rather than pinning changing VM addresses through
Docker `extra_hosts`. Verify that `api.home.org` resolves from the test host
and from a deployed container before exercising uploads.

The important consequence is that Caddy serves both HTTP and HTTPS for `media.home.org`, but HTTPS uses Caddy's internal CA instead of Let's Encrypt. Browsers will not trust that certificate automatically unless the Caddy internal root CA is trusted on the client.

## Production Safety

The playbook defaults remain production-oriented:
- `deploy-media.yml` defaults to `target_hosts=mediaserver`
- `group_vars/all.yml` remains the shared/default configuration for `media.oldap.org`
- the production host override enables exactly one ZIP export worker; the
  shared default remains disabled so an unprepared new host fails closed
- `media.home.org` settings live in `host_vars/media.home.org.yml`
- `oldap_mediahelper_tag` and `sipi_image` must be supplied explicitly;
  Cantaloupe additionally needs `oldap_imageserver_tag`. The root Makefile
  supplies these values and selects the `sipi` backend by default
- Compose must report the services as running, and the public `/health`
  endpoint must return the requested mediahelper version before Ansible reports
  a successful deployment
- an invalid-token probe through the public IIIF route must return `403` for
  SIPI (`401` for legacy Cantaloupe); SIPI health is also checked internally

Therefore, the test server is deployed only when explicitly requested with:

```bash
make deploy-test
```

### ZIP-ingest disk reserve

ZIP upload, validation extraction, and confirmed asset preparation inspect the
current free space on their destination filesystem immediately before writing.
Every phase must leave at least 20% of that filesystem free. The optional
`storage_absolute_reserve_bytes` Ansible value can require a larger absolute
reserve; its default `0` does not disable the mandatory percentage. A rejected
browser upload returns HTTP 507 with
`IMPORT_PHYSICAL_CAPACITY_INSUFFICIENT`. Capacity pressure encountered by the
single worker is retryable and appears in the container log as
`ingest_capacity_blocked`, with import ID, phase, required bytes, free bytes,
and reserve bytes but no filenames.

For the current approximately 1-TB production volume, the 20% rule is already
roughly a 200-GB reserve. Configure a higher absolute value only when university
operations establish a stricter threshold.

### ZIP-import operations runbook

The authoritative deployment, backup/restore, retention, incident-response,
recovery, and pre-pilot procedures are in
`docs/zip-import/v1/OPERATIONS_RUNBOOK.md`. Use that runbook before enabling the
profiled ingest worker. In particular, routine backup should exclude the
temporary ingest root where university tooling supports it, while final media,
retained import records, and matching GraphDB state are critical restore data.

### Mobile-upload durable state

The private `media_mobile_upload_root` defaults to
`/data/oldap-mobile-uploads` on the dedicated media filesystem. It contains the
SQLite protocol registry, accepted originals, temporary renditions, ownership
evidence, and recoverable processing state. Only mediahelper and the dedicated
mobile worker mount it read-write; Caddy, the IIIF server, and the ZIP workers do not
mount it. Deployment rejects a symlinked root and compares canonical paths so
the private root cannot alias, contain, or sit below any delivery, ingest,
record, or export root.

Accepted uploads must survive container and host restarts. Include this root in
the operational backup policy until all contained work is terminal and cleaned
up. A filesystem snapshot must be crash-consistent across the registry and its
upload directories; pause the mediahelper and mobile worker when the snapshot
technology cannot provide an atomic filesystem snapshot. Final media remains
backed up independently under `media_root` together with matching GraphDB state.

## Optional flags
- Deploy a specific SIPI image:

```bash
make deploy-vm SIPI_IMAGE=lrosenth/sipi-2:0.1.0
# Explicit fallback instead:
make deploy-vm IIIF_BACKEND=cantaloupe IMAGESERVER_TAG=v0.2.1
```

- Deploy or roll back to a specific mediahelper image:

```bash
make deploy-production MEDIAHELPER_TAG=v0.0.14
```

- Force image refresh:

```bash
make deploy-production ANSIBLE_ARGS='-e force_pull=true'
```

- Force image refresh on the test server:

```bash
make deploy-test ANSIBLE_ARGS='-e force_pull=true'
```

- Stop/remove the entire stack (historical flag; NOT image fallback):

```bash
make deploy-production ANSIBLE_ARGS='-e rollback=true'
```

- Stop/remove stack on the test server:

```bash
make deploy-test ANSIBLE_ARGS='-e rollback=true'
```

## Authentication secrets

The media deployment uses independent signing keys for each token purpose,
including:

- `oldap_access_jwt_secret` verifies API Bearer tokens on `/upload`.
- `oldap_media_jwt_secret` verifies `typ=media` capabilities on `/asset` and
  IIIF requests.
- `oldap_mobile_media_service_jwt_secret` signs only the short-lived
  media-to-OLDAP commit JWT used by the isolated mobile worker.

Each value must exactly match its corresponding consumer and contain at least
32 bytes. The mobile-media value must also be configured in oldap-api; the
media Ansible playbook does not deploy the API. All token-purpose keys must be
distinct. No secret is stored in `group_vars/all.yml` or committed to Git.

The repository-root Makefile defaults to the shared encrypted
`$HOME/ProgDev/OLDAP/auth/auth.vault.yml`, passes it as `auth_secrets_file`, and
uses `--ask-vault-pass`. Consequently, the normal commands need no additional
secret arguments:

```bash
make deploy-test
make deploy-production
```

The path and Vault arguments remain overridable when required:

```bash
make deploy-production \
  AUTH_SECRETS_FILE=/secure/path/oldap-auth.vault.yml \
  ANSIBLE_VAULT_ARGS='--vault-id production@prompt'
```

The playbook validates all required keys before changing the host. It renders a shared
root-only `mediaserver.env` containing the media key and a separate root-only
`mediahelper-access.env` containing the access key. Only the Flask media-helper
container receives the access-key file; the IIIF server receives only the media-key
environment. The isolated mobile worker receives a third root-only
`mobile-media-worker.env` containing only its purpose-specific key and
non-secret runtime limits.
