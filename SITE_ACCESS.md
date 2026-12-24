# Site access on schema 45

## Give a viewer access to sites

1. Create a Site viewer under Settings → Users. New site viewers start without
   evidence access. Use the Site access link in Users to manage them.
2. Open the account, select the approved sites and save. A regular read-only
   Viewer can also be converted through this page. Administrators and analysts
   retain their existing permissions. Use separate administrative accounts for
   site management.
3. The viewer opens Site workspace after sign-in. They can filter assigned
   sites, read logs and eligible alerts, open raw evidence by ID, and download a
   bounded CSV. Empty the selection to revoke all access. The next request
   rechecks access even when the viewer keeps the same browser session.
4. For deployments with single sign-on, enable the option to require a site
   assignment for new SSO accounts. Existing SSO accounts keep their access
   until an administrator updates them. Review existing global accounts during
   rollout.

## How evidence is authorized

When the Listener commits a standard Probe event it writes a `log_sites` row
in the same transaction: the enrolled site, receipt key and content hash. That
row is the only authority for the site workspace and is kept permanently,
including after archive MOVE and after the 30-day receipt pruning. Two sites
can use the same sender address. Text or normalized fields containing a site
ID provide no authority. Local syslog, other collectors, Cloudflare and
historical logs without a `log_sites` row stay available through the existing
global roles. Disabled sites are unavailable in the site workspace.

Each workspace query reads `log_sites` through its site index (one bounded
index scan per assigned site) or by primary key, so its cost does not grow
with the total number of stored events or receipts.

The same scope controls live logs, original evidence links, alerts, CSV and
sealed archive occurrences. An alert is visible only when every referenced
event is in scope. Alerts with unknown or mixed-site references appear only
where all evidence is authorized. The site view shows the rule, severity,
workflow state and evidence links. Global AI commentary, case references and
other operational data stay in global views. This policy controls visibility;
detection and correlation evaluation retain their existing semantics.

Site viewers have read-only access. They cannot enter the global Dashboard,
queries, health, AI, reports, connector resources, archive inventory or
full-segment downloads. Archive search lists scoped evidence by commit time.
Raw evidence is available individually and verified against the sealed segment
checksum. Live message search and CSV pages are bounded. Archive CSV contains
occurrence IDs, sites and commit times. Grant writes require an administrator,
CSRF and the current grant revision, and record changes in Activity History.

Assignments use the existing account and configuration tables. They bind to the
account incarnation, so deleting and recreating an account does not recover an
old grant. Backup/restore protection should include both configuration and
`log_sites`. Schema migrations remain at 45.

On Linux, install or repair the split services with the current
`install-services.sh` before exposing the Dashboard. The persistent systemd
override runs a root-installed launcher outside the source tree. The launcher
requires an approved site-viewer release even when the database has no scoped
accounts. Missing, modified or older authorization files stop startup with
exit code 78. Replacing the service's main unit or application tree keeps the
override in effect. The legacy combined service is also blocked.

During a supported upgrade, the new installer verifies the release capability
file and updates the pinned launch policy. Keep the policy and overrides with
the database. A manual Dashboard process must use the installed launcher, or
use the guarded systemd service. Running an older `dashboard.py` directly
bypasses systemd. The local suite covers the startup decision. The Linux
service and rollback drill remain deployment gates.
