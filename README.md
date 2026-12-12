# WP Security

WordPress security hardening plugin maintained by Mariusz Jarota.

## Features

- Fully blocks requests to `xmlrpc.php` with HTTP 403 (including `system.listMethods`, `system.multicall`, and pingback methods).
- Removes pingback methods from XML-RPC as defense in depth when XML-RPC blocking is disabled.
- Blocks anonymous REST API access to the users collection and single-user routes.
- Removes the WordPress generator value.
- Adds conservative security headers: `X-Content-Type-Options`, `Referrer-Policy`, and `X-Frame-Options`.
- Adds Cloudflare Turnstile CAPTCHA to the native WordPress login screen, with server-side token verification.
- Security event log for authentication, user and plugin administration events, with bounded retention.
- Security dashboard with configuration checks and actionable warnings.
- Manual WordPress core checksum verification and detection of executable files in uploads.
- Optional administrator TOTP two-factor authentication with one-time recovery codes.
- Optional, throttled email alerts for warning and critical events.
- Settings are available under **Settings → WP Security**; the event log is under **Settings → Dziennik bezpieczeństwa**.

## Security dashboard and event log

The dashboard checks HTTPS detection, debug flags, file editing and modification controls, WordPress/PHP versions, pending plugin/theme updates, uploads writability, and administrator 2FA coverage. Results are advisory: proxy configuration and hosting-specific controls may require manual verification.

The event log stores event type, severity, UTC timestamp, user ID, and a short generic description. It deliberately omits usernames from failed logins, IP addresses, passwords, cookies, CAPTCHA tokens, and authentication secrets. The log is bounded to 2,000 records and configurable retention (7–365 days). Events include successful/failed logins, new users, role changes, plugin activation/deactivation, security settings changes, integrity scans, and 2FA recovery/security actions.

## File integrity scan

Run the scan manually from the WP Security dashboard. It compares installed WordPress core files against the official checksums for the installed version and locale, then lists executable-looking files in wp-content/uploads. A mismatch or PHP-like file is an item to investigate, not proof of compromise. This is not a malware scanner, does not verify plugin/theme vendor checksums, and does not automatically delete or quarantine files. If official checksums cannot be retrieved, the scan reports an incomplete result rather than a clean bill of health.

## Administrator 2FA

Each administrator can enable TOTP from Users → Profile → WP Security. Add the displayed secret to an authenticator app, confirm a current six-digit code, and store the eight one-time recovery codes securely. Recovery codes are shown once and stored as password hashes. The TOTP secret is encrypted in user meta using authenticated encryption and a key derived from the WordPress auth salt; rotating WordPress salts requires re-enrollment if the authenticator code stops working. A successfully used TOTP time step is recorded, so the same code cannot be replayed for another login. Five invalid second-factor attempts from the same IP/user pair trigger a temporary ten-minute limit. 2FA is optional and is not forcibly enabled for all administrators, avoiding an unexpected site-wide lockout. It protects the standard wp-login.php form; custom login forms and third-party authentication integrations need their own 2FA integration. If an emergency bypass is required, temporarily define WP_SECURITY_DISABLE_2FA as true in wp-config.php, restore administrator access, then remove the constant. Keep a working administrator recovery path before enabling it.

## Email notifications

Email alerts are disabled by default. Configure a recipient and enable them in Settings → WP Security. Warning/critical events are throttled to one message per event type/severity every 15 minutes. Delivery depends on the site's WordPress mail configuration.

## Compatibility

- WordPress 7.1.5+ (tested up to 7.2)
- Tested up to WordPress 7.2
- PHP 7.4+

## Installation and updates

This repository is designed for the private central **WP Updater**.

The repository slug and plugin directory must remain `wp-security`. The plugin header author must remain exactly `Mariusz Jarota`.

Every published GitHub Release must include an installable asset named `wp-security.zip`, containing one top-level `wp-security/` directory. WP Updater discovers this repository by slug and author and installs updates through WordPress's native updater.

Do not add a per-plugin updater, manifest, webhook, or custom update cron.

## Turnstile setup

1. Create a Turnstile widget in the [Cloudflare dashboard](https://dash.cloudflare.com/?to=/:account/turnstile).
2. Add the website hostname and choose the Managed widget mode.
3. Copy the Site key and Secret key into **Settings → WP Security → CAPTCHA logowania**.
4. Enable Turnstile and save the settings.

For deployments that keep secrets outside the database, define `WP_SECURITY_TURNSTILE_SITE_KEY` and `WP_SECURITY_TURNSTILE_SECRET_KEY` in `wp-config.php`. These constants override the corresponding database values; the secret constant is never exposed in the admin form.

Turnstile is disabled by default until keys are configured. When enabled, verification fails closed: a missing/invalid token or an unavailable verification service prevents login. The server also validates the returned hostname and the `login` action. The Secret key is never rendered back into the settings form; leave its field empty to keep the stored key, or explicitly select the removal option to delete it. The integration protects the standard WordPress login form (`wp-login.php`); custom login forms and third-party authentication flows need their own integration.

## Notes

- If you rely on the WordPress mobile app, Jetpack, or another integration that requires XML-RPC, keep the XML-RPC block disabled until that integration is replaced.
- HSTS is intentionally not enabled by this plugin. Configure it at the web server or trusted proxy after confirming that the entire domain and all subdomains are HTTPS-ready.
- The `X-Powered-By` header is controlled by PHP/server configuration and should be disabled in the hosting panel or PHP configuration.
- This plugin is a hardening layer, not a replacement for updates, backups, least-privilege accounts, MFA, or server security.


## Security reporting

Please do not report exploitable vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md) for private vulnerability reporting and responsible disclosure. Never include passwords, API keys, session cookies, database credentials, or live authentication secrets in reports.

## License

WP Security is distributed under the GNU General Public License, version 2 or (at your option) any later version. See [LICENSE](LICENSE). The complete GPL-2.0-or-later license text is included in LICENSE. Third-party components retain their own licenses; see the notices in assets/.

## Recent security hardening

The maintenance release hardens wp-config.php repair by avoiding persistent plaintext backups and prevents reuse of an already accepted TOTP time step.
