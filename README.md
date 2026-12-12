<div align="center">

# WP Security

**A practical WordPress security hardening plugin with login protection, two-factor authentication, security monitoring and integrity checks.**

[![Version](https://img.shields.io/github/v/release/mariuszjarota/wp-security?display_name=tag&label=Version)](https://github.com/mariuszjarota/wp-security/releases)
[![WordPress](https://img.shields.io/badge/WordPress-7.1.5%2B-21759B?logo=wordpress&logoColor=white)](https://wordpress.org/)
[![PHP](https://img.shields.io/badge/PHP-7.4%2B-777BB4?logo=php&logoColor=white)](https://www.php.net/)
[![CI](https://github.com/mariuszjarota/wp-security/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/mariuszjarota/wp-security/actions/workflows/release.yml)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/License-GPL--2.0--or--later-blue.svg)](LICENSE)

[Download](https://github.com/mariuszjarota/wp-security/releases/latest) · [Documentation](#documentation) · [Report a bug](https://github.com/mariuszjarota/wp-security/issues) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

</div>

WP Security adds configurable security controls to WordPress without replacing the protections provided by WordPress core, your hosting provider or a properly maintained server. Features are managed from the WordPress dashboard, with optional login protection and administrator account hardening.

## Features

- **XML-RPC protection** – block direct requests to `xmlrpc.php`, including XML-RPC methods and pingbacks.
- **REST API user privacy** – restrict unauthenticated access to user collection and single-user endpoints.
- **Security headers** – add `X-Content-Type-Options`, `Referrer-Policy` and `X-Frame-Options`.
- **Cloudflare Turnstile** – add CAPTCHA verification to the standard WordPress login form, with server-side token and hostname/action validation.
- **Brute-force protection** – rate-limit repeated failed login attempts and temporarily block abusive clients.
- **Administrator two-factor authentication** – optional TOTP with one-time recovery codes and replay protection.
- **Security event log** – record selected authentication and administration events with bounded retention.
- **Security dashboard** – review configuration checks and actionable warnings.
- **File integrity checks** – manually compare WordPress core files with official checksums and identify executable-looking files in uploads.
- **Email alerts** – optional, throttled notifications for warning and critical events.
- **Safer configuration repair** – guarded `wp-config.php` repair with temporary-file handling and no persistent plaintext backup copy.

## Screenshots

Screenshots will be added here as the dashboard UI is documented.

## Requirements

| Requirement | Minimum |
|---|---:|
| WordPress | 7.1.5 |
| PHP | 7.4 |
| PHP extensions | Standard WordPress requirements; OpenSSL is required for encrypted 2FA secret storage |

The automated compatibility workflow checks PHP 7.4, 8.2 and 8.3, and WordPress 7.1.5 and 7.2. The plugin header's `Tested up to` value reflects the latest version currently declared by this project; check the release notes for the latest verified compatibility.

## Installation

### Install from GitHub Releases

1. Download the latest `wp-security.zip` from [GitHub Releases](https://github.com/mariuszjarota/wp-security/releases/latest).
2. In your WordPress dashboard, open **Plugins → Add New → Upload Plugin**.
3. Select `wp-security.zip`, install it and activate **WP Security**.
4. Open **Settings → WP Security** to review and configure the available controls.

### Install through WP Store / WP Updater

WP Security is also distributed as a public GitHub repository and release package for the [WP Store](https://github.com/mariuszjarota/wp-store) catalog and the WP Updater workflow. The repository slug is `wp-security`, the plugin directory is `wp-security/`, and the plugin author is `Mariusz Jarota`. Releases provide an installable `wp-security.zip` asset with a single top-level `wp-security/` directory.

## Configuration

### General hardening

After activation, review the controls under **Settings → WP Security**. Some protections are enabled by default; optional login integrations such as Turnstile, brute-force protection and email notifications require configuration or explicit activation.

### Cloudflare Turnstile

1. Create a widget in the [Cloudflare dashboard](https://dash.cloudflare.com/?to=/:account/turnstile).
2. Add the hostname of the WordPress website and select the Managed widget mode.
3. Copy the Site key and Secret key into **Settings → WP Security → CAPTCHA logowania**.
4. Enable Turnstile and save the settings.

For deployments that keep secrets outside the database, define the following constants in `wp-config.php`:

```php
define( 'WP_SECURITY_TURNSTILE_SITE_KEY', 'your-site-key' );
define( 'WP_SECURITY_TURNSTILE_SECRET_KEY', 'your-secret-key' );
```

The constants override the corresponding database values. Never commit real keys to Git or include them in issue reports. Turnstile is disabled until configured. When enabled, verification fails closed if the token is missing/invalid or the verification service is unavailable. The integration protects the standard `wp-login.php` form; custom login forms and third-party authentication flows need their own integration.

### Administrator two-factor authentication

Administrators can enable TOTP from **Users → Profile → WP Security**. Add the displayed secret to an authenticator app, confirm a current six-digit code and store the one-time recovery codes securely. Recovery codes are displayed once and stored as password hashes. The TOTP secret is encrypted in user meta using authenticated encryption and a key derived from the WordPress auth salt.

A successfully used TOTP time step cannot be replayed. Five invalid second-factor attempts from the same IP/user pair trigger a temporary ten-minute limit. 2FA is optional and is not forcibly enabled for every administrator. It protects the standard WordPress login form; custom login forms and third-party authentication integrations need their own 2FA integration.

### Security event log and integrity scan

The event log is available under **Settings → Dziennik bezpieczeństwa**. It stores event type, severity, UTC timestamp, user ID and a short generic description. It deliberately omits usernames from failed logins, IP addresses, passwords, cookies, CAPTCHA tokens and authentication secrets. Retention is configurable and bounded.

Run the file integrity scan manually from the WP Security dashboard. It compares installed WordPress core files against official checksums for the installed version and locale, then lists executable-looking files in `wp-content/uploads`. A mismatch or PHP-like file is an item to investigate, not proof of compromise. This is not a malware scanner, does not verify plugin/theme vendor checksums, and does not automatically delete or quarantine files. If official checksums cannot be retrieved, the scan reports an incomplete result rather than a clean bill of health.

## Compatibility and operational notes

- If you rely on the WordPress mobile app, Jetpack or another integration that requires XML-RPC, keep XML-RPC blocking disabled until that integration is replaced.
- HSTS is intentionally not enabled by this plugin. Configure it at the web server or trusted proxy only after confirming that the entire domain and all subdomains are HTTPS-ready.
- The `X-Powered-By` header is controlled by PHP/server configuration and should be disabled in the hosting panel or PHP configuration.
- Security dashboard checks are advisory. Proxy configuration and hosting-specific controls may require manual verification.
- WP Security is a hardening layer, not a replacement for updates, backups, least-privilege accounts, MFA or server security.

## CI and release process

GitHub Actions validate changes before a release can be published:

1. PHP syntax and compatibility checks.
2. WordPress integration smoke tests.
3. Semgrep PHP security analysis.
4. Gitleaks scanning of the complete Git history.
5. A distributable ZIP build and archive integrity check.

A release is published only after the required quality, PHP compatibility and WordPress compatibility jobs succeed. The release asset is named `wp-security.zip` and contains one top-level `wp-security/` directory. The workflow does not push version-bump commits directly to the protected `main` branch.

## Development

Clone the repository and work on a feature branch:

```bash
git clone https://github.com/mariuszjarota/wp-security.git
cd wp-security
git checkout -b feature/your-change
php -l wp-security.php
```

Before opening a pull request:

- Keep changes narrowly scoped and preserve the declared WordPress/PHP compatibility.
- Add or update tests for success, failure and unauthorized-access paths.
- Never commit credentials, private keys, production data or real CAPTCHA secrets.
- Update the documentation when behavior or security guarantees change.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the contribution checklist.

## Security reporting

**Please do not report exploitable vulnerabilities in public issues.** Use GitHub's private vulnerability reporting feature when available, or follow [SECURITY.md](SECURITY.md) for responsible disclosure. Never include passwords, API keys, session cookies, database credentials or live authentication secrets in reports.

## License

WP Security is licensed under the **GNU General Public License v2.0 or later (GPL-2.0-or-later)**. See [LICENSE](LICENSE). Third-party components retain their own licenses; see notices in `assets/` where applicable.
