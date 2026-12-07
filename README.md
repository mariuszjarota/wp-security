# WP Security

WordPress security hardening plugin maintained by Mariusz Jarota.

## Features

- Fully blocks requests to `xmlrpc.php` with HTTP 403 (including `system.listMethods`, `system.multicall`, and pingback methods).
- Removes pingback methods from XML-RPC as defense in depth when XML-RPC blocking is disabled.
- Blocks anonymous REST API access to the users collection and single-user routes.
- Removes the WordPress generator value.
- Adds conservative security headers: `X-Content-Type-Options`, `Referrer-Policy`, and `X-Frame-Options`.
- Adds Cloudflare Turnstile CAPTCHA to the native WordPress login screen, with server-side token verification.
- Settings are available under **Settings → WP Security**.

## Compatibility

- WordPress 6.2+
- Tested up to WordPress 7.1.5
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
