# WP Security

WordPress security hardening plugin maintained by Mariusz Jarota.

## Features

- Fully blocks requests to `xmlrpc.php` with HTTP 403 (including `system.listMethods`, `system.multicall`, and pingback methods).
- Removes pingback methods from XML-RPC as defense in depth when XML-RPC blocking is disabled.
- Blocks anonymous REST API access to the users collection and single-user routes.
- Removes the WordPress generator value.
- Adds conservative security headers: `X-Content-Type-Options`, `Referrer-Policy`, and `X-Frame-Options`.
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

## Notes

- If you rely on the WordPress mobile app, Jetpack, or another integration that requires XML-RPC, keep the XML-RPC block disabled until that integration is replaced.
- HSTS is intentionally not enabled by this plugin. Configure it at the web server or trusted proxy after confirming that the entire domain and all subdomains are HTTPS-ready.
- The `X-Powered-By` header is controlled by PHP/server configuration and should be disabled in the hosting panel or PHP configuration.
- This plugin is a hardening layer, not a replacement for updates, backups, least-privilege accounts, MFA, or server security.
