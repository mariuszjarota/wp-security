# WP Security — roadmap

## Implementation status

- [x] **1. Harden Cloudflare Turnstile** — validate hostname and action, bound token size, validate HTTP response, support wp-config.php constants, and avoid rendering the stored secret in the admin form.
- [x] **2. Brute-force protection** — configurable IP-based attempt limits and temporary lockouts, with explicit reverse-proxy caveats and an emergency recovery constant.
- [x] **3. Security event log** — authentication, user/role and plugin events, settings changes, integrity and 2FA events; bounded to 2,000 rows with configurable retention. Secrets and IP addresses are excluded.
- [x] **4. Security dashboard** — protection/configuration overview, update status, 2FA coverage, links to the event log and manual integrity scan.
- [x] **5. WordPress configuration audit** — HTTPS detection, debug flags, file editing/modification controls, core/PHP versions, plugin/theme update counts and uploads writability.
- [x] **6. File integrity monitoring** — manual official WordPress core checksum comparison and executable-extension scan in uploads; reports unavailable checksums and does not claim malware detection.
- [x] **7. Administrator two-factor authentication** — optional TOTP, authenticated encryption, one-time hashed recovery codes, replay protection, confirmation flow and per-IP/user throttling.
- [x] **8. Notifications** — optional warning/critical email alerts with per-event throttling.
- [x] **9. Safe wp-config.php repair** — no persistent plaintext backup is written to a generic temporary directory; replacement is staged beside the original and atomically renamed.
- [x] **10. TOTP replay protection** — accepted time steps are stored per administrator and consumed under a short database mutex.

## Operational notes

- The integrity scan is manual and read-only; it does not quarantine or delete files.
- The TOTP feature is optional per administrator; administrators must enroll themselves from their profile.
- Email notifications require working WordPress mail delivery and are disabled by default.
- Reverse-proxy-aware brute-force protection still requires correct server-side client IP configuration; forwarded headers are not trusted by the plugin.
- File checksums cover WordPress core only. Plugin/theme integrity and comprehensive malware scanning are outside the current scope.

## Public release readiness

- [x] Repository switched to public.
- [x] Full Git history scanned with Gitleaks; the CI scan completed successfully without findings.
- [x] Public GitHub Release published with the installable `wp-security.zip` asset (v1.5.15).
- [x] README and responsible-disclosure instructions prepared for public contributors.
- [ ] Verify and select the required GitHub Actions status checks in the `main` branch protection rule.
- [ ] Complete an independent penetration test and address any findings.

## Engineering requirements

- Keep security controls opt-in or safely defaulted where compatibility risks exist.
- Never lock out administrators silently; provide documented recovery paths.
- Escape output, sanitize input, verify capabilities and nonces, and use prepared database queries.
- Avoid logging passwords, session cookies, CAPTCHA tokens, API keys, or other secrets.
- Add automated tests for positive, negative, and failure-path behavior for every feature.
- Keep the plugin lightweight and avoid remote services unless explicitly configured.
- Update the README and changelog/release metadata when behavior changes.
