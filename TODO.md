# WP Security — roadmap

## Implementation order

- [x] **1. Harden Cloudflare Turnstile** — validate hostname and action, bound token size, validate HTTP response, support wp-config.php constants, and avoid rendering the stored secret in the admin form.
- [x] **2. Brute-force protection** — configurable IP-based attempt limits and temporary lockouts, with explicit reverse-proxy caveats and an emergency recovery constant.
- [ ] **3. Security event log** — record relevant authentication and administrative security events with retention limits and no credentials or tokens.
- [ ] **4. Security dashboard** — show protection status, actionable warnings, and recent events.
- [ ] **5. WordPress configuration audit** — inspect core/plugin/theme versions, HTTPS, debug settings, file editing, and selected permissions without making disruptive changes automatically.
- [ ] **6. File integrity monitoring** — verify WordPress core checksums and identify suspicious executable files in uploads; avoid claiming full malware detection.
- [ ] **7. Administrator two-factor authentication** — optional TOTP-based 2FA with recovery codes and a safe enrollment/recovery flow.
- [ ] **8. Notifications** — configurable email alerts for high-signal security events, with throttling.

## Engineering requirements

- Keep security controls opt-in or safely defaulted where compatibility risks exist.
- Never lock out administrators silently; provide documented recovery paths.
- Escape output, sanitize input, verify capabilities and nonces, and use prepared database queries.
- Avoid logging passwords, session cookies, CAPTCHA tokens, API keys, or other secrets.
- Add automated tests for positive, negative, and failure-path behavior for every feature.
- Keep the plugin lightweight and avoid remote services unless explicitly configured.
- Update the README and changelog/release metadata when behavior changes.
