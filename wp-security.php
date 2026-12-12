<?php
/**
 * Plugin Name: WP Security
 * Description: Praktyczne zabezpieczenia WordPressa: blokowanie XML-RPC, pingbacków i publicznego wyliczania użytkowników.
 * Version: 1.5.16
 * Requires at least: 7.1.5
 * Tested up to: 7.2
 * Requires PHP: 7.4
 * Author: Mariusz Jarota
 * Author URI: https://www.mariuszjarota.pl
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: wp-security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WP_Security {
	const VERSION = '1.5.16';
	const OPTION  = 'wp_security_settings';

	/**
	 * Singleton instance.
	 *
	 * @var WP_Security|null
	 */
	private static $instance = null;

	/**
	 * Default settings.
	 *
	 * @var array
	 */
	private $defaults = array(
		'block_xmlrpc'          => 1,
		'disable_pingbacks'     => 1,
		'restrict_user_rest'    => 1,
		'hide_generator'        => 1,
		'security_headers'      => 1,
		'turnstile_enabled'     => 0,
		'turnstile_site_key'    => '',
		'turnstile_secret_key'  => '',
		'brute_force_enabled'  => 0,
		'brute_force_max_attempts' => 10,
		'brute_force_window'    => 15,
		'brute_force_lockout'   => 15,
		'event_retention_days'  => 30,
		'alert_email'           => '',
		'email_alerts_enabled'  => 0,
	);

	/**
	 * Get plugin instance.
	 *
	 * @return WP_Security
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Register hooks.
	 */
	private function __construct() {
		add_action( 'plugins_loaded', array( $this, 'maybe_block_xmlrpc' ), 0 );
		add_action( 'plugins_loaded', array( $this, 'maybe_install_event_table' ), 1 );
		add_filter( 'xmlrpc_enabled', array( $this, 'filter_xmlrpc_enabled' ) );
		add_filter( 'xmlrpc_methods', array( $this, 'filter_xmlrpc_methods' ) );
		add_filter( 'rest_endpoints', array( $this, 'filter_rest_endpoints' ) );
		add_filter( 'the_generator', array( $this, 'filter_generator' ) );
		add_action( 'send_headers', array( $this, 'send_security_headers' ) );
		add_action( 'admin_menu', array( $this, 'admin_menu' ) );
		add_action( 'wp_dashboard_setup', array( $this, 'register_dashboard_widget' ) );
		add_action( 'admin_post_wp_security_save', array( $this, 'save_settings' ) );
		add_action( 'wp_ajax_wp_security_test_turnstile', array( $this, 'ajax_test_turnstile' ) );
		add_action( 'admin_post_wp_security_repair_config', array( $this, 'repair_config_setting' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_turnstile_script' ) );
		add_action( 'login_form', array( $this, 'render_turnstile_widget' ) );
		add_action( 'login_form', array( $this, 'render_totp_login_field' ) );
		add_filter( 'authenticate', array( $this, 'verify_login_turnstile' ), 1, 3 );
		add_filter( 'authenticate', array( $this, 'check_login_rate_limit' ), 30, 3 );
		add_action( 'wp_login_failed', array( $this, 'record_failed_login' ), 10, 2 );
		add_action( 'wp_login', array( $this, 'clear_login_failures' ), 10, 2 );
		add_action( 'wp_login_failed', array( $this, 'log_failed_login' ), 20, 2 );
		add_action( 'wp_login', array( $this, 'log_successful_login' ), 20, 2 );
		add_action( 'user_register', array( $this, 'log_user_created' ), 10, 1 );
		add_action( 'set_user_role', array( $this, 'log_role_change' ), 10, 3 );
		add_action( 'activated_plugin', array( $this, 'log_plugin_activation' ), 10, 2 );
		add_action( 'deactivated_plugin', array( $this, 'log_plugin_deactivation' ), 10, 2 );
		add_action( 'admin_menu', array( $this, 'add_event_log_page' ) );
		add_action( 'admin_post_wp_security_integrity_scan', array( $this, 'run_integrity_scan' ) );
		add_action( 'admin_post_wp_security_clear_events', array( $this, 'clear_events' ) );
		add_action( 'admin_notices', array( $this, 'render_2fa_profile' ) );
		add_action( 'admin_post_wp_security_2fa_setup', array( $this, 'handle_2fa_setup' ) );
		add_filter( 'authenticate', array( $this, 'verify_admin_totp' ), 99, 3 );
		add_filter( 'authenticate', array( $this, 'normalize_login_errors' ), 100, 3 );
	}

	/**
	 * Read settings merged with safe defaults.
	 *
	 * @return array
	 */
	public function settings() {
		$saved = get_option( self::OPTION, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		return wp_parse_args( $saved, $this->defaults );
	}

	/**
	 * Whether a setting is enabled.
	 *
	 * @param string $key Setting key.
	 * @return bool
	 */
	/**
	 * Get the effective Turnstile site key, allowing wp-config.php overrides.
	 *
	 * @return string
	 */
	private function turnstile_site_key() {
		if ( defined( 'WP_SECURITY_TURNSTILE_SITE_KEY' ) ) {
			return trim( (string) WP_SECURITY_TURNSTILE_SITE_KEY );
		}

		$settings = $this->settings();
		return trim( (string) $settings['turnstile_site_key'] );
	}

	/**
	 * Get the effective Turnstile secret, allowing wp-config.php overrides.
	 *
	 * @return string
	 */
	private function turnstile_secret_key() {
		if ( defined( 'WP_SECURITY_TURNSTILE_SECRET_KEY' ) ) {
			return trim( (string) WP_SECURITY_TURNSTILE_SECRET_KEY );
		}

		$settings = $this->settings();
		return trim( (string) $settings['turnstile_secret_key'] );
	}

	private function enabled( $key ) {
		$settings = $this->settings();
		return ! empty( $settings[ $key ] );
	}

	/**
	 * Block the complete XML-RPC request before the XML-RPC server is initialized.
	 *
	 * XMLRPC_REQUEST is defined by xmlrpc.php before WordPress loads plugins.
	 */
	public function maybe_block_xmlrpc() {
		if ( ! $this->enabled( 'block_xmlrpc' ) || ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
			return;
		}

		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'Content-Type: text/plain; charset=utf-8' );
		}

		exit( 'XML-RPC is disabled by WP Security.' );
	}

	/**
	 * Disable authenticated XML-RPC methods as a secondary safeguard.
	 *
	 * @param bool $enabled Current XML-RPC setting.
	 * @return bool
	 */
	public function filter_xmlrpc_enabled( $enabled ) {
		return $this->enabled( 'block_xmlrpc' ) ? false : $enabled;
	}

	/**
	 * Remove pingback methods when pingbacks are disabled.
	 *
	 * @param array $methods XML-RPC methods.
	 * @return array
	 */
	public function filter_xmlrpc_methods( $methods ) {
		if ( $this->enabled( 'disable_pingbacks' ) && is_array( $methods ) ) {
			unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		}
		return $methods;
	}

	/**
	 * Restrict anonymous access to the REST API users collection and single-user routes.
	 *
	 * @param array $endpoints REST endpoint definitions.
	 * @return array
	 */
	public function filter_rest_endpoints( $endpoints ) {
		if ( ! $this->enabled( 'restrict_user_rest' ) || is_user_logged_in() ) {
			return $endpoints;
		}

		$protected_routes = array(
			'/wp/v2/users',
			'/wp/v2/users/(?P<id>[\\d]+)',
		);

		foreach ( $protected_routes as $route ) {
			if ( empty( $endpoints[ $route ] ) || ! is_array( $endpoints[ $route ] ) ) {
				continue;
			}

			foreach ( $endpoints[ $route ] as $index => $handler ) {
				if ( ! is_array( $handler ) ) {
					continue;
				}

				$endpoints[ $route ][ $index ]['permission_callback'] = array( $this, 'deny_anonymous_user_rest' );
			}
		}

		return $endpoints;
	}

	/**
	 * Permission callback for protected user REST routes.
	 *
	 * @return WP_Error
	 */
	public function deny_anonymous_user_rest() {
		return new WP_Error(
			'rest_user_listing_disabled',
			__( 'Publiczne wyświetlanie użytkowników przez REST API jest wyłączone.', 'wp-security' ),
			array( 'status' => 401 )
		);
	}

	/**
	 * Remove the WordPress generator value.
	 *
	 * @param string $generator Generator output.
	 * @return string
	 */
	public function filter_generator( $generator ) {
		return $this->enabled( 'hide_generator' ) ? '' : $generator;
	}

	/**
	 * Add conservative security headers on HTTPS responses.
	 *
	 * HSTS is deliberately not enabled here; it requires a deliberate domain-wide
	 * HTTPS decision and is best configured at the web server or trusted proxy.
	 */
	public function send_security_headers() {
		if ( ! $this->enabled( 'security_headers' ) || headers_sent() ) {
			return;
		}

		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		header( 'X-Frame-Options: SAMEORIGIN' );
	}

	/**
	 * Load Cloudflare Turnstile on the native WordPress login screen.
	 */
	public function enqueue_turnstile_script() {
		if ( ! $this->enabled( 'turnstile_enabled' ) || '' === $this->turnstile_site_key() || '' === $this->turnstile_secret_key() ) {
			return;
		}

		wp_enqueue_script(
			'wp-security-cloudflare-turnstile',
			'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit',
			array(),
			null,
			true
		);
	}

	/**
	 * Render the Turnstile challenge in the native login form.
	 */
	public function render_turnstile_widget() {
		$settings = $this->settings();
		$site_key = $this->turnstile_site_key();
		if ( empty( $settings['turnstile_enabled'] ) || '' === $site_key || '' === $this->turnstile_secret_key() ) {
			return;
		}
		?>
		<div class="wp-security-turnstile" style="margin:16px 0;display:flex;justify-content:center;min-height:65px">
			<div id="wp-security-turnstile-widget" data-sitekey="<?php echo esc_attr( $site_key ); ?>"></div>
		</div>
		<script>
		(function () {
			var attempts = 0;
			function renderWpSecurityTurnstile() {
				var target = document.getElementById('wp-security-turnstile-widget');
				if (target && window.turnstile && !target.dataset.rendered) {
					target.dataset.rendered = '1';
					window.turnstile.render(target, {
						sitekey: target.dataset.sitekey,
						action: 'login',
						theme: window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
					});
				} else if (attempts++ < 40) {
					window.setTimeout(renderWpSecurityTurnstile, 250);
				}
			}
			if (document.readyState === 'loading') {
				document.addEventListener('DOMContentLoaded', renderWpSecurityTurnstile);
			} else {
				renderWpSecurityTurnstile();
			}
		})();
		</script>
		<?php
	}

	/**
	 * Verify a Turnstile token for the administrator's configuration test.
	 *
	 * This uses a dedicated action so a test token can never be reused for login.
	 */
	public function ajax_test_turnstile() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Brak uprawnień do wykonania testu.', 'wp-security' ) ), 403 );
		}

		check_ajax_referer( 'wp_security_test_turnstile', 'nonce' );

		$site_key = $this->turnstile_site_key();
		$secret   = $this->turnstile_secret_key();
		$token    = isset( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';

		if ( '' === $site_key || '' === $secret ) {
			wp_send_json_error( array( 'message' => __( 'Brakuje Site key lub Secret key. Zapisz poprawną konfigurację przed testem.', 'wp-security' ) ), 400 );
		}
		if ( '' === $token || strlen( $token ) > 2048 ) {
			wp_send_json_error( array( 'message' => __( 'Nie otrzymano poprawnego tokenu testowego.', 'wp-security' ) ), 400 );
		}

		$body = array(
			'secret'   => $secret,
			'response' => $token,
		);

		$response = wp_remote_post(
			'https://challenges.cloudflare.com/turnstile/v0/siteverify',
			array(
				'timeout'             => 8,
				'redirection'         => 0,
				'sslverify'           => true,
				'limit_response_size' => 16384,
				'body'                => $body,
			)
		);

		if ( is_wp_error( $response ) ) {
			wp_send_json_error( array( 'message' => sprintf( __( 'Nie udało się połączyć z Cloudflare: %s', 'wp-security' ), $response->get_error_message() ) ), 502 );
		}
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			wp_send_json_error( array( 'message' => __( 'Cloudflare zwrócił nieprawidłowy status HTTP.', 'wp-security' ) ), 502 );
		}

		$result = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $result ) || empty( $result['success'] ) ) {
			wp_send_json_error( array( 'message' => __( 'Cloudflare odrzucił token. Sprawdź klucze i domenę skonfigurowaną w Turnstile.', 'wp-security' ) ), 400 );
		}

		$expected_host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$verified_host = isset( $result['hostname'] ) ? strtolower( (string) $result['hostname'] ) : '';
		$verified_action = isset( $result['action'] ) ? (string) $result['action'] : '';

		if ( '' === $expected_host || ! hash_equals( $expected_host, $verified_host ) ) {
			wp_send_json_error( array( 'message' => __( 'Token został zweryfikowany, ale hostname nie pasuje do tej witryny.', 'wp-security' ) ), 400 );
		}
		if ( 'wp_security_test' !== $verified_action ) {
			wp_send_json_error( array( 'message' => __( 'Token został zweryfikowany, ale zwrócona action jest nieprawidłowa.', 'wp-security' ) ), 400 );
		}

		wp_send_json_success( array( 'message' => __( 'Turnstile działa poprawnie. Token został zweryfikowany przez Cloudflare, a hostname i action są zgodne.', 'wp-security' ) ) );
	}

	/**
	 * Verify the Turnstile response before WordPress checks login credentials.
	 *
	 * @param WP_User|WP_Error|null $user Current authentication result.
	 * @param string                $username Submitted username.
	 * @param string                $password Submitted password.
	 * @return WP_User|WP_Error|null
	 */
	public function verify_login_turnstile( $user, $username, $password ) {
		if ( ! $this->enabled( 'turnstile_enabled' ) || ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) || ! isset( $_POST['log'], $_POST['pwd'] ) ) {
			return $user;
		}

		$secret = $this->turnstile_secret_key();
		if ( '' === $secret ) {
			return new WP_Error( 'wp_security_turnstile_unconfigured', __( 'Logowanie jest tymczasowo niedostępne: CAPTCHA nie jest poprawnie skonfigurowana.', 'wp-security' ) );
		}

		$token = isset( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';
		if ( '' === $token || strlen( $token ) > 2048 ) {
			return new WP_Error( 'wp_security_turnstile_required', __( 'Potwierdź, że nie jesteś botem, i spróbuj ponownie.', 'wp-security' ) );
		}

		$response = wp_remote_post(
			'https://challenges.cloudflare.com/turnstile/v0/siteverify',
			array(
				'timeout'             => 8,
				'redirection'         => 0,
				'sslverify'           => true,
				'limit_response_size' => 16384,
				'body'                => array(
					'secret'   => $secret,
					'response' => $token,
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return new WP_Error( 'wp_security_turnstile_unavailable', __( 'Nie udało się zweryfikować CAPTCHA. Spróbuj ponownie za chwilę.', 'wp-security' ) );
		}

		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return new WP_Error( 'wp_security_turnstile_unavailable', __( 'Usługa CAPTCHA zwróciła nieprawidłową odpowiedź. Spróbuj ponownie.', 'wp-security' ) );
		}

		$result = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $result ) || empty( $result['success'] ) ) {
			return new WP_Error( 'wp_security_turnstile_failed', __( 'Weryfikacja CAPTCHA nie powiodła się. Spróbuj ponownie.', 'wp-security' ) );
		}

		$expected_host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$verified_host = isset( $result['hostname'] ) ? strtolower( (string) $result['hostname'] ) : '';
		$verified_action = isset( $result['action'] ) ? (string) $result['action'] : '';

		if ( '' === $expected_host || ! hash_equals( $expected_host, $verified_host ) || 'login' !== $verified_action ) {
			return new WP_Error( 'wp_security_turnstile_context_mismatch', __( 'Weryfikacja CAPTCHA nie pasuje do tej witryny lub formularza logowania.', 'wp-security' ) );
		}

		return $user;
	}


	/**
	 * Hide whether a submitted username or email address belongs to an account.
	 *
	 * Core WordPress authentication errors include different messages for an
	 * unknown account and an incorrect password. Replace only those core errors
	 * with one neutral message; CAPTCHA, 2FA and rate-limit errors stay specific.
	 *
	 * @param WP_User|WP_Error|null $user Authentication result.
	 * @param string                $username Submitted username.
	 * @param string                $password Submitted password.
	 * @return WP_User|WP_Error|null
	 */
	public function normalize_login_errors( $user, $username, $password ) {
		if ( ! is_wp_error( $user ) ) {
			return $user;
		}

		$core_error_codes = array(
			'invalid_username',
			'incorrect_password',
			'invalid_email',
			'empty_username',
			'empty_password',
		);

		foreach ( $core_error_codes as $error_code ) {
			if ( $user->get_error_code() === $error_code ) {
				return new WP_Error(
					'wp_security_invalid_credentials',
					__( 'Nieprawidłowy login lub hasło.', 'wp-security' )
				);
			}
		}

		return $user;
	}


	public function render_totp_login_field() {
		?>
		<p><label for="wp_security_totp"><?php esc_html_e( 'Kod 2FA (jeśli konto ma włączone)', 'wp-security' ); ?><br><input type="text" name="wp_security_totp" id="wp_security_totp" class="input" value="" inputmode="numeric" autocomplete="one-time-code" maxlength="20"></label></p>
		<?php
	}

	/**
	 * Get the direct client IP used for login throttling.
	 *
	 * Forwarded headers are deliberately ignored because they are spoofable unless
	 * a trusted reverse proxy is configured explicitly by the site operator.
	 *
	 * @return string
	 */
	private function client_ip() {
		if ( empty( $_SERVER['REMOTE_ADDR'] ) ) {
			return '';
		}

		$ip = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
	}

	/**
	 * Build the transient key for an IP address without storing the address itself.
	 *
	 * @param string $ip Client IP.
	 * @return string
	 */
	private function login_rate_key( $ip ) {
		return 'wpsec_login_' . hash_hmac( 'sha256', $ip, wp_salt( 'auth' ) );
	}

	/**
	 * Check whether the current IP is temporarily blocked from logging in.
	 *
	 * @param WP_User|WP_Error|null $user Authentication result.
	 * @param string               $username Submitted username.
	 * @param string               $password Submitted password.
	 * @return WP_User|WP_Error|null
	 */
	public function check_login_rate_limit( $user, $username, $password ) {
		if ( ! $this->enabled( 'brute_force_enabled' ) || ( defined( 'WP_SECURITY_DISABLE_BRUTE_FORCE' ) && WP_SECURITY_DISABLE_BRUTE_FORCE ) || ! isset( $_POST['log'], $_POST['pwd'], $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
			return $user;
		}

		$ip = $this->client_ip();
		if ( '' === $ip || false === get_transient( $this->login_rate_key( $ip ) . '_blocked' ) ) {
			return $user;
		}

		return new WP_Error(
			'wp_security_login_rate_limited',
			__( 'Zbyt wiele nieudanych prób logowania. Spróbuj ponownie później.', 'wp-security' )
		);
	}

	/**
	 * Record a failed login attempt and apply a temporary IP lockout at the limit.
	 *
	 * @param string   $username Submitted username.
	 * @param WP_Error $error Authentication error.
	 */
	public function record_failed_login( $username, $error = null ) {
		if ( ! $this->enabled( 'brute_force_enabled' ) || ( defined( 'WP_SECURITY_DISABLE_BRUTE_FORCE' ) && WP_SECURITY_DISABLE_BRUTE_FORCE ) ) {
			return;
		}

		$ip = $this->client_ip();
		if ( '' === $ip ) {
			return;
		}

		$settings = $this->settings();
		$limit    = max( 3, min( 100, absint( $settings['brute_force_max_attempts'] ) ) );
		$window   = max( 1, min( 1440, absint( $settings['brute_force_window'] ) ) ) * MINUTE_IN_SECONDS;
		$lockout  = max( 1, min( 10080, absint( $settings['brute_force_lockout'] ) ) ) * MINUTE_IN_SECONDS;
		$key      = $this->login_rate_key( $ip );
		$count    = (int) get_transient( $key );
		$count++;

		set_transient( $key, $count, $window );
		if ( $count >= $limit && false === get_transient( $key . '_blocked' ) ) {
			set_transient( $key . '_blocked', 1, $lockout );
			$this->log_event( 'login_rate_limit_triggered', 'critical', 'Adres IP osiągnął limit nieudanych logowań i został czasowo zablokowany.' );
		}
	}

	/**
	 * Clear the IP failure counter after a successful login.
	 *
	 * @param string  $user_login User login.
	 * @param WP_User $user       Authenticated user.
	 */
	public function clear_login_failures( $user_login, $user ) {
		$ip = $this->client_ip();
		if ( '' === $ip ) {
			return;
		}

		$key = $this->login_rate_key( $ip );
		delete_transient( $key );
		delete_transient( $key . '_blocked' );
	}


	/**
	 * Create a small, bounded event table. The schema version prevents repeated dbDelta calls.
	 */
	public function maybe_install_event_table() {
		if ( get_option( 'wp_security_event_db_version' ) === '1' ) {
			return;
		}
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table = $wpdb->prefix . 'wp_security_events';
		$charset = $wpdb->get_charset_collate();
		$sql = "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			created_at datetime NOT NULL,
			event_type varchar(64) NOT NULL,
			severity varchar(16) NOT NULL DEFAULT 'info',
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			details text NOT NULL,
			PRIMARY KEY  (id),
			KEY created_at (created_at),
			KEY event_type (event_type)
		) {$charset};";
		dbDelta( $sql );
		$installed = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) );
		if ( $installed === $table ) {
			update_option( 'wp_security_event_db_version', '1', false );
		}
	}

	/**
	 * Store a security event without secrets or personally identifying request payloads.
	 */
	private function log_event( $type, $severity = 'info', $details = '', $user_id = 0 ) {
		global $wpdb;
		$table = $wpdb->prefix . 'wp_security_events';
		$allowed = array( 'info', 'warning', 'critical' );
		$severity = in_array( $severity, $allowed, true ) ? $severity : 'info';
		$details = sanitize_text_field( (string) $details );
		$wpdb->insert(
			$table,
			array(
				'created_at' => current_time( 'mysql', true ),
				'event_type' => sanitize_key( $type ),
				'severity'   => $severity,
				'user_id'    => absint( $user_id ),
				'details'    => substr( $details, 0, 500 ),
			),
			array( '%s', '%s', '%s', '%d', '%s' )
		);
		$this->prune_events();
		if ( 'critical' === $severity || 'warning' === $severity ) {
			$this->maybe_send_alert( $type, $severity, $details );
		}
	}

	private function prune_events() {
		global $wpdb;
		$settings = $this->settings();
		$days = max( 7, min( 365, absint( $settings['event_retention_days'] ) ) );
		$table = $wpdb->prefix . 'wp_security_events';
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %s", gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS * $days ) ) );
		$wpdb->query( "DELETE FROM {$table} WHERE id NOT IN (SELECT id FROM (SELECT id FROM {$table} ORDER BY id DESC LIMIT 2000) AS retained)" );
	}

	private function maybe_send_alert( $type, $severity, $details ) {
		$settings = $this->settings();
		if ( empty( $settings['email_alerts_enabled'] ) ) {
			return;
		}
		$recipient = sanitize_email( $settings['alert_email'] );
		if ( ! is_email( $recipient ) ) {
			return;
		}
		$key = 'wpsec_alert_' . md5( $type . '|' . $severity );
		if ( get_transient( $key ) ) {
			return;
		}
		set_transient( $key, 1, 15 * MINUTE_IN_SECONDS );
		$subject = sprintf( '[%s] Zdarzenie bezpieczeństwa: %s', wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ), sanitize_text_field( $type ) );
		$body = sprintf( "Wykryto zdarzenie bezpieczeństwa.\n\nTyp: %s\nPoziom: %s\nSzczegóły: %s\nCzas UTC: %s\n\nZaloguj się do panelu WordPress, aby sprawdzić dziennik zdarzeń.", $type, $severity, $details, gmdate( 'Y-m-d H:i:s' ) );
		wp_mail( $recipient, $subject, $body );
	}

	public function log_failed_login( $username, $error = null ) {
		$this->log_event( 'login_failed', 'warning', 'Nieudana próba logowania; nazwa użytkownika pominięta.' );
	}

	public function log_successful_login( $username, $user ) {
		$this->log_event( 'login_success', 'info', 'Udane logowanie.', $user->ID );
	}

	public function log_user_created( $user_id ) {
		$this->log_event( 'user_created', 'warning', 'Utworzono konto użytkownika.', $user_id );
	}

	public function log_role_change( $user_id, $role, $old_roles ) {
		$old = is_array( $old_roles ) ? implode( ',', array_map( 'sanitize_key', $old_roles ) ) : '';
		$this->log_event( 'user_role_changed', 'warning', 'Zmieniono role: ' . $old . ' → ' . sanitize_key( $role ), $user_id );
	}

	public function log_plugin_activation( $plugin, $network_wide ) {
		$this->log_event( 'plugin_activated', 'info', 'Aktywowano wtyczkę: ' . sanitize_text_field( basename( $plugin ) ) );
	}

	public function log_plugin_deactivation( $plugin, $network_wide ) {
		$this->log_event( 'plugin_deactivated', 'warning', 'Dezaktywowano wtyczkę: ' . sanitize_text_field( basename( $plugin ) ) );
	}

	public function add_event_log_page() {
		add_submenu_page( 'options-general.php', __( 'Dziennik bezpieczeństwa', 'wp-security' ), __( 'Dziennik bezpieczeństwa', 'wp-security' ), 'manage_options', 'wp-security-events', array( $this, 'render_event_log_page' ) );
	}

	public function render_event_log_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		global $wpdb;
		$table = $wpdb->prefix . 'wp_security_events';
		$events = $wpdb->get_results( "SELECT id, created_at, event_type, severity, user_id, details FROM {$table} ORDER BY id DESC LIMIT 100" );
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Dziennik zdarzeń bezpieczeństwa', 'wp-security' ); ?></h1>
			<p><?php esc_html_e( 'Ostatnie 100 zdarzeń. Hasła, tokeny, cookies i adresy IP nie są zapisywane.', 'wp-security' ); ?></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block">
				<input type="hidden" name="action" value="wp_security_clear_events"><?php wp_nonce_field( 'wp_security_clear_events' ); ?>
				<?php submit_button( __( 'Wyczyść dziennik', 'wp-security' ), 'delete', 'submit', false ); ?>
			</form>
			<table class="widefat striped" style="margin-top:16px"><thead><tr><th><?php esc_html_e( 'Data UTC', 'wp-security' ); ?></th><th><?php esc_html_e( 'Zdarzenie', 'wp-security' ); ?></th><th><?php esc_html_e( 'Poziom', 'wp-security' ); ?></th><th><?php esc_html_e( 'Użytkownik', 'wp-security' ); ?></th><th><?php esc_html_e( 'Szczegóły', 'wp-security' ); ?></th></tr></thead><tbody>
			<?php if ( $events ) : foreach ( $events as $event ) : ?>
				<tr><td><?php echo esc_html( $event->created_at ); ?></td><td><?php echo esc_html( $event->event_type ); ?></td><td><?php echo esc_html( $event->severity ); ?></td><td><?php echo esc_html( $event->user_id ? get_the_author_meta( 'user_login', $event->user_id ) : '—' ); ?></td><td><?php echo esc_html( $event->details ); ?></td></tr>
			<?php endforeach; else : ?><tr><td colspan="5"><?php esc_html_e( 'Brak zdarzeń.', 'wp-security' ); ?></td></tr><?php endif; ?>
			</tbody></table>
		</div>
		<?php
	}

	public function clear_events() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Brak uprawnień.', 'wp-security' ) );
		}
		check_admin_referer( 'wp_security_clear_events' );
		global $wpdb;
		$table = $wpdb->prefix . 'wp_security_events';
		$wpdb->query( "DELETE FROM {$table}" );
		$this->log_event( 'event_log_cleared', 'warning', 'Administrator wyczyścił dziennik zdarzeń.' );
		wp_safe_redirect( admin_url( 'options-general.php?page=wp-security-events' ) );
		exit;
	}

	private function audit_results() {
		$results = array();
		$settings = $this->settings();
		$results[] = array( 'Blokada XML-RPC', ! empty( $settings['block_xmlrpc'] ) ? 'Aktywna' : 'Wyłączona', 'Blokuje cały endpoint XML-RPC.' );
		$results[] = array( 'Ograniczenie REST API użytkowników', ! empty( $settings['restrict_user_rest'] ) ? 'Aktywne' : 'Wyłączone', 'Dotyczy anonimowych żądań do endpointów użytkowników.' );
		$turnstile_ready = ! empty( $settings['turnstile_enabled'] ) && '' !== $this->turnstile_site_key() && '' !== $this->turnstile_secret_key();
		$results[] = array( 'CAPTCHA Turnstile', $turnstile_ready ? 'Aktywna i skonfigurowana' : ( ! empty( $settings['turnstile_enabled'] ) ? 'Włączona, ale niekompletna' : 'Wyłączona' ), 'Ochrona standardowego formularza logowania.' );
		$results[] = array( 'Ochrona brute force', ! empty( $settings['brute_force_enabled'] ) && !( defined( 'WP_SECURITY_DISABLE_BRUTE_FORCE' ) && WP_SECURITY_DISABLE_BRUTE_FORCE ) ? 'Aktywna' : 'Wyłączona', 'Limit prób oparty o REMOTE_ADDR.' );
		$results[] = array( 'Awaryjne wyłączenie 2FA', ( defined( 'WP_SECURITY_DISABLE_2FA' ) && WP_SECURITY_DISABLE_2FA ) ? 'Aktywne' : 'Nieaktywne', 'Stała WP_SECURITY_DISABLE_2FA tymczasowo pomija weryfikację TOTP.' );
		$results[] = array( 'HTTPS', is_ssl() ? 'OK' : 'Ostrzeżenie', is_ssl() ? 'Strona jest obsługiwana przez HTTPS.' : 'WordPress nie wykrywa HTTPS; sprawdź certyfikat i konfigurację proxy.' );
		$results[] = array( 'WP_DEBUG', ( defined( 'WP_DEBUG' ) && WP_DEBUG ) ? 'Ostrzeżenie' : 'OK', ( defined( 'WP_DEBUG' ) && WP_DEBUG ) ? 'WP_DEBUG jest włączony.' : 'WP_DEBUG jest wyłączony lub nieustawiony.' );
		$results[] = array( 'WP_DEBUG_DISPLAY', ( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ) ? 'Ostrzeżenie' : 'OK', ( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ) ? 'Błędy mogą być wyświetlane odwiedzającym.' : 'Wyświetlanie błędów jest wyłączone lub nieustawione.' );
		$results[] = array( 'DISALLOW_FILE_EDIT', ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) ? 'OK' : 'Zalecenie', ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) ? 'Edytor plików w panelu jest zablokowany.' : 'Rozważ dodanie DISALLOW_FILE_EDIT=true do wp-config.php.' );
		$results[] = array( 'Automatyczne aktualizacje', ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) ? 'Ostrzeżenie' : 'OK', ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) ? 'Automatyczne aktualizacje są wyłączone.' : 'Brak globalnej blokady automatycznych aktualizacji.' );
		$results[] = array( 'Wersja WordPress', get_bloginfo( 'version' ), 'Aktualna wersja rdzenia WordPress.' );
		$core_updates = get_site_transient( 'update_core' );
		$core_update_count = 0;
		if ( $core_updates && ! empty( $core_updates->updates ) && is_array( $core_updates->updates ) ) {
			foreach ( $core_updates->updates as $core_update ) {
				if ( isset( $core_update->response ) && 'upgrade' === $core_update->response ) { $core_update_count++; }
			}
		}
		$results[] = array( 'Aktualizacje rdzenia', $core_update_count ? 'Dostępna aktualizacja' : 'Brak wykrytych', 'Liczba aktualizacji w zapisanym raporcie WordPressa.' );
		$plugin_updates = get_site_transient( 'update_plugins' );
		$plugin_count = ( $plugin_updates && ! empty( $plugin_updates->response ) && is_array( $plugin_updates->response ) ) ? count( $plugin_updates->response ) : 0;
		$theme_updates = get_site_transient( 'update_themes' );
		$theme_count = ( $theme_updates && ! empty( $theme_updates->response ) && is_array( $theme_updates->response ) ) ? count( $theme_updates->response ) : 0;
		$results[] = array( 'Aktualizacje wtyczek', $plugin_count ? 'Do aktualizacji: ' . $plugin_count : 'Brak wykrytych', 'Liczba aktualizacji dostępnych w zapisanym raporcie WordPressa.' );
		$results[] = array( 'Aktualizacje motywów', $theme_count ? 'Do aktualizacji: ' . $theme_count : 'Brak wykrytych', 'Liczba aktualizacji dostępnych w zapisanym raporcie WordPressa.' );
		$results[] = array( 'DISALLOW_FILE_MODS', ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) ? 'Ostrzeżenie' : 'OK', ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) ? 'Instalacja i aktualizacje z panelu są zablokowane — upewnij się, że masz inny proces aktualizacji.' : 'Brak globalnej blokady instalacji i aktualizacji.' );
		$results[] = array( 'Wersja PHP', PHP_VERSION, 'Wersja środowiska PHP.' );
		$results[] = array( 'Uprawnienia katalogu uploads', wp_is_writable( WP_CONTENT_DIR . '/uploads' ) ? 'Zapisywalny' : 'Nieznane / brak zapisu', 'Katalog uploads powinien umożliwiać zapis WordPressowi, ale nie wykonywanie skryptów przez serwer WWW.' );
		$admins = get_users( array( 'role' => 'administrator', 'fields' => 'ID' ) );
		$without_2fa = 0;
		foreach ( $admins as $admin_id ) {
			if ( ! get_user_meta( $admin_id, '_wp_security_totp_enabled', true ) ) {
				$without_2fa++;
			}
		}
		$results[] = array( '2FA administratorów', $without_2fa ? 'Zalecenie' : 'OK', sprintf( '%d kont administratorów bez aktywnego 2FA.', $without_2fa ) );
		return $results;
	}



	/**
	 * Render a consistent accessible toggle for a boolean plugin setting.
	 */
	private function render_setting_toggle( $name, $checked, $label, $description = '' ) {
		$id = 'wp-security-toggle-' . sanitize_html_class( str_replace( array( '[', ']' ), '-', $name ) );
		?>
		<div class="wp-security-setting-control">
			<label class="wp-security-toggle" for="<?php echo esc_attr( $id ); ?>">
				<span class="screen-reader-text"><?php echo esc_html( $label ); ?></span>
				<input type="hidden" name="<?php echo esc_attr( $name ); ?>" value="0">
				<input type="checkbox" id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $name ); ?>" value="1" <?php checked( $checked ); ?>>
				<span class="wp-security-toggle-track" aria-hidden="true"></span>
			</label>
			<span class="wp-security-setting-label"><?php echo esc_html( $label ); ?></span>
			<?php if ( '' !== $description ) : ?><p class="description"><?php echo esc_html( $description ); ?></p><?php endif; ?>
		</div>
		<?php
	}


	/**
	 * Safely repair supported wp-config.php constants from the administration panel.
	 */
	public function repair_config_setting() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Nie masz uprawnień do wykonania tej czynności.', 'wp-security' ) );
		}
		check_admin_referer( 'wp_security_repair_config' );

		$setting = isset( $_POST['config_setting'] ) ? sanitize_key( wp_unslash( $_POST['config_setting'] ) ) : '';
		$repairs = array(
			'wp_debug_display'   => 'WP_DEBUG_DISPLAY',
			'disallow_file_edit' => 'DISALLOW_FILE_EDIT',
		);
		if ( ! isset( $repairs[ $setting ] ) ) {
			$this->redirect_config_repair( 'error', 'Nieobsługiwana zmiana konfiguracji.' );
		}
		$enabled  = isset( $_POST['config_enabled'] ) && '1' === (string) wp_unslash( $_POST['config_enabled'] );
		$constant = $repairs[ $setting ];
		$value    = $enabled ? 'true' : 'false';

		$config = ABSPATH . 'wp-config.php';
		if ( ! file_exists( $config ) ) {
			$parent_config = dirname( untrailingslashit( ABSPATH ) ) . '/wp-config.php';
			if ( file_exists( $parent_config ) ) {
				$config = $parent_config;
			}
		}
		if ( ! is_file( $config ) || is_link( $config ) || ! is_readable( $config ) || ! is_writable( $config ) ) {
			$this->redirect_config_repair( 'error', 'Plik wp-config.php nie istnieje, jest niedostępny lub nie ma uprawnień do zapisu.' );
		}

		$contents = file_get_contents( $config );
		if ( false === $contents || false === strpos( $contents, '<?php' ) ) {
			$this->redirect_config_repair( 'error', 'Nie udało się bezpiecznie odczytać pliku wp-config.php.' );
		}

		$pattern = '/define\s*\(\s*([\'"])' . preg_quote( $constant, '/' ) . '\1\s*,\s*(true|false)\s*\)\s*;/i';
		$count   = preg_match_all( $pattern, $contents );
		if ( false === $count || $count > 1 ) {
			$this->redirect_config_repair( 'error', 'Nie udało się jednoznacznie ustalić definicji tej stałej. Sprawdź wp-config.php ręcznie.' );
		}
		$custom_pattern = "/define\s*\(\s*['\"]" . preg_quote( $constant, '/' ) . "['\"]\s*,/i";
		if ( 0 === $count && preg_match( $custom_pattern, $contents ) ) {
			$this->redirect_config_repair( 'error', 'Stała jest zdefiniowana w niestandardowej postaci. Wtyczka nie zmieni jej automatycznie.' );
		}

		$definition = "define( '" . $constant . "', " . $value . ' );';
		if ( 1 === $count ) {
			$updated = preg_replace( $pattern, $definition, $contents, 1, $replaced );
			if ( 1 !== $replaced ) {
				$this->redirect_config_repair( 'error', 'Nie udało się zmienić istniejącej definicji.' );
			}
			$contents = $updated;
		} elseif ( $enabled ) {
			$inserted = false;
			$markers  = array(
				"/^\s*require_once\s+ABSPATH\s*\.\s*['\"]wp-settings\.php['\"]\s*;/m",
				"/^\s*require_once\s+.*wp-settings\.php.*;/m",
			);
			foreach ( $markers as $marker ) {
				$updated = preg_replace( $marker, $definition . "\n" . '$0', $contents, 1, $replaced );
				if ( 1 === $replaced ) {
					$contents = $updated;
					$inserted = true;
					break;
				}
			}
			if ( ! $inserted ) {
				$this->redirect_config_repair( 'error', 'Nie znaleziono bezpiecznego miejsca na dodanie stałej. Zmodyfikuj wp-config.php ręcznie.' );
			}
		} else {
			$this->redirect_config_repair( 'success', 'Ustawienie jest już wyłączone. Plik wp-config.php nie wymagał zmian.' );
		}

		/*
		 * Do not leave a plaintext copy of wp-config.php in a generic temporary
		 * directory. Stage the replacement beside the original for an atomic
		 * same-filesystem rename; the original remains untouched on write failure.
		 */
		$temp        = dirname( $config ) . '/.wp-security-config-' . wp_generate_password( 24, false, false ) . '.tmp';
		$permissions = @fileperms( $config );
		$handle      = @fopen( $temp, 'x' );
		if ( false === $handle ) {
			$this->redirect_config_repair( 'error', 'Nie udało się bezpiecznie utworzyć pliku tymczasowego. Oryginalny plik nie został zmieniony.' );
		}
		@chmod( $temp, 0600 );
		$written = fwrite( $handle, $contents );
		$flushed = fflush( $handle );
		fclose( $handle );
		if ( false === $written || strlen( $contents ) !== $written || ! $flushed ) {
			@unlink( $temp );
			$this->redirect_config_repair( 'error', 'Nie udało się w całości zapisać pliku tymczasowego. Oryginalny plik nie został zmieniony.' );
		}
		if ( false !== $permissions && ! @chmod( $temp, $permissions & 0777 ) ) {
			@unlink( $temp );
			$this->redirect_config_repair( 'error', 'Nie udało się zachować uprawnień pliku wp-config.php. Oryginalny plik nie został zmieniony.' );
		}
		if ( ! @rename( $temp, $config ) ) {
			@unlink( $temp );
			$this->redirect_config_repair( 'error', 'Nie udało się podmienić wp-config.php. Oryginalny plik pozostał bez zmian.' );
		}
		$this->log_event( 'config_security_toggled', 'info', 'Zmieniono ' . $constant . ' na ' . $value . '.', get_current_user_id() );
		$this->redirect_config_repair( 'success', 'Zmieniono ' . $constant . '. Zmiana będzie aktywna po kolejnym żądaniu WordPressa.' );
	}

	private function redirect_config_repair( $status, $message ) {
		set_transient( 'wp_security_config_repair_' . get_current_user_id(), array( 'status' => $status, 'message' => $message ), 60 );
		wp_safe_redirect( admin_url( 'options-general.php?page=wp-security&config-repair=' . rawurlencode( $status ) ) );
		exit;
	}

	private function audit_status_meta( $label, $status ) {
		if ( 'Awaryjne wyłączenie 2FA' === $label && 'Aktywne' === $status ) {
			return array( 'level' => 'warning', 'symbol' => '!' );
		}
		if ( false !== strpos( $status, 'niekompletna' ) || false !== strpos( $status, 'Ostrzeżenie' ) || false !== strpos( $status, 'Zalecenie' ) || false !== strpos( $status, 'Dostępna aktualizacja' ) || false !== strpos( $status, 'Do aktualizacji' ) ) {
			return array( 'level' => 'warning', 'symbol' => '!' );
		}
		if ( false !== strpos( $status, 'Nieznane' ) || false !== strpos( $status, 'brak zapisu' ) ) {
			return array( 'level' => 'critical', 'symbol' => '×' );
		}
		if ( in_array( $status, array( 'OK', 'Aktywna', 'Aktywne', 'Aktywna i skonfigurowana', 'Nieaktywne', 'Brak wykrytych' ), true ) ) {
			return array( 'level' => 'good', 'symbol' => '✓' );
		}
		if ( in_array( $status, array( 'Wyłączona', 'Wyłączone', 'Zapisywalny' ), true ) ) {
			return array( 'level' => 'info', 'symbol' => 'i' );
		}
		return array( 'level' => 'info', 'symbol' => 'i' );
	}

	private function audit_recommendation( $label, $status ) {
		$recommendations = array(
			'Blokada XML-RPC' => 'Zalecane: pozostaw włączone, chyba że konkretna integracja wymaga XML-RPC.',
			'Ograniczenie REST API użytkowników' => 'Zalecane: pozostaw włączone, jeśli publiczna lista autorów nie jest potrzebna.',
			'CAPTCHA Turnstile' => 'Dodaj Site key i Secret key w zakładce CAPTCHA logowania. Jeśli nie używasz Turnstile, możesz pozostawić tę funkcję wyłączoną.',
			'Ochrona brute force' => 'Włącz po sprawdzeniu REMOTE_ADDR. Za reverse proxy najpierw skonfiguruj prawidłowe IP klienta, aby nie blokować wszystkich odwiedzających.',
			'Awaryjne wyłączenie 2FA' => 'Usuń WP_SECURITY_DISABLE_2FA lub ustaw false w wp-config.php po zakończeniu awaryjnego dostępu.',
			'HTTPS' => 'Skonfiguruj certyfikat SSL i wymuś HTTPS w całej witrynie. Jeśli używasz proxy, sprawdź jego przekazywanie HTTPS do WordPressa.',
			'WP_DEBUG' => 'Na produkcji ustaw WP_DEBUG na false. Do diagnostyki używaj logowania do pliku, nie wyświetlania błędów odwiedzającym.',
			'WP_DEBUG_DISPLAY' => 'Ustaw WP_DEBUG_DISPLAY na false, aby komunikaty PHP nie trafiały do kodu strony.',
			'DISALLOW_FILE_EDIT' => 'Dodaj define( \'DISALLOW_FILE_EDIT\', true ); do wp-config.php. To wyłącza edytor plików w panelu.',
			'Automatyczne aktualizacje' => 'Nie wyłączaj aktualizacji bez alternatywnego, regularnego procesu aktualizowania WordPressa.',
			'Wersja WordPress' => 'Utrzymuj WordPress na aktualnej, wspieranej wersji.',
			'Aktualizacje rdzenia' => 'Sprawdź dostępne aktualizacje w Kokpit → Aktualizacje i wykonaj kopię zapasową przed aktualizacją.',
			'Aktualizacje wtyczek' => 'Zaktualizuj wtyczki po sprawdzeniu zgodności i wykonaniu kopii zapasowej.',
			'Aktualizacje motywów' => 'Zaktualizuj motywy po sprawdzeniu zmian i wykonaniu kopii zapasowej.',
			'DISALLOW_FILE_MODS' => 'Jeśli aktualizujesz ręcznie lub przez własny updater, upewnij się, że ten proces działa i jest regularny.',
			'Wersja PHP' => 'Korzystaj z aktualnej, wspieranej wersji PHP dostępnej u dostawcy hostingu.',
			'Uprawnienia katalogu uploads' => 'Zapis jest potrzebny WordPressowi. Dodatkowo zablokuj wykonywanie PHP w uploads po stronie serwera WWW.',
			'2FA administratorów' => 'Włącz 2FA na każdym koncie administratora. Konfigurację znajdziesz na stronie Profil użytkownika.',
		);
		if ( isset( $recommendations[ $label ] ) ) {
			return $recommendations[ $label ];
		}
		return 'Sprawdź tę pozycję i dostosuj ustawienie do sposobu działania witryny.';
	}

	public function run_integrity_scan() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Brak uprawnień.', 'wp-security' ) );
		}
		check_admin_referer( 'wp_security_integrity_scan' );
		$results = array();
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$checksums = function_exists( 'get_core_checksums' ) ? get_core_checksums( get_bloginfo( 'version' ), get_locale() ) : false;
		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			$results[] = 'Nie udało się pobrać sum kontrolnych WordPressa — wynik kontroli rdzenia jest niepełny.';
		} else {
			foreach ( $checksums as $file => $checksum ) {
				$path = ABSPATH . $file;
				if ( ! is_file( $path ) || ! is_readable( $path ) ) {
					$results[] = $file . ' (brak pliku lub brak odczytu)';
				} else {
					$actual = md5_file( $path );
					if ( false === $actual || ! hash_equals( (string) $checksum, (string) $actual ) ) {
						$results[] = $file . ' (niezgodna suma kontrolna)';
					}
				}
			}
		}
		$uploads = wp_upload_dir();
		$base = isset( $uploads['basedir'] ) && ! empty( $uploads['basedir'] ) ? $uploads['basedir'] : '';
		$count = 0;
		$scanned = 0;
		if ( $base && is_dir( $base ) && is_readable( $base ) ) {
			try {
				$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ) );
				foreach ( $iterator as $file ) {
					$scanned++;
					if ( $scanned > 20000 ) {
						$results[] = 'Przerwano skan uploads po sprawdzeniu 20 000 wpisów — wynik jest częściowy.';
						break;
					}
					if ( $file->isFile() && preg_match( '/\.(php[0-9]?|phtml|phar|cgi|pl|py|sh)$/i', $file->getFilename() ) ) {
						$results[] = 'uploads/' . ltrim( str_replace( $base, '', $file->getPathname() ), DIRECTORY_SEPARATOR ) . ' (plik wykonywalny — sprawdź ręcznie)';
						$count++;
						if ( $count >= 500 ) {
							$results[] = 'Przerwano listę plików uploads po osiągnięciu limitu 500 pozycji.';
							break;
						}
					}
				}
			} catch ( Exception $exception ) {
				$results[] = 'Nie udało się odczytać całego katalogu uploads.';
			}
		} else {
			$results[] = 'Katalog uploads nie istnieje lub nie jest czytelny — skan plików pominięto.';
		}
		set_transient( 'wp_security_integrity_results', array_slice( $results, 0, 500 ), 10 * MINUTE_IN_SECONDS );
		$this->log_event( 'integrity_scan', empty( $results ) ? 'info' : 'warning', sprintf( 'Skan integralności zakończony. Pozycje do sprawdzenia: %d.', count( $results ) ) );
		wp_safe_redirect( admin_url( 'options-general.php?page=wp-security&integrity-scan=done' ) );
		exit;
	}

	private function totp_secret( $user_id ) {
		$stored = get_user_meta( $user_id, '_wp_security_totp_secret', true );
		if ( ! $stored || ! function_exists( 'openssl_decrypt' ) ) {
			return '';
		}
		$parts = explode( ':', $stored );
		if ( count( $parts ) !== 4 || 'v1' !== $parts[0] ) {
			return '';
		}
		$iv  = base64_decode( $parts[1], true );
		$tag = base64_decode( $parts[2], true );
		$data = base64_decode( $parts[3], true );
		if ( false === $iv || false === $tag || false === $data || 12 !== strlen( $iv ) || 16 !== strlen( $tag ) ) {
			return '';
		}
		$secret = openssl_decrypt( $data, 'aes-256-gcm', hash( 'sha256', wp_salt( 'auth' ), true ), OPENSSL_RAW_DATA, $iv, $tag );
		return is_string( $secret ) ? $secret : '';
	}

	private function store_totp_secret( $user_id, $secret ) {
		if ( ! function_exists( 'openssl_encrypt' ) ) {
			return false;
		}
		$iv = random_bytes( 12 );
		$tag = '';
		$encrypted = openssl_encrypt( $secret, 'aes-256-gcm', hash( 'sha256', wp_salt( 'auth' ), true ), OPENSSL_RAW_DATA, $iv, $tag, '', 16 );
		if ( false === $encrypted || 16 !== strlen( $tag ) ) {
			return false;
		}
		update_user_meta( $user_id, '_wp_security_totp_secret', 'v1:' . base64_encode( $iv ) . ':' . base64_encode( $tag ) . ':' . base64_encode( $encrypted ) );
		return true;
	}

	private function base32_encode_secret( $data ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits = '';
		foreach ( str_split( $data ) as $char ) { $bits .= str_pad( decbin( ord( $char ) ), 8, '0', STR_PAD_LEFT ); }
		$out = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) { if ( strlen( $chunk ) === 5 ) { $out .= $alphabet[ bindec( $chunk ) ]; } }
		return $out;
	}

	private function base32_decode_secret( $secret ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits = '';
		foreach ( str_split( strtoupper( str_replace( '=', '', $secret ) ) ) as $char ) {
			$pos = strpos( $alphabet, $char );
			if ( false === $pos ) { return ''; }
			$bits .= str_pad( decbin( $pos ), 5, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 8 ) as $chunk ) { if ( strlen( $chunk ) === 8 ) { $out .= chr( bindec( $chunk ) ); } }
		return $out;
	}

	/** Return the matching TOTP time counter, or false for an invalid code. */
	private function matching_totp_counter( $secret, $code ) {
		$code = preg_replace( '/\\D/', '', (string) $code );
		if ( 6 !== strlen( $code ) ) { return false; }
		$key = $this->base32_decode_secret( $secret );
		if ( '' === $key ) { return false; }
		$counter = (int) floor( time() / 30 );
		for ( $offset = -1; $offset <= 1; $offset++ ) {
			$candidate = $counter + $offset;
			if ( $candidate < 0 ) { continue; }
			$binary = pack( 'N*', 0 ) . pack( 'N*', $candidate );
			$hash = hash_hmac( 'sha1', $binary, $key, true );
			$index = ord( $hash[19] ) & 0x0F;
			$value = ( ( ord( $hash[$index] ) & 0x7F ) << 24 ) | ( ( ord( $hash[$index + 1] ) & 0xFF ) << 16 ) | ( ( ord( $hash[$index + 2] ) & 0xFF ) << 8 ) | ( ord( $hash[$index + 3] ) & 0xFF );
			if ( hash_equals( str_pad( (string) ( $value % 1000000 ), 6, '0', STR_PAD_LEFT ), $code ) ) { return $candidate; }
		}
		return false;
	}

	private function verify_totp_code( $secret, $code ) {
		return false !== $this->matching_totp_counter( $secret, $code );
	}

	/** Consume a TOTP time step exactly once per administrator account. */
	private function consume_totp_code( $user_id, $secret, $code ) {
		$counter = $this->matching_totp_counter( $secret, $code );
		if ( false === $counter ) { return false; }
		$user_id = absint( $user_id );
		$lock_key = 'wp_security_totp_lock_' . $user_id;
		$lock_time = get_option( $lock_key, false );
		if ( false !== $lock_time && ( time() - (int) $lock_time ) > 30 ) { delete_option( $lock_key ); }
		if ( ! add_option( $lock_key, time(), '', 'no' ) ) { return false; }
		try {
			$last_counter = get_user_meta( $user_id, '_wp_security_totp_last_counter', true );
			if ( '' !== $last_counter && (int) $last_counter >= $counter ) { return false; }
			update_user_meta( $user_id, '_wp_security_totp_last_counter', $counter );
			return true;
		} finally {
			delete_option( $lock_key );
		}
	}

	public function render_2fa_profile() {
		global $pagenow;
		$user_id = get_current_user_id();
		if ( 'profile.php' !== $pagenow || ! current_user_can( 'manage_options' ) || ! $user_id ) {
			return;
		}
		$active  = get_user_meta( $user_id, '_wp_security_totp_enabled', true );
		$pending = get_user_meta( $user_id, '_wp_security_totp_pending', true );
		$codes   = get_transient( 'wp_security_recovery_once_' . $user_id );
		if ( $codes ) {
			delete_transient( 'wp_security_recovery_once_' . $user_id );
		}
		?>
		<div class="notice notice-info" style="padding:12px 16px;max-width:900px">
			<h2 id="wp-security-totp"><?php esc_html_e( 'WP Security — uwierzytelnianie dwuskładnikowe', 'wp-security' ); ?></h2>
			<?php if ( $active ) : ?>
				<p><strong><?php esc_html_e( '2FA jest aktywne dla tego konta.', 'wp-security' ); ?></strong></p>
				<?php if ( $codes ) : ?><div class="notice notice-warning"><p><strong><?php esc_html_e( 'Zapisz kody odzyskiwania — zostaną pokazane tylko raz:', 'wp-security' ); ?></strong></p><code><?php echo esc_html( implode( '  ', $codes ) ); ?></code></div><?php endif; ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wp_security_2fa_setup"><input type="hidden" name="mode" value="disable"><?php wp_nonce_field( 'wp_security_2fa_setup' ); ?><?php submit_button( __( 'Wyłącz 2FA dla tego konta', 'wp-security' ), 'delete', 'submit', false ); ?></form>
			<?php else : ?>
				<p><?php esc_html_e( '2FA nie jest aktywne. Włącz je dla tego konta administratora.', 'wp-security' ); ?></p>
				<?php if ( ! $pending ) : ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wp_security_2fa_setup"><input type="hidden" name="mode" value="begin"><?php wp_nonce_field( 'wp_security_2fa_setup' ); ?><?php submit_button( __( 'Rozpocznij konfigurację 2FA', 'wp-security' ), 'secondary', 'submit', false ); ?></form>
				<?php else : ?>
					<?php
					$user    = get_userdata( $user_id );
					$account = $user ? $user->user_login : (string) $user_id;
					$issuer  = 'WP Security';
					$label   = rawurlencode( $issuer . ':' . $account );
					$otpauth = 'otpauth://totp/' . $label . '?secret=' . rawurlencode( $pending ) . '&issuer=' . rawurlencode( $issuer ) . '&algorithm=SHA1&digits=6&period=30';
					?>
					<p><?php esc_html_e( 'Zeskanuj kod QR w aplikacji uwierzytelniającej (np. Google Authenticator, Microsoft Authenticator, Aegis lub 2FAS). Klucz możesz też skopiować ręcznie.', 'wp-security' ); ?></p>
					<div class="wp-security-totp-setup" style="display:flex;align-items:center;gap:24px;flex-wrap:wrap;margin:16px 0;padding:18px;background:#fff;border:1px solid #dcdcde;border-radius:8px;max-width:560px">
						<div id="wp-security-totp-qr" role="img" aria-label="<?php esc_attr_e( 'Kod QR do skonfigurowania uwierzytelniania dwuskładnikowego', 'wp-security' ); ?>" style="width:220px;height:220px;display:flex;align-items:center;justify-content:center;flex:0 0 220px"></div>
						<div style="min-width:220px;flex:1"><strong><?php esc_html_e( 'Klucz konfiguracyjny', 'wp-security' ); ?></strong><p style="margin:8px 0"><code style="display:inline-block;overflow-wrap:anywhere;user-select:all"><?php echo esc_html( $pending ); ?></code></p><p class="description"><?php esc_html_e( 'Jeśli nie możesz zeskanować kodu, dodaj konto ręcznie, używając powyższego klucza.', 'wp-security' ); ?></p></div>
					</div>
					<script src="<?php echo esc_url( plugin_dir_url( __FILE__ ) . 'assets/qrcode.min.js' ); ?>"></script>
					<script>
					(function () {
						var target = document.getElementById('wp-security-totp-qr');
						var payload = <?php echo wp_json_encode( $otpauth ); ?>;
						if (target && window.QRCode) {
							new window.QRCode(target, { text: payload, width: 220, height: 220, colorDark: '#111827', colorLight: '#ffffff', correctLevel: window.QRCode.CorrectLevel.M });
						} else if (target) {
							target.textContent = <?php echo wp_json_encode( __( 'Nie udało się wygenerować kodu QR. Użyj klucza ręcznego.', 'wp-security' ) ); ?>;
						}
					})();
					</script>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="wp_security_2fa_setup"><input type="hidden" name="mode" value="confirm"><?php wp_nonce_field( 'wp_security_2fa_setup' ); ?><input type="text" name="totp_code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required><?php submit_button( __( 'Potwierdź i włącz 2FA', 'wp-security' ), 'primary', 'submit', false ); ?></form>
				<?php endif; ?>
			<?php endif; ?>
		</div>
		<?php
	}

	public function handle_2fa_setup() {
		if ( ! current_user_can( 'manage_options' ) ) { wp_die( esc_html__( 'Brak uprawnień.', 'wp-security' ) ); }
		check_admin_referer( 'wp_security_2fa_setup' );
		$user_id = get_current_user_id();
		$mode = isset( $_POST['mode'] ) ? sanitize_key( wp_unslash( $_POST['mode'] ) ) : '';
		if ( 'begin' === $mode ) {
			$secret = $this->base32_encode_secret( random_bytes( 20 ) );
			update_user_meta( $user_id, '_wp_security_totp_pending', $secret );
		} elseif ( 'confirm' === $mode ) {
			$secret = get_user_meta( $user_id, '_wp_security_totp_pending', true );
			$code = isset( $_POST['totp_code'] ) ? sanitize_text_field( wp_unslash( $_POST['totp_code'] ) ) : '';
			if ( ! $secret || ! $this->verify_totp_code( $secret, $code ) || ! $this->store_totp_secret( $user_id, $secret ) ) {
				wp_die( esc_html__( 'Kod jest nieprawidłowy lub szyfrowanie nie jest dostępne. Spróbuj ponownie.', 'wp-security' ) );
			}
			delete_user_meta( $user_id, '_wp_security_totp_pending' );
			$recovery = array();
			$hashes = array();
			for ( $i = 0; $i < 8; $i++ ) { $plain = strtoupper( wp_generate_password( 10, false, false ) ); $recovery[] = $plain; $hashes[] = wp_hash_password( $plain ); }
			update_user_meta( $user_id, '_wp_security_totp_recovery', $hashes );
			update_user_meta( $user_id, '_wp_security_totp_enabled', 1 );
			set_transient( 'wp_security_recovery_once_' . $user_id, $recovery, 5 * MINUTE_IN_SECONDS );
			$this->log_event( 'admin_2fa_enabled', 'info', 'Administrator włączył 2FA.', $user_id );
		} elseif ( 'disable' === $mode ) {
			delete_user_meta( $user_id, '_wp_security_totp_enabled' );
			delete_user_meta( $user_id, '_wp_security_totp_secret' );
			delete_user_meta( $user_id, '_wp_security_totp_pending' );
			delete_user_meta( $user_id, '_wp_security_totp_recovery' );
			$this->log_event( 'admin_2fa_disabled', 'critical', 'Administrator wyłączył 2FA.', $user_id );
		}
		wp_safe_redirect( admin_url( 'profile.php#wp-security-totp' ) );
		exit;
	}

	public function verify_admin_totp( $user, $username, $password ) {
		if ( defined( 'WP_SECURITY_DISABLE_2FA' ) && WP_SECURITY_DISABLE_2FA ) {
			return $user;
		}
		if ( ! ( $user instanceof WP_User ) || ! isset( $_POST['log'], $_POST['pwd'] ) || ! get_user_meta( $user->ID, '_wp_security_totp_enabled', true ) ) {
			return $user;
		}
		$ip = $this->client_ip();
		$attempt_key = 'wpsec_2fa_' . hash_hmac( 'sha256', $user->ID . '|' . $ip, wp_salt( 'auth' ) );
		if ( get_transient( $attempt_key . '_blocked' ) ) {
			return new WP_Error( 'wp_security_2fa_rate_limited', __( 'Zbyt wiele nieudanych kodów 2FA. Spróbuj ponownie za 10 minut.', 'wp-security' ) );
		}
		$code = isset( $_POST['wp_security_totp'] ) ? sanitize_text_field( wp_unslash( $_POST['wp_security_totp'] ) ) : '';
		$secret = $this->totp_secret( $user->ID );
		if ( $secret && $this->consume_totp_code( $user->ID, $secret, $code ) ) {
			delete_transient( $attempt_key );
			delete_transient( $attempt_key . '_blocked' );
			return $user;
		}
		$hashes = get_user_meta( $user->ID, '_wp_security_totp_recovery', true );
		if ( is_array( $hashes ) && '' !== $code ) {
			foreach ( $hashes as $index => $hash ) {
				if ( wp_check_password( strtoupper( $code ), $hash ) ) {
					unset( $hashes[ $index ] );
					update_user_meta( $user->ID, '_wp_security_totp_recovery', array_values( $hashes ) );
					delete_transient( $attempt_key );
					delete_transient( $attempt_key . '_blocked' );
					$this->log_event( 'admin_2fa_recovery_used', 'critical', 'Użyto jednorazowego kodu odzyskiwania.', $user->ID );
					return $user;
				}
			}
		}
		$attempts = (int) get_transient( $attempt_key ) + 1;
		set_transient( $attempt_key, $attempts, 10 * MINUTE_IN_SECONDS );
		if ( $attempts >= 5 ) {
			set_transient( $attempt_key . '_blocked', 1, 10 * MINUTE_IN_SECONDS );
			$this->log_event( 'admin_2fa_rate_limited', 'critical', 'Ograniczono próby weryfikacji 2FA.', $user->ID );
		}
		return new WP_Error( 'wp_security_2fa_required', __( 'Wprowadź poprawny kod uwierzytelniania dwuskładnikowego.', 'wp-security' ) );
	}

	/**
	 * Register the WP Security overview widget on the WordPress dashboard.
	 */
	public function register_dashboard_widget() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		wp_add_dashboard_widget(
			'wp_security_dashboard_widget',
			__( 'WP Security — stan zabezpieczeń', 'wp-security' ),
			array( $this, 'render_dashboard_widget' )
		);
	}

	/**
	 * Render a concise dashboard summary combining the audit and recent security log.
	 */
	public function render_dashboard_widget() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		global $wpdb;
		$table       = $wpdb->prefix . 'wp_security_events';
		$table_found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
		$log_ready   = ( $table === $table_found );
		$log_count   = 0;
		$events      = array();

		if ( $log_ready ) {
			$since = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
			$log_count = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT COUNT(*) FROM {$table} WHERE severity IN ('warning','critical') AND created_at >= %s",
					$since
				)
			);
			$events = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT created_at, event_type, severity, details FROM {$table} WHERE severity IN ('warning','critical') AND created_at >= %s ORDER BY id DESC LIMIT 3",
					$since
				)
			);
		}

		$audit_issues = 0;
		$audit_critical = 0;
		foreach ( $this->audit_results() as $audit ) {
			$meta = $this->audit_status_meta( $audit[0], $audit[1] );
			if ( 'warning' === $meta['level'] || 'critical' === $meta['level'] ) {
				$audit_issues++;
			}
			if ( 'critical' === $meta['level'] ) {
				$audit_critical++;
			}
		}

		$has_issues = ( $audit_issues > 0 || ( $log_ready && $log_count > 0 ) );
		$unknown    = ! $log_ready;
		$status_class = $unknown ? 'is-unknown' : ( $has_issues ? ( $audit_critical > 0 ? 'is-critical' : 'is-warning' ) : 'is-good' );
		$status_text  = $unknown ? __( 'Niepełny status', 'wp-security' ) : ( $has_issues ? __( 'Wymaga uwagi', 'wp-security' ) : __( 'Wszystko w porządku', 'wp-security' ) );
		?>
		<style>
			#wp_security_dashboard_widget .inside{margin:0;padding:0}
			.wp-security-dash{padding:16px}
			.wp-security-dash-status{display:flex;align-items:center;gap:12px;padding:13px 15px;border-radius:6px;background:#edfaef;border:1px solid #b8e3c0}
			.wp-security-dash-status.is-warning{background:#fcf8e8;border-color:#ead58a}
			.wp-security-dash-status.is-critical{background:#fcf0f1;border-color:#e7b6ba}
			.wp-security-dash-status.is-unknown{background:#f0f0f1;border-color:#c3c4c7}
			.wp-security-dash-icon{display:flex;align-items:center;justify-content:center;width:34px;height:34px;flex:0 0 34px;border-radius:50%;background:#d7f0dc;color:#176b2c;font-size:19px;font-weight:700}
			.is-warning .wp-security-dash-icon{background:#f7e9b5;color:#795b00}
			.is-critical .wp-security-dash-icon{background:#f2d3d5;color:#a1262e}
			.is-unknown .wp-security-dash-icon{background:#dcdcde;color:#50575e}
			.wp-security-dash-status strong{display:block;font-size:14px}
			.wp-security-dash-status small{display:block;margin-top:3px;color:#50575e}
			.wp-security-dash-stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:14px 0}
			.wp-security-dash-stat{padding:12px;border:1px solid #dcdcde;border-radius:5px}
			.wp-security-dash-stat strong{display:block;font-size:22px;line-height:1.3}
			.wp-security-dash-stat span{display:block;color:#646970;font-size:12px}
			.wp-security-dash-events{margin:12px 0 0;padding:0;list-style:none}
			.wp-security-dash-events li{padding:9px 0;border-top:1px solid #dcdcde}
			.wp-security-dash-events strong{display:block}
			.wp-security-dash-events small{color:#646970}
			.wp-security-dash-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
			@media(max-width:500px){.wp-security-dash-stats{grid-template-columns:1fr}}
		</style>
		<div class="wp-security-dash">
			<div class="wp-security-dash-status <?php echo esc_attr( $status_class ); ?>">
				<span class="wp-security-dash-icon" aria-hidden="true"><?php echo $unknown ? 'i' : ( $has_issues ? '!' : '✓' ); ?></span>
				<div><strong><?php echo esc_html( $status_text ); ?></strong><small><?php
					if ( $unknown ) {
						esc_html_e( 'Nie można odczytać dziennika zdarzeń. Nie oznaczamy witryny jako bezpiecznej bez tej kontroli.', 'wp-security' );
					} elseif ( $has_issues ) {
						esc_html_e( 'Wykryto problemy w audycie lub ostrzeżenia/krytyczne zdarzenia w dzienniku z ostatnich 24 godzin.', 'wp-security' );
					} else {
						esc_html_e( 'Audyt nie wykrył problemów, a dziennik nie zawiera ostrzeżeń ani zdarzeń krytycznych z ostatnich 24 godzin.', 'wp-security' );
					}
				?></small></div>
			</div>
			<div class="wp-security-dash-stats">
				<div class="wp-security-dash-stat"><strong><?php echo esc_html( $audit_issues ); ?></strong><span><?php esc_html_e( 'Problemów w audycie', 'wp-security' ); ?></span></div>
				<div class="wp-security-dash-stat"><strong><?php echo $log_ready ? esc_html( $log_count ) : '—'; ?></strong><span><?php esc_html_e( 'Alertów w logu · 24 h', 'wp-security' ); ?></span></div>
				<div class="wp-security-dash-stat"><strong><?php echo esc_html( $audit_critical ); ?></strong><span><?php esc_html_e( 'Problemów krytycznych', 'wp-security' ); ?></span></div>
			</div>
			<?php if ( $events ) : ?>
				<h3><?php esc_html_e( 'Ostatnie ostrzeżenia i alerty', 'wp-security' ); ?></h3>
				<ul class="wp-security-dash-events">
					<?php foreach ( $events as $event ) : ?>
						<li><strong><?php echo esc_html( $event->details ? $event->details : $event->event_type ); ?></strong><small><?php echo esc_html( $event->created_at . ' UTC · ' . strtoupper( $event->severity ) ); ?></small></li>
					<?php endforeach; ?>
				</ul>
			<?php elseif ( $log_ready ) : ?>
				<p><?php esc_html_e( 'Brak ostrzeżeń i alertów w dzienniku z ostatnich 24 godzin.', 'wp-security' ); ?></p>
			<?php endif; ?>
			<div class="wp-security-dash-actions">
				<a class="button button-primary" href="<?php echo esc_url( admin_url( 'options-general.php?page=wp-security' ) ); ?>"><?php esc_html_e( 'Przegląd zabezpieczeń', 'wp-security' ); ?></a>
				<a class="button" href="<?php echo esc_url( admin_url( 'options-general.php?page=wp-security-events' ) ); ?>"><?php esc_html_e( 'Dziennik zdarzeń', 'wp-security' ); ?></a>
			</div>
		</div>
		<?php
	}


	/**
	 * Add settings page.
	 */
	public function admin_menu() {
		add_options_page(
			__( 'WP Security', 'wp-security' ),
			__( 'WP Security', 'wp-security' ),
			'manage_options',
			'wp-security',
			array( $this, 'settings_page' )
		);
	}

	/**
	 * Render settings.
	 */
	public function settings_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$settings = $this->settings();
		?>
		<div class="wrap wp-security-admin">
			<h1><?php esc_html_e( 'WP Security', 'wp-security' ); ?></h1>
			<p class="wp-security-page-intro"><?php esc_html_e( 'Zarządzaj podstawowymi zabezpieczeniami tej instalacji WordPressa.', 'wp-security' ); ?></p>
			<?php
			$config_repair_notice = get_transient( 'wp_security_config_repair_' . get_current_user_id() );
			if ( $config_repair_notice ) {
				delete_transient( 'wp_security_config_repair_' . get_current_user_id() );
				$notice_class = 'success' === $config_repair_notice['status'] ? 'notice-success' : 'notice-error';
				echo '<div class="notice ' . esc_attr( $notice_class ) . ' is-dismissible"><p>' . esc_html( $config_repair_notice['message'] ) . '</p></div>';
			}
			?>
			<?php if ( isset( $_GET['settings-updated'] ) && 'true' === sanitize_text_field( wp_unslash( $_GET['settings-updated'] ) ) ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Ustawienia zostały zapisane.', 'wp-security' ); ?></p></div>
			<?php endif; ?>

				<style>
					/* WP Security — spójny, nowoczesny interfejs panelu */
					.wp-security-admin{max-width:1180px}
					.wp-security-admin>h1{font-size:26px;font-weight:650;letter-spacing:-.025em;margin:24px 0 6px}
					.wp-security-admin>.wp-security-page-intro{font-size:14px;color:#646970;margin:0 0 22px}
					.wp-security-tabs{display:flex;gap:4px;max-width:none;overflow-x:auto;border:1px solid #e2e5e9;border-radius:12px 12px 0 0;background:#f8f9fb;padding:7px 8px 0;margin:22px 0 0;scrollbar-width:thin}
					.wp-security-tabs button{appearance:none;flex:0 0 auto;background:transparent;border:0;border-bottom:3px solid transparent;border-radius:8px 8px 0 0;padding:13px 17px;margin:0;color:#626b78;font-size:13px;font-weight:600;cursor:pointer;transition:background .16s,color .16s}
					.wp-security-tabs button:hover{background:#eef2f7;color:#1d2327}
					.wp-security-tabs button[aria-selected="true"]{color:#1769aa;background:#fff;border-bottom-color:#2271b1}
					.wp-security-tabs button:focus-visible{outline:2px solid #2271b1;outline-offset:-3px}
					.wp-security-tab-panel{box-sizing:border-box;max-width:none;padding:28px 30px;margin:0 0 22px;background:#fff;border:1px solid #e2e5e9;border-top:0;border-radius:0 0 12px 12px;box-shadow:0 5px 20px rgba(20,35,55,.035)}
					.wp-security-tab-panel[hidden]{display:none}
					.wp-security-tab-panel>h2{font-size:19px;font-weight:650;letter-spacing:-.015em;margin:0 0 8px;color:#202833}
					.wp-security-tab-panel>h3{font-size:15px;font-weight:650;margin:30px 0 12px;padding-top:22px;border-top:1px solid #edf0f3;color:#202833}
					.wp-security-tab-panel>p{color:#687383;line-height:1.65}
					.wp-security-setting-control{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin:0 0 7px}
					.wp-security-setting-control .description{flex-basis:100%;margin:0 0 0 58px}
					.wp-security-setting-label{font-weight:600;line-height:1.5;color:#293342;max-width:760px}
					.wp-security-toggle{position:relative;display:inline-flex;align-items:center;flex:0 0 46px;width:46px;height:26px;margin:0;cursor:pointer}
					.wp-security-toggle input{position:absolute!important;width:1px!important;height:1px!important;padding:0!important;margin:-1px!important;overflow:hidden!important;clip:rect(0,0,0,0)!important;white-space:nowrap!important;border:0!important}
					.wp-security-toggle-track{display:block;width:46px;height:26px;border-radius:20px;background:#a7adb7;position:relative;transition:background .18s ease;box-shadow:inset 0 0 0 1px rgba(20,30,45,.08)}
					.wp-security-toggle-track:after{content:"";position:absolute;width:20px;height:20px;left:3px;top:3px;background:#fff;border-radius:50%;box-shadow:0 1px 4px rgba(0,0,0,.2);transition:transform .18s ease}
					.wp-security-toggle input:checked+.wp-security-toggle-track{background:#16834a}
					.wp-security-toggle input:checked+.wp-security-toggle-track:after{transform:translateX(20px)}
					.wp-security-toggle input:focus-visible+.wp-security-toggle-track{outline:2px solid #2271b1;outline-offset:3px}
					.wp-security-toggle:hover .wp-security-toggle-track{filter:brightness(.96)}
					.wp-security-tab-panel .form-table{border-collapse:separate;border-spacing:0;width:100%;margin:12px 0 22px}
					.wp-security-tab-panel .form-table th{width:230px;padding:22px 22px 22px 0;color:#293342;font-size:13px;font-weight:650;vertical-align:top}
					.wp-security-tab-panel .form-table td{padding:18px 0 20px;vertical-align:top}
					.wp-security-tab-panel .form-table tr+tr th,.wp-security-tab-panel .form-table tr+tr td{border-top:1px solid #edf0f3}
					.wp-security-tab-panel .form-table .description,.wp-security-tab-panel .description{font-size:12px;line-height:1.65;color:#788392;margin-top:8px}
					.wp-security-tab-panel input[type="text"],.wp-security-tab-panel input[type="email"],.wp-security-tab-panel input[type="password"],.wp-security-tab-panel input[type="number"]{min-height:39px;border:1px solid #d5dbe3;border-radius:7px;padding:6px 11px;box-shadow:none;max-width:100%;transition:border-color .15s,box-shadow .15s}
					.wp-security-tab-panel input:focus{border-color:#2271b1;box-shadow:0 0 0 3px rgba(34,113,177,.12);outline:0}
					.wp-security-tab-panel input.small-text{width:82px;min-height:36px}
					.wp-security-tab-panel input.regular-text{width:min(100%,440px)}
					.wp-security-tab-panel .button,.wp-security-admin .button{border-radius:7px;min-height:36px;padding:3px 14px;font-weight:600}
					.wp-security-admin .button-primary{background:#2864e8;border-color:#2864e8;box-shadow:0 2px 5px rgba(40,100,232,.16)}
					.wp-security-admin .button-primary:hover{background:#1e54cc;border-color:#1e54cc}
					.wp-security-admin .submit{padding:0;margin:18px 0 8px}
					.wp-security-config-row{display:flex;align-items:center;justify-content:space-between;gap:24px;padding:22px 2px;border-bottom:1px solid #edf0f3}
					.wp-security-config-row:last-of-type{border-bottom:0}
					.wp-security-config-copy{max-width:760px}
					.wp-security-config-copy strong{display:block;margin-bottom:6px;font-size:14px;color:#293342}
					.wp-security-config-copy p{margin:4px 0;color:#687383;line-height:1.6}
					.wp-security-audit-list{max-width:none;border-color:#e2e5e9;border-radius:10px}
					.wp-security-audit-list th,.wp-security-audit-list td{padding:15px 17px}
					.wp-security-audit-list thead th{background:#f7f9fb;color:#596575;font-size:11px;text-transform:uppercase;letter-spacing:.045em}
					.wp-security-audit-list tbody tr:hover{background:#fbfcfe}
					.wp-security-audit-count{border-color:#e2e5e9;border-radius:9px;padding:11px 14px}
					.wp-security-audit-count strong{font-size:23px}
					.wp-security-audit-intro{align-items:center}
					.wp-security-admin .notice{border-radius:8px;margin:16px 0;padding:5px 14px}
					.wp-security-admin label:not(.wp-security-toggle){line-height:2.2}
					.wp-security-admin .wp-security-clear-secret{display:inline-flex;align-items:center;gap:10px;margin:2px 0 0;color:#596575;font-size:12px}
					@media(max-width:782px){.wp-security-tabs{border-radius:10px 10px 0 0}.wp-security-tabs button{white-space:nowrap;padding:12px 13px}.wp-security-tab-panel{padding:20px 17px}.wp-security-tab-panel .form-table,.wp-security-tab-panel .form-table tbody,.wp-security-tab-panel .form-table tr,.wp-security-tab-panel .form-table th,.wp-security-tab-panel .form-table td{display:block;width:auto}.wp-security-tab-panel .form-table th{padding:16px 0 5px}.wp-security-tab-panel .form-table td{padding:5px 0 17px}.wp-security-tab-panel .form-table tr+tr th{border-top:1px solid #edf0f3}.wp-security-config-row{align-items:flex-start}.wp-security-audit-intro{display:block}.wp-security-audit-summary{margin-top:16px}}
				</style>
				<div class="wp-security-tabs" role="tablist" aria-label="<?php esc_attr_e( 'Sekcje ustawień WP Security', 'wp-security' ); ?>">
					<button type="button" role="tab" id="wp-security-tab-overview" aria-controls="wp-security-panel-overview" aria-selected="true"><?php esc_html_e( 'Przegląd', 'wp-security' ); ?></button>
					<button type="button" role="tab" id="wp-security-tab-access" aria-controls="wp-security-panel-access" aria-selected="false" tabindex="-1"><?php esc_html_e( 'Ochrona dostępu', 'wp-security' ); ?></button>
					<button type="button" role="tab" id="wp-security-tab-captcha" aria-controls="wp-security-panel-captcha" aria-selected="false" tabindex="-1"><?php esc_html_e( 'CAPTCHA logowania', 'wp-security' ); ?></button>
					<button type="button" role="tab" id="wp-security-tab-info" aria-controls="wp-security-panel-info" aria-selected="false" tabindex="-1"><?php esc_html_e( 'Ograniczanie ujawnianych informacji', 'wp-security' ); ?></button>
					<button type="button" role="tab" id="wp-security-tab-config" aria-controls="wp-security-panel-config" aria-selected="false" tabindex="-1"><?php esc_html_e( 'Konfiguracja WordPress', 'wp-security' ); ?></button>
				</div>
				<script>
				(function(){
					function initWpSecurityTabs(){
						var tabs=document.querySelectorAll('.wp-security-tabs [role="tab"]');
						var panels=document.querySelectorAll('.wp-security-tab-panel');
						if(!tabs.length||!panels.length){return;}
						function activate(tab,focus){
							tabs.forEach(function(item){var active=item===tab;item.setAttribute('aria-selected',active?'true':'false');item.tabIndex=active?0:-1;});
							panels.forEach(function(panel){panel.hidden=panel.id!==tab.getAttribute('aria-controls');});
							if(focus){tab.focus();}
						}
						tabs.forEach(function(tab,index){
							tab.addEventListener('click',function(){activate(tab,false);});
							tab.addEventListener('keydown',function(event){
								var next=index;
								if(event.key==='ArrowRight'){next=(index+1)%tabs.length;}
								else if(event.key==='ArrowLeft'){next=(index+tabs.length-1)%tabs.length;}
								else if(event.key==='Home'){next=0;}
								else if(event.key==='End'){next=tabs.length-1;}
								else{return;}
								event.preventDefault();activate(tabs[next],true);
							});
						});
						var selected=Array.prototype.find.call(tabs,function(tab){return tab.getAttribute('aria-selected')==='true';});
						activate(selected||tabs[0],false);
					}
					if(document.readyState==='loading'){
						document.addEventListener('DOMContentLoaded',initWpSecurityTabs,{once:true});
					}else{
						initWpSecurityTabs();
					}
				})();
				</script>
			<div id="wp-security-panel-overview" class="card wp-security-tab-panel" role="tabpanel" aria-labelledby="wp-security-tab-overview">
			<?php
			$audit_results = $this->audit_results();
			$audit_counts  = array( 'good' => 0, 'warning' => 0, 'critical' => 0, 'info' => 0 );
			foreach ( $audit_results as $audit_item ) {
				$audit_meta = $this->audit_status_meta( $audit_item[0], $audit_item[1] );
				$audit_counts[ $audit_meta['level'] ]++;
			}
			?>
			<div class="wp-security-audit-intro">
				<div><h2><?php esc_html_e( 'Przegląd bezpieczeństwa', 'wp-security' ); ?></h2><p><?php esc_html_e( 'Szybka kontrola konfiguracji. Każdy punkt ma status i podpowiedź, co warto zrobić.', 'wp-security' ); ?></p></div>
				<div class="wp-security-audit-summary" aria-label="<?php esc_attr_e( 'Podsumowanie kontroli', 'wp-security' ); ?>">
					<div class="wp-security-audit-count is-good"><strong><?php echo esc_html( $audit_counts['good'] ); ?></strong><span><?php esc_html_e( 'W porządku', 'wp-security' ); ?></span></div>
					<div class="wp-security-audit-count is-warning"><strong><?php echo esc_html( $audit_counts['warning'] ); ?></strong><span><?php esc_html_e( 'Do uwagi', 'wp-security' ); ?></span></div>
					<div class="wp-security-audit-count is-critical"><strong><?php echo esc_html( $audit_counts['critical'] ); ?></strong><span><?php esc_html_e( 'Problemy', 'wp-security' ); ?></span></div>
				</div>
			</div>
			<style>
				.wp-security-audit-intro{display:flex;align-items:flex-start;justify-content:space-between;gap:24px;flex-wrap:wrap;margin:8px 0 20px}
				.wp-security-audit-intro h2{margin:0 0 5px}
				.wp-security-audit-intro p{margin:0;color:#646970}
				.wp-security-audit-summary{display:flex;gap:8px;flex-wrap:wrap}
				.wp-security-audit-count{display:flex;align-items:center;gap:9px;padding:9px 13px;background:#fff;border:1px solid #dcdcde;border-radius:7px;min-width:94px}
				.wp-security-audit-count strong{font-size:21px;line-height:1}
				.wp-security-audit-count span{font-size:12px;color:#50575e}
				.wp-security-audit-count.is-good strong{color:#16803c}
				.wp-security-audit-count.is-warning strong{color:#996800}
				.wp-security-audit-count.is-critical strong{color:#b32d2e}
				.wp-security-audit-list{width:100%;max-width:1100px;border-collapse:separate;border-spacing:0;background:#fff;border:1px solid #dcdcde;border-radius:8px;overflow:hidden}
				.wp-security-audit-list th,.wp-security-audit-list td{padding:13px 15px;border-bottom:1px solid #f0f0f1;text-align:left;vertical-align:top}
				.wp-security-audit-list tr:last-child th,.wp-security-audit-list tr:last-child td{border-bottom:0}
				.wp-security-audit-list th{width:22%;font-weight:600}
				.wp-security-audit-status{display:inline-flex;align-items:center;gap:7px;font-weight:600;white-space:nowrap}
				.wp-security-audit-status .symbol{display:inline-flex;align-items:center;justify-content:center;width:21px;height:21px;border-radius:50%;font-size:13px;font-weight:700}
				.wp-security-audit-status.is-good{color:#16753a}.wp-security-audit-status.is-good .symbol{background:#e7f5eb}
				.wp-security-audit-status.is-warning{color:#8a5b00}.wp-security-audit-status.is-warning .symbol{background:#fff4d6}
				.wp-security-audit-status.is-critical{color:#b32d2e}.wp-security-audit-status.is-critical .symbol{background:#fce8e8}
				.wp-security-audit-status.is-info{color:#50575e}.wp-security-audit-status.is-info .symbol{background:#f0f0f1}
				.wp-security-audit-description{display:block;color:#646970;margin-top:4px;font-weight:400}
				.wp-security-audit-action{color:#1d2327}
				.wp-security-audit-action strong{display:block;font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:#646970;margin-bottom:3px}
				@media(max-width:782px){.wp-security-audit-list,.wp-security-audit-list tbody,.wp-security-audit-list tr,.wp-security-audit-list th,.wp-security-audit-list td{display:block;width:auto}.wp-security-audit-list tr{padding:12px 14px;border-bottom:1px solid #dcdcde}.wp-security-audit-list th,.wp-security-audit-list td{padding:4px 0;border:0}.wp-security-audit-list th{font-size:14px}.wp-security-audit-list td:last-child{padding-top:8px}}
			</style>
			<table class="wp-security-audit-list">
				<thead><tr><th><?php esc_html_e( 'Obszar', 'wp-security' ); ?></th><th><?php esc_html_e( 'Status', 'wp-security' ); ?></th><th><?php esc_html_e( 'Co oznacza i co zrobić', 'wp-security' ); ?></th></tr></thead>
				<tbody>
				<?php foreach ( $audit_results as $audit ) : $meta = $this->audit_status_meta( $audit[0], $audit[1] ); ?>
					<tr>
						<th scope="row"><?php echo esc_html( $audit[0] ); ?></th>
						<td><span class="wp-security-audit-status is-<?php echo esc_attr( $meta['level'] ); ?>"><span class="symbol" aria-hidden="true"><?php echo esc_html( $meta['symbol'] ); ?></span><?php echo esc_html( $audit[1] ); ?></span></td>
						<td><span><?php echo esc_html( $audit[2] ); ?></span><span class="wp-security-audit-description"><?php echo esc_html( $this->audit_recommendation( $audit[0], $audit[1] ) ); ?></span>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<p><a class="button" href="<?php echo esc_url( admin_url( 'options-general.php?page=wp-security-events' ) ); ?>"><?php esc_html_e( 'Otwórz dziennik zdarzeń', 'wp-security' ); ?></a></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin:12px 0">
				<input type="hidden" name="action" value="wp_security_integrity_scan"><?php wp_nonce_field( 'wp_security_integrity_scan' ); ?>
				<?php submit_button( __( 'Uruchom skan integralności plików', 'wp-security' ), 'secondary', 'submit', false ); ?>
			</form>
			<?php $scan = get_transient( 'wp_security_integrity_results' ); if ( false !== $scan ) : ?>
				<div class="notice notice-<?php echo empty( $scan ) ? 'success' : 'warning'; ?>"><p><strong><?php echo empty( $scan ) ? esc_html__( 'Nie wykryto rozbieżności w sprawdzonych pozycjach.', 'wp-security' ) : esc_html( sprintf( 'Wykryto pozycji wymagających sprawdzenia: %d.', count( $scan ) ) ); ?></strong></p>
				<?php if ( $scan ) : ?><ul><?php foreach ( $scan as $item ) : ?><li><code><?php echo esc_html( $item ); ?></code></li><?php endforeach; ?></ul><?php endif; ?>
				<p><?php esc_html_e( 'To kontrola integralności i podejrzanych rozszerzeń, nie pełny skaner malware.', 'wp-security' ); ?></p></div>
			<?php endif; ?>

			</div>

			<div id="wp-security-panel-config" class="card wp-security-tab-panel" role="tabpanel" aria-labelledby="wp-security-tab-config" hidden>
				<h2><?php esc_html_e( 'Ustawienia konfiguracji WordPress', 'wp-security' ); ?></h2>
				<p><?php esc_html_e( 'Przełączniki zmieniają odpowiednie stałe bezpośrednio w pliku wp-config.php. Zapis odbywa się przez bezpieczny plik tymczasowy i atomową podmianę; wtyczka nie pozostawia kopii zawierających sekrety.', 'wp-security' ); ?></p>
				<style>
					.wp-security-config-row{display:flex;align-items:center;justify-content:space-between;gap:24px;padding:20px 0;border-bottom:1px solid #dcdcde}
					.wp-security-config-row:last-child{border-bottom:0}
					.wp-security-config-copy{max-width:680px}
					.wp-security-config-copy strong{display:block;margin-bottom:5px}
					.wp-security-config-copy p{margin:4px 0;color:#646970}
					@media(max-width:600px){.wp-security-config-row{align-items:flex-start}.wp-security-config-copy{font-size:13px}}
				</style>
				<div class="wp-security-config-row">
					<div class="wp-security-config-copy">
						<strong><?php esc_html_e( 'Wyświetlanie błędów PHP (WP_DEBUG_DISPLAY)', 'wp-security' ); ?></strong>
						<p><?php esc_html_e( 'Włącz tylko podczas diagnostyki. Na stronie produkcyjnej pozostaw wyłączone, aby nie ujawniać odwiedzającym szczegółów błędów.', 'wp-security' ); ?></p>
						<span class="description"><?php echo ( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ) ? esc_html__( 'Aktualnie: włączone', 'wp-security' ) : esc_html__( 'Aktualnie: wyłączone', 'wp-security' ); ?></span>
					</div>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wp-security-config-toggle">
						<input type="hidden" name="action" value="wp_security_repair_config"><input type="hidden" name="config_setting" value="wp_debug_display"><input type="hidden" name="config_enabled" value="0"><?php wp_nonce_field( 'wp_security_repair_config' ); ?>
						<label class="wp-security-toggle"><span class="screen-reader-text"><?php esc_html_e( 'Włącz lub wyłącz wyświetlanie błędów PHP', 'wp-security' ); ?></span><input type="checkbox" name="config_enabled" value="1" <?php checked( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ); ?> onchange="this.form.submit()"><span class="wp-security-toggle-track" aria-hidden="true"></span></label>
					</form>
				</div>
				<div class="wp-security-config-row">
					<div class="wp-security-config-copy">
						<strong><?php esc_html_e( 'Edytor plików w panelu (DISALLOW_FILE_EDIT)', 'wp-security' ); ?></strong>
						<p><?php esc_html_e( 'Włącz, aby zablokować wbudowany edytor plików motywów i wtyczek. Wyłącz, aby ponownie umożliwić edycję z panelu. Nie blokuje aktualizacji ani instalowania wtyczek.', 'wp-security' ); ?></p>
						<span class="description"><?php echo ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) ? esc_html__( 'Aktualnie: edytor zablokowany', 'wp-security' ) : esc_html__( 'Aktualnie: edytor dostępny', 'wp-security' ); ?></span>
					</div>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="wp-security-config-toggle">
						<input type="hidden" name="action" value="wp_security_repair_config"><input type="hidden" name="config_setting" value="disallow_file_edit"><input type="hidden" name="config_enabled" value="0"><?php wp_nonce_field( 'wp_security_repair_config' ); ?>
						<label class="wp-security-toggle"><span class="screen-reader-text"><?php esc_html_e( 'Zablokuj lub udostępnij edytor plików', 'wp-security' ); ?></span><input type="checkbox" name="config_enabled" value="1" <?php checked( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ); ?> onchange="this.form.submit()"><span class="wp-security-toggle-track" aria-hidden="true"></span></label>
					</form>
				</div>
				<p class="description" style="margin-top:16px"><?php esc_html_e( 'Jeśli wp-config.php jest niezapisywalny, zawiera kilka definicji lub niestandardową wartość, zmiana zostanie przerwana. Przy błędzie oryginalny plik pozostaje bez zmian; trwała kopia z danymi dostępowymi nie jest tworzona.', 'wp-security' ); ?></p>
			</div><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="wp_security_save">
				<?php wp_nonce_field( 'wp_security_save' ); ?>

				<div id="wp-security-panel-access" class="card wp-security-tab-panel" role="tabpanel" aria-labelledby="wp-security-tab-access" hidden> 
					<h2><?php esc_html_e( 'Ochrona dostępu', 'wp-security' ); ?></h2>
					<table class="form-table" role="presentation">
						<tr>
							<th scope="row"><?php esc_html_e( 'XML-RPC', 'wp-security' ); ?></th>
							<td>
								<?php $this->render_setting_toggle( 'settings[block_xmlrpc]', ! empty( $settings['block_xmlrpc'] ), __( 'Całkowicie blokuj żądania do xmlrpc.php (HTTP 403)', 'wp-security' ) ); ?>
								<p class="description"><?php esc_html_e( 'Blokuje cały endpoint, w tym system.multicall i metody pingback. Wyłącz tę opcję tylko wtedy, gdy świadomie korzystasz z usługi wymagającej XML-RPC.', 'wp-security' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Pingback', 'wp-security' ); ?></th>
							<td>
								<?php $this->render_setting_toggle( 'settings[disable_pingbacks]', ! empty( $settings['disable_pingbacks'] ), __( 'Usuń metody pingback z XML-RPC', 'wp-security' ) ); ?>
								<p class="description"><?php esc_html_e( 'Dodatkowa ochrona, jeśli XML-RPC zostanie celowo ponownie włączone.', 'wp-security' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Wyliczanie użytkowników', 'wp-security' ); ?></th>
							<td>
								<?php $this->render_setting_toggle( 'settings[restrict_user_rest]', ! empty( $settings['restrict_user_rest'] ), __( 'Zablokuj anonimowy dostęp do listy użytkowników REST API', 'wp-security' ) ); ?>
								<p class="description"><?php esc_html_e( 'Dotyczy /wp-json/wp/v2/users oraz pojedynczych endpointów użytkowników. Zalogowani użytkownicy nie są blokowani przez tę regułę.', 'wp-security' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Ochrona przed brute force', 'wp-security' ); ?></th>
							<td>
								<?php $this->render_setting_toggle( 'settings[brute_force_enabled]', ! empty( $settings['brute_force_enabled'] ), __( 'Włącz czasowe blokowanie adresów IP po wielu nieudanych logowaniach', 'wp-security' ) ); ?>
								<p class="description"><?php esc_html_e( 'Ochrona korzysta z adresu REMOTE_ADDR i nie ufa nagłówkom X-Forwarded-For. Za reverse proxy wszystkie próby mogą pochodzić z adresu proxy — skonfiguruj wtedy zaufane IP na serwerze lub wyłącz tę funkcję do czasu poprawnej konfiguracji.', 'wp-security' ); ?></p>
								<p>
									<label><?php esc_html_e( 'Maksymalna liczba prób', 'wp-security' ); ?> <input type="number" min="3" max="100" name="settings[brute_force_max_attempts]" value="<?php echo esc_attr( $settings['brute_force_max_attempts'] ); ?>" class="small-text"></label>
									<label><?php esc_html_e( 'Okno zliczania (min)', 'wp-security' ); ?> <input type="number" min="1" max="1440" name="settings[brute_force_window]" value="<?php echo esc_attr( $settings['brute_force_window'] ); ?>" class="small-text"></label>
									<label><?php esc_html_e( 'Czas blokady (min)', 'wp-security' ); ?> <input type="number" min="1" max="10080" name="settings[brute_force_lockout]" value="<?php echo esc_attr( $settings['brute_force_lockout'] ); ?>" class="small-text"></label>
								</p>
								<p class="description"><?php esc_html_e( 'Domyślnie ochrona jest wyłączona, aby nie zablokować wszystkich użytkowników za wspólnym adresem reverse proxy. Po potwierdzeniu, że REMOTE_ADDR zawiera rzeczywisty adres klienta, możesz ją włączyć. Ustawienia początkowe: 10 prób w ciągu 15 minut, następnie blokada na 15 minut. Awaryjnie można wyłączyć limit, definiując WP_SECURITY_DISABLE_BRUTE_FORCE jako true w wp-config.php.', 'wp-security' ); ?></p>
							</td>
						</tr>
					</table>

					<h3><?php esc_html_e( 'Dziennik i alerty', 'wp-security' ); ?></h3>
					<table class="form-table"><tr><th><?php esc_html_e( 'Retencja zdarzeń', 'wp-security' ); ?></th><td><input type="number" min="7" max="365" name="settings[event_retention_days]" value="<?php echo esc_attr( $settings['event_retention_days'] ); ?>" class="small-text"> <?php esc_html_e( 'dni (maks. 2000 wpisów)', 'wp-security' ); ?></td></tr>
					<tr><th><?php esc_html_e( 'Powiadomienia e-mail', 'wp-security' ); ?></th><td><?php $this->render_setting_toggle( 'settings[email_alerts_enabled]', ! empty( $settings['email_alerts_enabled'] ), __( 'Wysyłaj alerty o zdarzeniach ostrzegawczych i krytycznych', 'wp-security' ) ); ?><p><input type="email" name="settings[alert_email]" class="regular-text" value="<?php echo esc_attr( $settings['alert_email'] ); ?>" placeholder="<?php echo esc_attr( get_option( 'admin_email' ) ); ?>"></p><p class="description"><?php esc_html_e( 'Alerty są ograniczane do jednego na typ zdarzenia na 15 minut.', 'wp-security' ); ?></p></td></tr></table>
				</div>

				<div id="wp-security-panel-captcha" class="card wp-security-tab-panel" role="tabpanel" aria-labelledby="wp-security-tab-captcha" hidden>
					<h2><?php esc_html_e( 'CAPTCHA logowania', 'wp-security' ); ?></h2>
					<p><?php esc_html_e( 'Ochrona formularza logowania WordPress za pomocą Cloudflare Turnstile. Bez obrazkowych zagadek; weryfikacja odbywa się po stronie serwera.', 'wp-security' ); ?></p>
					<table class="form-table" role="presentation">
						<tr>
							<th scope="row"><?php esc_html_e( 'Cloudflare Turnstile', 'wp-security' ); ?></th>
							<td>
								<?php $this->render_setting_toggle( 'settings[turnstile_enabled]', ! empty( $settings['turnstile_enabled'] ), __( 'Włącz CAPTCHA na standardowym ekranie logowania WordPress', 'wp-security' ) ); ?>
								<p class="description"><?php esc_html_e( 'Po włączeniu brak poprawnego tokenu CAPTCHA zablokuje logowanie. Przy awarii usługi weryfikacja działa fail-closed, czyli logowanie zostanie zablokowane.', 'wp-security' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><label for="wp-security-turnstile-site-key"><?php esc_html_e( 'Site key', 'wp-security' ); ?></label></th>
							<td><input type="text" class="regular-text" id="wp-security-turnstile-site-key" name="settings[turnstile_site_key]" value="<?php echo esc_attr( $settings['turnstile_site_key'] ); ?>" autocomplete="off"></td>
						</tr>
						<tr>
							<th scope="row"><label for="wp-security-turnstile-secret-key"><?php esc_html_e( 'Secret key', 'wp-security' ); ?></label></th>
							<td>
								<?php if ( defined( 'WP_SECURITY_TURNSTILE_SECRET_KEY' ) ) : ?>
									<p><?php esc_html_e( 'Secret key jest pobierany z wp-config.php i nie jest edytowalny w panelu.', 'wp-security' ); ?></p>
								<?php else : ?>
									<input type="password" class="regular-text" id="wp-security-turnstile-secret-key" name="settings[turnstile_secret_key]" value="" autocomplete="new-password" placeholder="<?php echo esc_attr( $settings['turnstile_secret_key'] ? __( 'Klucz jest zapisany — wpisz nowy tylko, aby go zmienić', 'wp-security' ) : __( 'Wklej Secret key', 'wp-security' ) ); ?>">
									<?php if ( ! empty( $settings['turnstile_secret_key'] ) ) : ?>
										<p class="description"><?php esc_html_e( 'Klucz jest zapisany. Pozostaw pole puste, aby go zachować.', 'wp-security' ); ?></p>
										<label class="wp-security-clear-secret"><span><?php esc_html_e( 'Usuń zapisany Secret key', 'wp-security' ); ?></span><span class="wp-security-toggle"><input type="checkbox" name="settings[clear_turnstile_secret]" value="1"><span class="wp-security-toggle-track" aria-hidden="true"></span></span></label>
									<?php endif; ?>
								<?php endif; ?>
								<p class="description"><?php esc_html_e( 'Secret key jest używany wyłącznie do weryfikacji po stronie serwera. Możesz też zdefiniować WP_SECURITY_TURNSTILE_SECRET_KEY w wp-config.php.', 'wp-security' ); ?></p>
							</td>
						</tr>
					</table>
					<div class="wp-security-turnstile-test" style="margin-top:20px;padding:18px;background:#f6f7f7;border:1px solid #dcdcde;border-radius:8px">
						<h3 style="margin-top:0"><?php esc_html_e( 'Test poprawności CAPTCHA', 'wp-security' ); ?></h3>
						<p><?php esc_html_e( 'Wygeneruj jednorazowy token testowy i sprawdź po stronie serwera, czy Cloudflare go akceptuje oraz czy zgadzają się hostname i action. Test nie wykonuje logowania i nie zmienia ustawień.', 'wp-security' ); ?></p>
						<p><button type="button" class="button button-secondary" id="wp-security-test-turnstile" data-sitekey="<?php echo esc_attr( $this->turnstile_site_key() ); ?>" data-ajax-url="<?php echo esc_url( admin_url( 'admin-ajax.php' ) ); ?>" data-nonce="<?php echo esc_attr( wp_create_nonce( 'wp_security_test_turnstile' ) ); ?>"><?php esc_html_e( 'Uruchom test CAPTCHA', 'wp-security' ); ?></button></p>
						<div id="wp-security-turnstile-test-widget" style="margin:12px 0"></div>
						<div id="wp-security-turnstile-test-result" role="status" aria-live="polite"></div>
						<p class="description"><?php esc_html_e( 'Przed testem zapisz ustawienia. Test używa osobnej wartości action i nie może zastąpić tokenu wymaganego podczas logowania.', 'wp-security' ); ?></p>
					</div>
					<script>
					(function () {
						var button = document.getElementById('wp-security-test-turnstile');
						var widget = document.getElementById('wp-security-turnstile-test-widget');
						var result = document.getElementById('wp-security-turnstile-test-result');
						var scriptPromise = null;
						var widgetId = null;
						if (!button || !widget || !result) { return; }
						function showMessage(message, success) {
							result.textContent = message;
							result.style.padding = '10px 12px';
							result.style.borderRadius = '6px';
							result.style.background = success ? '#edfaef' : '#fcf0f1';
							result.style.color = success ? '#14532d' : '#8a2424';
						}
					function loadTurnstile() {
						if (window.turnstile) { return Promise.resolve(); }
						if (scriptPromise) { return scriptPromise; }
						scriptPromise = new Promise(function (resolve, reject) {
							var script = document.createElement('script');
							script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
							script.async = true;
							script.defer = true;
							script.onload = resolve;
							script.onerror = function () { reject(new Error('Nie udało się załadować biblioteki Cloudflare Turnstile.')); };
							document.head.appendChild(script);
						});
						return scriptPromise;
					}
					button.addEventListener('click', function () {
						var siteKey = button.getAttribute('data-sitekey');
						if (!siteKey) {
							showMessage('Brak Site key. Zapisz poprawną konfigurację przed testem.', false);
							return;
						}
						button.disabled = true;
						if (null !== widgetId && window.turnstile) {
							window.turnstile.remove(widgetId);
							widgetId = null;
						}
						widget.innerHTML = '';
						result.textContent = 'Ładowanie testu CAPTCHA…';
						loadTurnstile().then(function () {
							widgetId = window.turnstile.render(widget, {
								sitekey: siteKey,
								action: 'wp_security_test',
								callback: function (token) {
									var data = new FormData();
								data.append('action', 'wp_security_test_turnstile');
								data.append('nonce', button.getAttribute('data-nonce'));
								data.append('token', token);
								result.textContent = 'Weryfikacja tokenu przez serwer…';
								fetch(button.getAttribute('data-ajax-url'), { method: 'POST', credentials: 'same-origin', body: data })
									.then(function (response) { return response.json(); })
									.then(function (payload) {
										if (payload && payload.success && payload.data && payload.data.message) {
											showMessage(payload.data.message, true);
										} else {
											var message = payload && payload.data && payload.data.message ? payload.data.message : 'Test nie powiódł się. Sprawdź konfigurację i spróbuj ponownie.';
											showMessage(message, false);
										}
									})
									.catch(function () { showMessage('Nie udało się otrzymać odpowiedzi z serwera WordPress.', false); })
									.finally(function () { button.disabled = false; });
								},
								'error-callback': function () {
									showMessage('Widget Turnstile zgłosił błąd. Sprawdź Site key, domenę i połączenie z Cloudflare.', false);
									button.disabled = false;
								},
								'expired-callback': function () {
									showMessage('Token testowy wygasł. Uruchom test ponownie.', false);
									button.disabled = false;
								}
							});
						}).catch(function (error) {
							showMessage(error.message || 'Nie udało się uruchomić testu.', false);
							button.disabled = false;
						});
					});
				})();
				</script>
				</div>

				<div id="wp-security-panel-info" class="card wp-security-tab-panel" role="tabpanel" aria-labelledby="wp-security-tab-info" hidden>
					<h2><?php esc_html_e( 'Ograniczanie ujawnianych informacji', 'wp-security' ); ?></h2>
					<table class="form-table" role="presentation">
						<tr>
							<th scope="row"><?php esc_html_e( 'Generator WordPressa', 'wp-security' ); ?></th>
							<td><?php $this->render_setting_toggle( 'settings[hide_generator]', ! empty( $settings['hide_generator'] ), __( 'Usuń znacznik generatora WordPress z wyjścia', 'wp-security' ) ); ?></td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Nagłówki HTTP', 'wp-security' ); ?></th>
							<td>
								<?php $this->render_setting_toggle( 'settings[security_headers]', ! empty( $settings['security_headers'] ), __( 'Dodawaj X-Content-Type-Options, Referrer-Policy i X-Frame-Options', 'wp-security' ) ); ?>
								<p class="description"><?php esc_html_e( 'Nie włącza HSTS ani CSP automatycznie. HSTS najlepiej skonfigurować na serwerze po potwierdzeniu poprawnego HTTPS całej domeny.', 'wp-security' ); ?></p>
							</td>
						</tr>
					</table>
				</div>

				<?php submit_button( __( 'Zapisz ustawienia', 'wp-security' ) ); ?>
			</form>
			<p class="description"><?php esc_html_e( 'Uwaga: X-Powered-By (wersja PHP) jest zwykle ustawiany przez konfigurację PHP/serwera i należy go wyłączyć po stronie hostingu.', 'wp-security' ); ?></p>
		</div>
		<?php
	}

	/**
	 * Save settings.
	 */
	public function save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Nie masz uprawnień do wykonania tej czynności.', 'wp-security' ) );
		}

		check_admin_referer( 'wp_security_save' );

		$input    = isset( $_POST['settings'] ) && is_array( $_POST['settings'] ) ? wp_unslash( $_POST['settings'] ) : array();
		$settings = array();

		$current = $this->settings();
		foreach ( $this->defaults as $key => $default ) {
			if ( 'turnstile_site_key' === $key ) {
				$settings[ $key ] = isset( $input[ $key ] ) ? sanitize_text_field( $input[ $key ] ) : '';
			} elseif ( 'turnstile_secret_key' === $key ) {
				if ( defined( 'WP_SECURITY_TURNSTILE_SECRET_KEY' ) ) {
					$settings[ $key ] = isset( $current[ $key ] ) ? $current[ $key ] : '';
				} elseif ( ! empty( $input['clear_turnstile_secret'] ) ) {
					$settings[ $key ] = '';
				} elseif ( isset( $input[ $key ] ) && '' !== trim( (string) $input[ $key ] ) ) {
					$settings[ $key ] = sanitize_text_field( $input[ $key ] );
				} else {
					$settings[ $key ] = isset( $current[ $key ] ) ? $current[ $key ] : '';
				}
			} elseif ( 'alert_email' === $key ) {
				$settings[ $key ] = isset( $input[ $key ] ) ? sanitize_email( $input[ $key ] ) : '';
			} elseif ( 'event_retention_days' === $key ) {
				$settings[ $key ] = max( 7, min( 365, isset( $input[ $key ] ) ? absint( $input[ $key ] ) : absint( $default ) ) );
			} elseif ( in_array( $key, array( 'brute_force_max_attempts', 'brute_force_window', 'brute_force_lockout' ), true ) ) {
				$limits = array(
					'brute_force_max_attempts' => array( 3, 100 ),
					'brute_force_window'        => array( 1, 1440 ),
					'brute_force_lockout'       => array( 1, 10080 ),
				);
				$value = isset( $input[ $key ] ) ? absint( $input[ $key ] ) : absint( $default );
				$settings[ $key ] = max( $limits[ $key ][0], min( $limits[ $key ][1], $value ) );
			} else {
				$settings[ $key ] = isset( $input[ $key ] ) && '1' === (string) $input[ $key ] ? 1 : 0;
			}
		}

		update_option( self::OPTION, $settings, false );
		$this->log_event( 'security_settings_updated', 'info', 'Administrator zaktualizował ustawienia WP Security.', get_current_user_id() );

		wp_safe_redirect(
			add_query_arg(
				'settings-updated',
				'true',
				admin_url( 'options-general.php?page=wp-security' )
			)
		);
		exit;
	}
}

WP_Security::instance();
