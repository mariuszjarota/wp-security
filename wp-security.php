<?php
/**
 * Plugin Name: WP Security
 * Description: Praktyczne zabezpieczenia WordPressa: blokowanie XML-RPC, pingbacków i publicznego wyliczania użytkowników.
 * Version: 1.1.0
 * Requires at least: 6.2
 * Tested up to: 7.1.5
 * Requires PHP: 7.4
 * Author: Mariusz Jarota
 * Text Domain: wp-security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class WP_Security {
	const VERSION = '1.1.0';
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
		add_filter( 'xmlrpc_enabled', array( $this, 'filter_xmlrpc_enabled' ) );
		add_filter( 'xmlrpc_methods', array( $this, 'filter_xmlrpc_methods' ) );
		add_filter( 'rest_endpoints', array( $this, 'filter_rest_endpoints' ) );
		add_filter( 'the_generator', array( $this, 'filter_generator' ) );
		add_action( 'send_headers', array( $this, 'send_security_headers' ) );
		add_action( 'admin_menu', array( $this, 'admin_menu' ) );
		add_action( 'admin_post_wp_security_save', array( $this, 'save_settings' ) );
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
		<div class="wrap">
			<h1><?php esc_html_e( 'WP Security', 'wp-security' ); ?></h1>
			<p><?php esc_html_e( 'Zarządzaj podstawowymi zabezpieczeniami tej instalacji WordPressa.', 'wp-security' ); ?></p>
			<?php if ( isset( $_GET['settings-updated'] ) && 'true' === sanitize_text_field( wp_unslash( $_GET['settings-updated'] ) ) ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Ustawienia zostały zapisane.', 'wp-security' ); ?></p></div>
			<?php endif; ?>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="wp_security_save">
				<?php wp_nonce_field( 'wp_security_save' ); ?>

				<div class="card" style="max-width:820px;padding:18px 22px;margin-top:18px">
					<h2><?php esc_html_e( 'Ochrona dostępu', 'wp-security' ); ?></h2>
					<table class="form-table" role="presentation">
						<tr>
							<th scope="row"><?php esc_html_e( 'XML-RPC', 'wp-security' ); ?></th>
							<td>
								<label><input type="checkbox" name="settings[block_xmlrpc]" value="1" <?php checked( ! empty( $settings['block_xmlrpc'] ) ); ?>> <?php esc_html_e( 'Całkowicie blokuj żądania do xmlrpc.php (HTTP 403)', 'wp-security' ); ?></label>
								<p class="description"><?php esc_html_e( 'Blokuje cały endpoint, w tym system.multicall i metody pingback. Wyłącz tę opcję tylko wtedy, gdy świadomie korzystasz z usługi wymagającej XML-RPC.', 'wp-security' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Pingback', 'wp-security' ); ?></th>
							<td>
								<label><input type="checkbox" name="settings[disable_pingbacks]" value="1" <?php checked( ! empty( $settings['disable_pingbacks'] ) ); ?>> <?php esc_html_e( 'Usuń metody pingback z XML-RPC', 'wp-security' ); ?></label>
								<p class="description"><?php esc_html_e( 'Dodatkowa ochrona, jeśli XML-RPC zostanie celowo ponownie włączone.', 'wp-security' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Wyliczanie użytkowników', 'wp-security' ); ?></th>
							<td>
								<label><input type="checkbox" name="settings[restrict_user_rest]" value="1" <?php checked( ! empty( $settings['restrict_user_rest'] ) ); ?>> <?php esc_html_e( 'Zablokuj anonimowy dostęp do listy użytkowników REST API', 'wp-security' ); ?></label>
								<p class="description"><?php esc_html_e( 'Dotyczy /wp-json/wp/v2/users oraz pojedynczych endpointów użytkowników. Zalogowani użytkownicy nie są blokowani przez tę regułę.', 'wp-security' ); ?></p>
							</td>
						</tr>
					</table>
				</div>

				<div class="card" style="max-width:820px;padding:18px 22px;margin-top:14px">
					<h2><?php esc_html_e( 'Ograniczanie ujawnianych informacji', 'wp-security' ); ?></h2>
					<table class="form-table" role="presentation">
						<tr>
							<th scope="row"><?php esc_html_e( 'Generator WordPressa', 'wp-security' ); ?></th>
							<td><label><input type="checkbox" name="settings[hide_generator]" value="1" <?php checked( ! empty( $settings['hide_generator'] ) ); ?>> <?php esc_html_e( 'Usuń znacznik generatora WordPress z wyjścia', 'wp-security' ); ?></label></td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Nagłówki HTTP', 'wp-security' ); ?></th>
							<td>
								<label><input type="checkbox" name="settings[security_headers]" value="1" <?php checked( ! empty( $settings['security_headers'] ) ); ?>> <?php esc_html_e( 'Dodawaj X-Content-Type-Options, Referrer-Policy i X-Frame-Options', 'wp-security' ); ?></label>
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

		foreach ( $this->defaults as $key => $default ) {
			$settings[ $key ] = isset( $input[ $key ] ) && '1' === (string) $input[ $key ] ? 1 : 0;
		}

		update_option( self::OPTION, $settings, false );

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
