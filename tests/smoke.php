<?php
/**
 * WordPress integration smoke tests for WP Security.
 *
 * Run with: wp eval-file /var/www/html/wp-content/plugins/wp-security/tests/smoke.php
 */

if ( ! class_exists( 'WP_Security' ) ) {
	fwrite( STDERR, "WP_Security class did not load.\n" );
	exit( 1 );
}

$plugin = WP_Security::instance();
foreach ( array( 'xmlrpc_enabled', 'xmlrpc_methods', 'rest_endpoints', 'the_generator' ) as $hook ) {
	if ( false === has_filter( $hook ) ) {
		fwrite( STDERR, "Missing hook: " . $hook . "\n" );
		exit( 1 );
	}
}
foreach ( array( 'verify_login_turnstile', 'check_login_rate_limit', 'verify_admin_totp' ) as $method ) {
	if ( ! method_exists( $plugin, $method ) ) {
		fwrite( STDERR, "Missing security method: " . $method . "\n" );
		exit( 1 );
	}
}
if ( false === has_filter( 'authenticate', array( $plugin, 'verify_admin_totp' ) ) ) {
	fwrite( STDERR, "Missing 2FA authentication filter.\n" );
	exit( 1 );
}
if ( false === has_action( 'admin_notices', array( $plugin, 'render_2fa_profile' ) ) ) {
	fwrite( STDERR, "Missing 2FA profile controls.\n" );
	exit( 1 );
}

global $wpdb;
$table = $wpdb->prefix . 'wp_security_events';
if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) !== $table ) {
	fwrite( STDERR, "Security event table was not installed.\n" );
	exit( 1 );
}

$encode = new ReflectionMethod( $plugin, 'base32_encode_secret' );
$encode->setAccessible( true );
$decode = new ReflectionMethod( $plugin, 'base32_decode_secret' );
$decode->setAccessible( true );
$verify = new ReflectionMethod( $plugin, 'verify_totp_code' );
$verify->setAccessible( true );
$raw = random_bytes( 20 );
$secret = $encode->invoke( $plugin, $raw );
if ( $decode->invoke( $plugin, $secret ) !== $raw ) {
	fwrite( STDERR, "TOTP Base32 round-trip failed.\n" );
	exit( 1 );
}

$counter = (int) floor( time() / 30 );
$digest = hash_hmac( 'sha1', pack( 'N*', 0 ) . pack( 'N*', $counter ), $raw, true );
$offset = ord( $digest[19] ) & 15;
$value = ( ( ord( $digest[ $offset ] ) & 127 ) << 24 )
	| ( ( ord( $digest[ $offset + 1 ] ) & 255 ) << 16 )
	| ( ( ord( $digest[ $offset + 2 ] ) & 255 ) << 8 )
	| ( ord( $digest[ $offset + 3 ] ) & 255 );
$code = str_pad( (string) ( $value % 1000000 ), 6, '0', STR_PAD_LEFT );
if ( ! $verify->invoke( $plugin, $secret, $code ) || $verify->invoke( $plugin, $secret, '000000' ) ) {
	fwrite( STDERR, "TOTP positive/negative verification failed.\n" );
	exit( 1 );
}

$store = new ReflectionMethod( $plugin, 'store_totp_secret' );
$store->setAccessible( true );
$read = new ReflectionMethod( $plugin, 'totp_secret' );
$read->setAccessible( true );
$test_user = wp_insert_user(
	array(
		'user_login' => 'wpsec-test-' . wp_generate_password( 8, false, false ),
		'user_pass'  => wp_generate_password( 24 ),
		'user_email' => 'wpsec-test@example.invalid',
		'role'       => 'subscriber',
	)
);
if ( is_wp_error( $test_user ) || ! $store->invoke( $plugin, $test_user, $secret ) || $read->invoke( $plugin, $test_user ) !== $secret ) {
	fwrite( STDERR, "TOTP secret authenticated encryption round-trip failed.\n" );
	exit( 1 );
}

$consume = new ReflectionMethod( $plugin, 'consume_totp_code' );
$consume->setAccessible( true );
if ( ! $consume->invoke( $plugin, $test_user, $secret, $code ) || $consume->invoke( $plugin, $test_user, $secret, $code ) ) {
	fwrite( STDERR, "TOTP replay protection failed: a time step was accepted more than once.\n" );
	exit( 1 );
}

// A previously failed authentication is a WP_Error; the IP lockout must still run.
$saved_settings = get_option( WP_Security::OPTION, array() );
$test_settings = is_array( $saved_settings ) ? $saved_settings : array();
$test_settings['brute_force_enabled'] = 1;
update_option( WP_Security::OPTION, $test_settings );

$old_server = array(
	'REQUEST_METHOD' => isset( $_SERVER['REQUEST_METHOD'] ) ? $_SERVER['REQUEST_METHOD'] : null,
	'REMOTE_ADDR'    => isset( $_SERVER['REMOTE_ADDR'] ) ? $_SERVER['REMOTE_ADDR'] : null,
);
$old_post = array(
	'log' => isset( $_POST['log'] ) ? $_POST['log'] : null,
	'pwd' => isset( $_POST['pwd'] ) ? $_POST['pwd'] : null,
);
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['REMOTE_ADDR']    = '203.0.113.42';
$_POST['log']              = 'wpsec-test';
$_POST['pwd']              = 'invalid';

$blocked_key = 'wpsec_login_' . hash_hmac( 'sha256', '203.0.113.42', wp_salt( 'auth' ) ) . '_blocked';
set_transient( $blocked_key, 1, 60 );
$rate = new ReflectionMethod( $plugin, 'check_login_rate_limit' );
$rate->setAccessible( true );
$blocked = $rate->invoke( $plugin, new WP_Error( 'invalid_username', 'Invalid credentials' ), 'wpsec-test', 'invalid' );

delete_transient( $blocked_key );
update_option( WP_Security::OPTION, $saved_settings );
foreach ( $old_server as $key => $value ) {
	if ( null === $value ) {
		unset( $_SERVER[ $key ] );
	} else {
		$_SERVER[ $key ] = $value;
	}
}
foreach ( $old_post as $key => $value ) {
	if ( null === $value ) {
		unset( $_POST[ $key ] );
	} else {
		$_POST[ $key ] = $value;
	}
}

delete_user_meta( $test_user, '_wp_security_totp_last_counter' );
delete_user_meta( $test_user, '_wp_security_totp_secret' );
require_once ABSPATH . 'wp-admin/includes/user.php';
wp_delete_user( $test_user );

if ( ! is_wp_error( $blocked ) || 'wp_security_login_rate_limited' !== $blocked->get_error_code() ) {
	fwrite( STDERR, "Brute-force lockout did not block a failed-password login.\n" );
	exit( 1 );
}

echo "WP Security integration smoke tests passed.\n";
