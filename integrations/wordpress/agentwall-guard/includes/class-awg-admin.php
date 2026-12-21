<?php
/**
 * Settings page under Settings > agentwall guard.
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'ABSPATH' ) || exit;

/**
 * Admin UI.
 */
final class AWG_Admin {

	const SLUG = 'agentwall-guard';
	const CAP  = 'manage_options';

	/**
	 * Register hooks.
	 */
	public static function boot() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'register' ) );
		add_action( 'admin_post_awg_unblock', array( __CLASS__, 'handle_unblock' ) );
	}

	/**
	 * Menu entry.
	 */
	public static function menu() {
		add_options_page( 'agentwall guard', 'agentwall guard', self::CAP, self::SLUG, array( __CLASS__, 'render' ) );
	}

	/**
	 * Field definitions: key => [type, label, help, extra].
	 *
	 * @return array
	 */
	private static function fields() {
		return array(
			'mode'               => array(
				'select',
				__( 'Mode', 'agentwall-guard' ),
				__( 'Log only records events and what would have been done. Enforce applies delays, challenges, second factors and blocks.', 'agentwall-guard' ),
				array(
					'log-only' => __( 'Log only', 'agentwall-guard' ),
					'enforce'  => __( 'Enforce', 'agentwall-guard' ),
				),
			),
			'events_file'        => array( 'text', __( 'Event file', 'agentwall-guard' ), __( 'Absolute path of the JSON lines file read by "agentwall guard". Keep it outside the web root, for example /var/log/agentwall/wp-guard.jsonl. Empty writes nothing.', 'agentwall-guard' ) ),
			'decisions_file'     => array( 'text', __( 'Decision file', 'agentwall-guard' ), __( 'Absolute path of the file written by "agentwall guard watch" ([guard] decisions). Empty: only the local limits below apply.', 'agentwall-guard' ) ),
			'secret_file'        => array( 'text', __( 'Secret file', 'agentwall-guard' ), __( 'The file made by "agentwall guard init", so both sides compute the same hashes. The AGENTWALL_GUARD_SECRET_FILE constant overrides it. Empty: the plugin keeps its own secret.', 'agentwall-guard' ) ),
			'trusted_proxies'    => array( 'textarea', __( 'Trusted proxies', 'agentwall-guard' ), __( 'Addresses or CIDR ranges of your reverse proxies, one per line. Ignored when WP Probe Guard is active (its setting is used).', 'agentwall-guard' ) ),
			'proxy_header'       => array(
				'select',
				__( 'Client address header', 'agentwall-guard' ),
				'',
				array(
					'xff'  => 'X-Forwarded-For',
					'cf'   => 'CF-Connecting-IP',
					'real' => 'X-Real-IP',
				),
			),
			'fail_limit'         => array( 'number', __( 'Failed logins per address before a challenge', 'agentwall-guard' ), __( 'Local counter over 15 minutes. 0 disables.', 'agentwall-guard' ) ),
			'decline_limit'      => array( 'number', __( 'Declined payments before checkout is blocked', 'agentwall-guard' ), __( 'Per session and per address over one hour. 0 disables.', 'agentwall-guard' ) ),
			'coupon_limit'       => array( 'number', __( 'Coupon tries per address', 'agentwall-guard' ), __( 'Over 15 minutes. 0 disables.', 'agentwall-guard' ) ),
			'xmlrpc_batch_limit' => array( 'number', __( 'Failed logins allowed inside one XML-RPC request', 'agentwall-guard' ), __( 'Caps system.multicall. 0 disables.', 'agentwall-guard' ) ),
			'delay_seconds'      => array( 'number', __( 'Delay (seconds)', 'agentwall-guard' ), __( 'Once per request, at most 15. The decision file can ask for less.', 'agentwall-guard' ) ),
			'delay_max'          => array( 'number', __( 'Delay cap (seconds)', 'agentwall-guard' ), __( 'Each delay holds a PHP worker; keep this low.', 'agentwall-guard' ) ),
			'second_factor'      => array(
				'select',
				__( 'Second factor fallback', 'agentwall-guard' ),
				__( 'Used when an account is flagged and no 2FA plugin protects it. Without it a flagged account only gets a delay.', 'agentwall-guard' ),
				array(
					'off'   => __( 'Off', 'agentwall-guard' ),
					'email' => __( 'One-time code by email', 'agentwall-guard' ),
				),
			),
			'unblock_minutes'    => array( 'number', __( 'Unblock lasts (minutes)', 'agentwall-guard' ), '' ),
		);
	}

	/**
	 * Register the setting and its fields.
	 */
	public static function register() {
		register_setting(
			'awg',
			AWG_Settings::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( 'AWG_Settings', 'sanitize' ),
			)
		);
		add_settings_section( 'awg_main', '', '__return_false', self::SLUG );
		foreach ( self::fields() as $key => $f ) {
			add_settings_field(
				$key,
				esc_html( $f[1] ),
				array( __CLASS__, 'field' ),
				self::SLUG,
				'awg_main',
				array(
					'key'       => $key,
					'label_for' => 'awg_' . $key,
				)
			);
		}
	}

	/**
	 * Render one field.
	 *
	 * @param array $args Field arguments.
	 */
	public static function field( $args ) {
		$key  = $args['key'];
		$f    = self::fields()[ $key ];
		$s    = AWG_Settings::get();
		$name = AWG_Settings::OPTION . '[' . $key . ']';
		$id   = 'awg_' . $key;
		if ( 'select' === $f[0] ) {
			echo '<select name="' . esc_attr( $name ) . '" id="' . esc_attr( $id ) . '">';
			foreach ( $f[3] as $v => $label ) {
				echo '<option value="' . esc_attr( $v ) . '"' . selected( $s[ $key ], $v, false ) . '>' . esc_html( $label ) . '</option>';
			}
			echo '</select>';
		} elseif ( 'textarea' === $f[0] ) {
			echo '<textarea class="large-text code" rows="4" name="' . esc_attr( $name ) . '" id="' . esc_attr( $id ) . '">' . esc_textarea( $s[ $key ] ) . '</textarea>';
		} elseif ( 'number' === $f[0] ) {
			echo '<input type="number" class="small-text" name="' . esc_attr( $name ) . '" id="' . esc_attr( $id ) . '" value="' . esc_attr( $s[ $key ] ) . '" />';
		} else {
			echo '<input type="text" class="regular-text code" name="' . esc_attr( $name ) . '" id="' . esc_attr( $id ) . '" value="' . esc_attr( $s[ $key ] ) . '" />';
		}
		if ( '' !== $f[2] ) {
			echo '<p class="description">' . esc_html( $f[2] ) . '</p>';
		}
	}

	/**
	 * Status lines shown above the form.
	 *
	 * @return array<string,string>
	 */
	public static function status() {
		$s    = AWG_Settings::get();
		$rows = array();

		$rows[ __( 'Mode', 'agentwall-guard' ) ]   = $s['mode'];
		$secret                                    = AWG_Events::secret_path();
		$id                                        = AWG_Events::secret_id();
		$rows[ __( 'Secret', 'agentwall-guard' ) ] = '' === $id ? __( 'not readable', 'agentwall-guard' ) : ( ( '' === $secret ? __( 'own (option)', 'agentwall-guard' ) : $secret ) . ', id ' . $id );
		$ev                                        = AWG_Events::path();
		$rows[ __( 'Event file', 'agentwall-guard' ) ] = '' === $ev ? __( 'off', 'agentwall-guard' ) : $ev . ( file_exists( $ev ) ? ', ' . size_format( (int) filesize( $ev ) ) : '' ) . ( wp_is_writable( file_exists( $ev ) ? $ev : dirname( $ev ) ) ? '' : ', ' . __( 'NOT WRITABLE', 'agentwall-guard' ) );
		$dp = AWG_Decisions::path();
		$d  = AWG_Decisions::data();
		if ( '' === $dp ) {
			$rows[ __( 'Decision file', 'agentwall-guard' ) ] = __( 'off', 'agentwall-guard' );
		} elseif ( empty( $d ) ) {
			$rows[ __( 'Decision file', 'agentwall-guard' ) ] = $dp . ', ' . __( 'missing or unreadable', 'agentwall-guard' );
		} else {
			$counts = array();
			foreach ( array( 'ips', 'networks', 'accounts', 'sessions', 'domains' ) as $t ) {
				$counts[] = $t . ' ' . ( isset( $d[ $t ] ) ? count( (array) $d[ $t ] ) : 0 );
			}
			$age  = time() - ( isset( $d['generated'] ) ? (int) $d['generated'] : 0 );
			$same = isset( $d['secret_id'] ) && $d['secret_id'] === $id;
			$rows[ __( 'Decision file', 'agentwall-guard' ) ] = $dp . ', ' . sprintf( /* translators: %d: seconds. */ __( 'written %d s ago', 'agentwall-guard' ), $age ) . ', ' . implode( ', ', $counts ) . ( $same ? '' : ', ' . __( 'secret id differs', 'agentwall-guard' ) );
		}
		$rows[ __( 'Unblocked addresses', 'agentwall-guard' ) ] = (string) count( AWG_Decisions::overrides() );
		$rows[ __( 'Client address now', 'agentwall-guard' ) ]  = AWG_Ip::client();
		return $rows;
	}

	/**
	 * The page.
	 */
	public static function render() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		echo '<div class="wrap"><h1>agentwall guard</h1><table class="widefat striped" style="max-width:60em"><tbody>';
		foreach ( self::status() as $k => $v ) {
			echo '<tr><th style="width:14em">' . esc_html( $k ) . '</th><td><code>' . esc_html( $v ) . '</code></td></tr>';
		}
		echo '</tbody></table>';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
		if ( isset( $_GET['awg_unblocked'] ) ) {
			echo '<div class="notice notice-success"><p>' . esc_html__( 'Address unblocked.', 'agentwall-guard' ) . '</p></div>';
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin:1em 0">';
		wp_nonce_field( 'awg_unblock' );
		echo '<input type="hidden" name="action" value="awg_unblock" />';
		echo '<label for="awg_unblock_ip">' . esc_html__( 'Unblock address', 'agentwall-guard' ) . '</label> ';
		echo '<input type="text" id="awg_unblock_ip" name="ip" class="regular-text code" placeholder="203.0.113.7" /> ';
		submit_button( __( 'Unblock', 'agentwall-guard' ), 'secondary', 'submit', false );
		echo '</form><form method="post" action="options.php">';
		settings_fields( 'awg' );
		do_settings_sections( self::SLUG );
		submit_button();
		echo '</form></div>';
	}

	/**
	 * Unblock form handler.
	 */
	public static function handle_unblock() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'Not allowed.', 'agentwall-guard' ), 403 );
		}
		check_admin_referer( 'awg_unblock' );
		$ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		$s  = AWG_Settings::get();
		AWG_Decisions::unblock( $ip, (int) $s['unblock_minutes'] );
		wp_safe_redirect( admin_url( 'options-general.php?page=' . self::SLUG . '&awg_unblocked=1' ) );
		exit;
	}
}
