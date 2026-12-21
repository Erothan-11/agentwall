<?php
/**
 * WP-CLI commands.
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'ABSPATH' ) || exit;

/**
 * Inspect agentwall guard and unblock addresses.
 */
class AWG_CLI {

	/**
	 * Show mode, secret, files and active decisions.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : table (summary and decisions) or json.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp agentwall-guard status
	 *
	 * @param array $args       Positional args.
	 * @param array $assoc_args Options.
	 */
	public function status( $args, $assoc_args ) {
		require_once AWG_DIR . 'includes/class-awg-admin.php';
		$rows = array();
		$now  = time();
		foreach ( array( 'ips', 'networks', 'accounts', 'sessions', 'domains' ) as $t ) {
			$d = AWG_Decisions::data();
			foreach ( ( isset( $d[ $t ] ) ? (array) $d[ $t ] : array() ) as $key => $e ) {
				if ( empty( $e['until'] ) || (int) $e['until'] <= $now ) {
					continue;
				}
				$rows[] = array(
					'table'   => $t,
					'key'     => $key,
					'action'  => isset( $e['action'] ) ? $e['action'] : '',
					'areas'   => isset( $e['areas'] ) ? implode( ',', (array) $e['areas'] ) : '',
					'kind'    => isset( $e['kind'] ) ? $e['kind'] : '',
					'score'   => isset( $e['score'] ) ? (int) $e['score'] : 0,
					'expires' => gmdate( 'Y-m-d H:i:s', (int) $e['until'] ) . ' UTC',
				);
			}
		}
		$format = isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table';
		if ( 'json' === $format ) {
			WP_CLI::line(
				wp_json_encode(
					array(
						'status'    => AWG_Admin::status(),
						'decisions' => $rows,
						'overrides' => AWG_Decisions::overrides(),
					)
				)
			);
			return;
		}
		foreach ( AWG_Admin::status() as $k => $v ) {
			WP_CLI::line( str_pad( $k . ':', 22 ) . $v );
		}
		foreach ( AWG_Decisions::overrides() as $ip => $until ) {
			WP_CLI::line( str_pad( 'Unblocked:', 22 ) . $ip . ' until ' . gmdate( 'Y-m-d H:i:s', (int) $until ) . ' UTC' );
		}
		if ( empty( $rows ) ) {
			WP_CLI::line( 'Active decisions:     none' );
			return;
		}
		WP_CLI::line( '' );
		WP_CLI\Utils\format_items( 'table', $rows, array( 'table', 'key', 'action', 'areas', 'kind', 'score', 'expires' ) );
	}

	/**
	 * Leave an address alone: decisions and local counters are ignored for it.
	 *
	 * The decision file is not changed (agentwall writes it); the override wins
	 * over it until it expires. Unban the address in 'agentwall respond' too if
	 * respond banned it at the firewall.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : IPv4 or IPv6 address.
	 *
	 * [--minutes=<minutes>]
	 * : How long. Default: the "Unblock lasts" setting (60).
	 *
	 * ## EXAMPLES
	 *
	 *     wp agentwall-guard unblock 203.0.113.7
	 *
	 * @param array $args       Positional args.
	 * @param array $assoc_args Options.
	 */
	public function unblock( $args, $assoc_args ) {
		$s       = AWG_Settings::get();
		$minutes = isset( $assoc_args['minutes'] ) ? (int) $assoc_args['minutes'] : (int) $s['unblock_minutes'];
		$ip      = AWG_Ip::normalize( $args[0] );
		if ( ! AWG_Decisions::unblock( $ip, $minutes ) ) {
			WP_CLI::error( 'Not an IP address: ' . $args[0] );
		}
		WP_CLI::success( sprintf( '%s left alone for %d minutes; its local counters were cleared.', $ip, max( 1, $minutes ) ) );
	}
}
