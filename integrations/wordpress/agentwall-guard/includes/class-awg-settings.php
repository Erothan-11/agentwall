<?php
/**
 * Settings: one autoloaded option, sanitised on save.
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'ABSPATH' ) || exit;

/**
 * Settings access.
 */
final class AWG_Settings {

	const OPTION = 'agentwall_guard_settings';

	/**
	 * Default values. Log-only, nothing enforced, local limits generous.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			'mode'               => 'log-only',
			'events_file'        => '',
			'decisions_file'     => '',
			'secret_file'        => '',
			'trusted_proxies'    => '',
			'proxy_header'       => 'xff',
			'fail_limit'         => 20,
			'decline_limit'      => 5,
			'coupon_limit'       => 10,
			'xmlrpc_batch_limit' => 5,
			'delay_seconds'      => 2,
			'delay_max'          => 10,
			'second_factor'      => 'off',
			'unblock_minutes'    => 60,
			'max_bytes'          => 10485760,
		);
	}

	/**
	 * Current settings merged over the defaults.
	 *
	 * @return array
	 */
	public static function get() {
		$s = get_option( self::OPTION, array() );
		return array_merge( self::defaults(), is_array( $s ) ? $s : array() );
	}

	/**
	 * Non-empty lines of a textarea value, comments after "#" removed.
	 *
	 * @param string $text Value.
	 * @return string[]
	 */
	public static function lines( $text ) {
		$out = array();
		foreach ( preg_split( '/\r\n|\r|\n/', (string) $text ) as $line ) {
			$line = trim( preg_replace( '/#.*$/', '', $line ) );
			if ( '' !== $line ) {
				$out[] = $line;
			}
		}
		return $out;
	}

	/**
	 * An absolute path, or '' when the value is not one.
	 *
	 * @param string $path Path as typed.
	 * @return string
	 */
	public static function clean_path( $path ) {
		$path = trim( wp_unslash( (string) $path ) );
		if ( '' === $path ) {
			return '';
		}
		$path = wp_normalize_path( $path );
		if ( false !== strpos( $path, "\0" ) || false !== strpos( $path, '..' ) ) {
			return '';
		}
		if ( '/' !== $path[0] && ! preg_match( '#^[A-Za-z]:/#', $path ) ) {
			return '';
		}
		return $path;
	}

	/**
	 * Sanitise a submitted settings array.
	 *
	 * @param mixed $input Raw input.
	 * @return array
	 */
	public static function sanitize( $input ) {
		$d   = self::defaults();
		$in  = is_array( $input ) ? $input : array();
		$out = $d;

		$out['mode'] = ( isset( $in['mode'] ) && 'enforce' === $in['mode'] ) ? 'enforce' : 'log-only';
		foreach ( array( 'events_file', 'decisions_file', 'secret_file' ) as $k ) {
			$out[ $k ] = isset( $in[ $k ] ) ? self::clean_path( $in[ $k ] ) : '';
		}
		$proxies = array();
		foreach ( self::lines( isset( $in['trusted_proxies'] ) ? sanitize_textarea_field( wp_unslash( $in['trusted_proxies'] ) ) : '' ) as $line ) {
			if ( null !== AWG_Ip::parse_cidr( $line ) ) {
				$proxies[] = $line;
			}
		}
		$out['trusted_proxies'] = implode( "\n", $proxies );
		$out['proxy_header']    = ( isset( $in['proxy_header'] ) && isset( AWG_Ip::HEADERS[ $in['proxy_header'] ] ) ) ? $in['proxy_header'] : 'xff';
		$ranges                 = array(
			'fail_limit'         => array( 0, 10000 ),
			'decline_limit'      => array( 0, 1000 ),
			'coupon_limit'       => array( 0, 1000 ),
			'xmlrpc_batch_limit' => array( 0, 1000 ),
			'delay_seconds'      => array( 0, 15 ),
			'delay_max'          => array( 0, 15 ),
			'unblock_minutes'    => array( 1, 10080 ),
			'max_bytes'          => array( 65536, 1073741824 ),
		);
		foreach ( $ranges as $k => $r ) {
			$v         = isset( $in[ $k ] ) ? (int) $in[ $k ] : (int) $d[ $k ];
			$out[ $k ] = max( $r[0], min( $r[1], $v ) );
		}
		$out['second_factor'] = ( isset( $in['second_factor'] ) && 'email' === $in['second_factor'] ) ? 'email' : 'off';
		return $out;
	}
}
