<?php
/**
 * Client address: normalisation, CIDR lists, trusted proxies, networks.
 *
 * When WP Probe Guard is active its resolution is used, so both plugins see
 * the same address behind the same proxies.
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'ABSPATH' ) || exit;

/**
 * IPv4 and IPv6 helpers.
 */
final class AWG_Ip {

	/**
	 * Proxy headers that can be honoured, keyed by setting value.
	 *
	 * @var array<string,string>
	 */
	const HEADERS = array(
		'xff'  => 'HTTP_X_FORWARDED_FOR',
		'cf'   => 'HTTP_CF_CONNECTING_IP',
		'real' => 'HTTP_X_REAL_IP',
	);

	/**
	 * Normalise an address: strip ports and brackets, fold IPv4-mapped IPv6.
	 *
	 * @param string $ip Address as received.
	 * @return string Canonical text form, or '' when invalid.
	 */
	public static function normalize( $ip ) {
		$ip = trim( (string) $ip );
		if ( preg_match( '/^\[([0-9a-f:.]+)\](?::\d+)?$/i', $ip, $m ) ) {
			$ip = $m[1];
		} elseif ( preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $ip, $m ) ) {
			$ip = $m[1];
		}
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$bin = inet_pton( $ip );
		if ( false === $bin ) {
			return '';
		}
		if ( 16 === strlen( $bin ) && 0 === strncmp( $bin, str_repeat( "\0", 10 ) . "\xff\xff", 12 ) ) {
			$bin = substr( $bin, 12 );
		}
		$text = inet_ntop( $bin );
		return false === $text ? '' : strtolower( $text );
	}

	/**
	 * Parse one "address" or "address/bits" entry.
	 *
	 * @param string $entry Entry text.
	 * @return array|null Packed network and prefix length.
	 */
	public static function parse_cidr( $entry ) {
		$entry = trim( (string) $entry );
		$bits  = null;
		if ( false !== strpos( $entry, '/' ) ) {
			list( $entry, $bits ) = explode( '/', $entry, 2 );
			if ( ! ctype_digit( $bits ) ) {
				return null;
			}
			$bits = (int) $bits;
		}
		$ip = self::normalize( $entry );
		if ( '' === $ip ) {
			return null;
		}
		$bin = inet_pton( $ip );
		$max = strlen( $bin ) * 8;
		if ( null === $bits ) {
			$bits = $max;
		}
		if ( $bits < 0 || $bits > $max ) {
			return null;
		}
		return array( $bin, $bits );
	}

	/**
	 * Whether a normalised address is inside any network of a parsed list.
	 *
	 * @param string $ip       Normalised address.
	 * @param array  $networks Parsed entries.
	 * @return bool
	 */
	public static function in_list( $ip, array $networks ) {
		if ( '' === $ip || empty( $networks ) ) {
			return false;
		}
		$bin = inet_pton( $ip );
		if ( false === $bin ) {
			return false;
		}
		foreach ( $networks as $net ) {
			list( $nbin, $bits ) = $net;
			if ( strlen( $nbin ) !== strlen( $bin ) ) {
				continue;
			}
			$bytes = intdiv( $bits, 8 );
			if ( $bytes > 0 && 0 !== strncmp( $bin, $nbin, $bytes ) ) {
				continue;
			}
			$rest = $bits % 8;
			if ( 0 === $rest ) {
				return true;
			}
			$mask = ( 0xff << ( 8 - $rest ) ) & 0xff;
			if ( ( ord( $bin[ $bytes ] ) & $mask ) === ( ord( $nbin[ $bytes ] ) & $mask ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The /24 (IPv4) or /48 (IPv6) of an address, written as agentwall writes it.
	 *
	 * @param string $ip Normalised address.
	 * @return string For example "203.0.113.0/24" or "2001:db8:77::/48", or ''.
	 */
	public static function network( $ip ) {
		$bin = '' === $ip ? false : inet_pton( $ip );
		if ( false === $bin ) {
			return '';
		}
		$keep = 4 === strlen( $bin ) ? 3 : 6;
		$net  = substr( $bin, 0, $keep ) . str_repeat( "\0", strlen( $bin ) - $keep );
		$text = inet_ntop( $net );
		return false === $text ? '' : strtolower( $text ) . '/' . ( 4 === strlen( $bin ) ? 24 : 48 );
	}

	/**
	 * The REMOTE_ADDR of the current request, normalised.
	 *
	 * @return string
	 */
	public static function remote_addr() {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated by normalize().
		return isset( $_SERVER['REMOTE_ADDR'] ) ? self::normalize( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
	}

	/**
	 * Client address of the current request.
	 *
	 * Forwarding headers are read only when REMOTE_ADDR is a trusted proxy;
	 * X-Forwarded-For is walked from the right, skipping trusted proxies.
	 *
	 * @return string Normalised address or ''.
	 */
	public static function client() {
		static $ip = null;
		if ( null !== $ip ) {
			return $ip;
		}
		if ( class_exists( 'WPPG_Guard' ) && method_exists( 'WPPG_Guard', 'resolve_ip' ) ) {
			$ip = self::normalize( WPPG_Guard::resolve_ip() );
		} else {
			$ip = self::resolve( AWG_Settings::get() );
		}
		/**
		 * Filters the client address used by agentwall guard.
		 *
		 * @param string $ip Normalised address.
		 */
		$ip = self::normalize( apply_filters( 'agentwall_guard_client_ip', $ip ) );
		return $ip;
	}

	/**
	 * Resolve the address with this plugin's own proxy settings.
	 *
	 * @param array $s Settings.
	 * @return string
	 */
	public static function resolve( array $s ) {
		$remote  = self::remote_addr();
		$trusted = array();
		foreach ( AWG_Settings::lines( $s['trusted_proxies'] ) as $line ) {
			$net = self::parse_cidr( $line );
			if ( null !== $net ) {
				$trusted[] = $net;
			}
		}
		if ( '' === $remote || empty( $trusted ) || ! self::in_list( $remote, $trusted ) ) {
			return $remote;
		}
		$key = isset( self::HEADERS[ $s['proxy_header'] ] ) ? self::HEADERS[ $s['proxy_header'] ] : self::HEADERS['xff'];
		if ( empty( $_SERVER[ $key ] ) ) {
			return $remote;
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- each entry is validated by normalize().
		$raw = (string) wp_unslash( $_SERVER[ $key ] );
		if ( 'HTTP_X_FORWARDED_FOR' !== $key ) {
			$ip = self::normalize( $raw );
			return '' === $ip ? $remote : $ip;
		}
		$last = '';
		foreach ( array_reverse( array_map( 'trim', explode( ',', $raw ) ) ) as $hop ) {
			$ip = self::normalize( $hop );
			if ( '' === $ip ) {
				break;
			}
			$last = $ip;
			if ( ! self::in_list( $ip, $trusted ) ) {
				return $ip;
			}
		}
		return '' === $last ? $remote : $last;
	}
}
